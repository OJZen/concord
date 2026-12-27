use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::{Tasks, sync::lock};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

use super::carrier::{Carrier, DATAGRAM_LIMIT};
use super::codec::Reader;
use super::secure::{Keys, random_id};
use super::sizing::{Calibration, PROBE, PROBE_REQUEST, ROUND_TIMEOUT};

#[cfg(test)]
mod tests;

const STREAM: u8 = 0x0f;
const KEEPALIVE: Duration = Duration::from_secs(20);
pub(super) const PEER_IDLE: Duration = Duration::from_secs(120);
const REPORT: u8 = 0x01;
const REPORTS_WANTED: u8 = 0x17;
const SEEN: u8 = 0x02;
const MAX_FLOWS: usize = 1024;
const FLOW_QUEUE: usize = 64;
const MAX_STREAM_PACKET: usize = 2048;

type Routes = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
type Outgoing = (u32, Vec<Vec<u8>>);

pub(super) struct Link {
    pub(super) capabilities: u64,
    stop: CancellationToken,
    reprobe: Arc<Notify>,
    outgoing: mpsc::Sender<Outgoing>,
    routes: Routes,
}

pub(super) struct Flow {
    token: u32,
    link: Arc<Link>,
    incoming: mpsc::Receiver<Vec<u8>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        lock(&self.link.routes).remove(&self.token);
    }
}

impl Link {
    pub(super) fn start(wire: Carrier, keys: Keys, capabilities: u64, tasks: &Tasks) -> Arc<Self> {
        let (outgoing, queue) = mpsc::channel(FLOW_QUEUE);
        let routes = Routes::default();
        let stop = tasks.child_token();
        let reprobe = Arc::new(Notify::new());
        let requested = Arc::clone(&reprobe);
        let start = Instant::now();
        let driver = Driver {
            wire,
            keys,
            routes: Arc::clone(&routes),
            stats: Stats::default(),
            start,
            sizing: Calibration::new(start),
            frame: Vec::new(),
            encrypted: Vec::new(),
        };
        let shutdown = stop.clone();
        tasks.spawn_detached(async move {
            if let Err(err) = driver.run(queue, &shutdown, &requested).await {
                tracing::debug!(%err, "Tsubasa session ended");
            }
            shutdown.cancel();
        });
        Arc::new(Self {
            capabilities,
            stop,
            reprobe,
            outgoing,
            routes,
        })
    }

    pub(super) fn usable(&self) -> bool {
        !self.stop.is_cancelled()
    }

    pub(super) fn close(&self) {
        self.stop.cancel();
    }

    pub(super) fn open(self: &Arc<Self>) -> io::Result<Flow> {
        let (source, incoming) = mpsc::channel(FLOW_QUEUE);
        let mut routes = lock(&self.routes);
        if routes.len() >= MAX_FLOWS {
            return Err(io::Error::other("Tsubasa active stream limit reached"));
        }
        let token = loop {
            let token = random_id()?;
            if token != 0 && !routes.contains_key(&token) {
                break token;
            }
        };
        routes.insert(token, source);
        Ok(Flow {
            token,
            link: Arc::clone(self),
            incoming,
        })
    }
}

impl Flow {
    pub(super) fn request_probe(&self) {
        self.link.reprobe.notify_one();
    }

    pub(super) async fn receive(&mut self) -> io::Result<Vec<u8>> {
        tokio::select! {
            () = self.link.stop.cancelled() => Err(closed()),
            packet = self.incoming.recv() => packet.ok_or_else(closed),
        }
    }

    pub(super) async fn send(&self, frames: Vec<Vec<u8>>) -> io::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        self.link
            .outgoing
            .send((self.token, frames))
            .await
            .map_err(|_| closed())
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "Tsubasa tunnel closed")
}

#[derive(Default)]
struct Stats {
    packets: u64,
    bytes: u64,
    largest: u64,
    arrival: u64,
    wanted: Option<u16>,
    queue_full_at: Option<Instant>,
}

struct Driver {
    wire: Carrier,
    keys: Keys,
    routes: Routes,
    stats: Stats,
    start: Instant,
    sizing: Calibration,
    frame: Vec<u8>,
    encrypted: Vec<u8>,
}

impl Driver {
    async fn run(
        mut self,
        mut queue: mpsc::Receiver<Outgoing>,
        stop: &CancellationToken,
        reprobe: &Notify,
    ) -> io::Result<()> {
        let mut tick = interval(KEEPALIVE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last = Instant::now();
        let mut read = vec![0; DATAGRAM_LIMIT];
        let sizing_timer = sleep_until(self.sizing.deadline());
        tokio::pin!(sizing_timer);
        loop {
            tokio::select! {
                () = stop.cancelled() => return Ok(()),
                () = &mut sizing_timer => {
                    self.send_sizing(stop).await?;
                    sizing_timer.as_mut().reset(self.sizing.deadline());
                }
                () = reprobe.notified() => {
                    let now = Instant::now();
                    if self.stats.queue_full_at.is_none_or(|at| now - at >= 2 * ROUND_TIMEOUT)
                        && self.sizing.request_probe(now)
                    {
                        tracing::debug!("Tsubasa advanced calibration after downlink loss");
                        sizing_timer.as_mut().reset(self.sizing.deadline());
                    }
                }
                () = async { tick.tick().await; } => {
                    if last.elapsed() >= PEER_IDLE {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "Tsubasa server stopped replying"));
                    }
                    self.frame.clear();
                    self.frame.push(0x43);
                    self.send().await?;
                }
                read_len = self.wire.receive_wire(&mut read) => {
                    let (len, wire_len) = read_len?;
                    if let Some((counter, frame)) = read.get_mut(..len).and_then(|packet| self.keys.open(packet)) {
                        last = Instant::now();
                        let elapsed = self.start.elapsed().as_micros() as u64;
                        if self.receive(counter, len, wire_len, elapsed, frame).unwrap_or(false) {
                            self.frame.clear();
                            self.frame.push(0);
                            self.append_report();
                            self.send().await?;
                        }
                    }
                }
                outgoing = queue.recv() => {
                    let Some((token, packets)) = outgoing else { return Ok(()); };
                    for packet in packets {
                        self.frame.clear();
                        self.frame.push(STREAM);
                        self.frame.extend((packet.len() as u16).to_be_bytes());
                        self.frame.extend(token.to_be_bytes());
                        self.frame.extend(packet);
                        self.send().await?;
                    }
                }
            }
        }
    }

    fn receive(
        &mut self,
        counter: u64,
        len: usize,
        wire_len: usize,
        elapsed: u64,
        plaintext: &[u8],
    ) -> io::Result<bool> {
        let mut wire = Reader::new(plaintext);
        let flags = wire.byte()?;
        self.stats.packets += 1;
        self.stats.bytes += len as u64;
        if self.stats.packets == 1 || counter > self.stats.largest {
            self.stats.largest = counter;
            self.stats.arrival = elapsed;
        }
        let mut report = flags & 0x40 != 0;
        let contents = wire.rest();
        let frame = if flags & 0x80 != 0 {
            let (body, len) = contents
                .split_at_checked(contents.len().saturating_sub(2))
                .ok_or_else(closed)?;
            let fields_len = usize::from(Reader::new(len).u16()?);
            let (body, fields) = body
                .split_at_checked(body.len().checked_sub(fields_len).ok_or_else(closed)?)
                .ok_or_else(closed)?;
            let mut fields = Reader::new(fields);
            while !fields.rest().is_empty() {
                let tag = fields.byte()?;
                let len = usize::from(fields.byte()?);
                let value = fields.take(len)?;
                if tag == REPORTS_WANTED && len == 6 {
                    self.stats.wanted = Some(Reader::new(value).u16()?);
                    report = true;
                } else if tag == SEEN {
                    self.sizing.seen(value);
                }
            }
            body
        } else {
            contents
        };
        match flags & 0x3f {
            PROBE => self.sizing.probe(frame, wire_len)?,
            STREAM => {
                let mut wire = Reader::new(frame);
                let len = usize::from(wire.u16()?);
                let token = wire.u32()?;
                if len <= MAX_STREAM_PACKET {
                    let packet = wire.take(len)?;
                    if let Some(route) = lock(&self.routes).get(&token)
                        && let Err(mpsc::error::TrySendError::Full(_)) =
                            route.try_send(packet.to_vec())
                    {
                        self.stats.queue_full_at = Some(Instant::now());
                    }
                    report = true;
                }
            }
            _ => {}
        }
        Ok(report)
    }

    fn append_report(&mut self) {
        let start = self.frame.len();
        self.frame.push(REPORT);
        self.frame.push(37);
        self.frame.push(0);
        self.frame.extend(self.stats.largest.to_be_bytes());
        self.frame.extend(self.stats.packets.to_be_bytes());
        self.frame.extend(self.stats.bytes.to_be_bytes());
        self.frame.extend(self.stats.arrival.to_be_bytes());
        let held = (self.start.elapsed().as_micros() as u64).saturating_sub(self.stats.arrival);
        self.frame
            .extend((held.min(u64::from(u32::MAX)) as u32).to_be_bytes());
        if let Some(version) = self.stats.wanted.take() {
            self.frame.extend([SEEN, 3, REPORTS_WANTED]);
            self.frame.extend(version.to_be_bytes());
        }
        self.sizing.append_declaration(&mut self.frame);
        let size = self.frame.len() - start;
        self.frame.extend((size as u16).to_be_bytes());
        if let Some(flags) = self.frame.first_mut() {
            *flags |= 0x80;
        }
    }

    async fn send_sizing(&mut self, stop: &CancellationToken) -> io::Result<()> {
        self.sizing.write_due(Instant::now(), &mut self.frame);
        let Some(&kind) = self.frame.first() else {
            return Ok(());
        };
        self.keys.seal(&mut self.encrypted, &self.frame)?;
        let sent = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            sent = timeout(ROUND_TIMEOUT, self.wire.send(&self.encrypted)) => {
                sent.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            }
        };
        if let Err(err) = sent {
            tracing::debug!(%err, "Tsubasa calibration packet was not sent");
            if kind == PROBE_REQUEST {
                self.sizing.retry_probe(Instant::now());
            }
        }
        Ok(())
    }

    async fn send(&mut self) -> io::Result<()> {
        self.keys.seal(&mut self.encrypted, &self.frame)?;
        self.wire.send(&self.encrypted).await
    }
}
