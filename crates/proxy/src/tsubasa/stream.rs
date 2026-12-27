use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use concord_common::{Address, BoxStream, Stream, Tasks};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

use super::link::{Flow, Link, PEER_IDLE};
use super::sizing::ROUND_TIMEOUT;
use super::stream_wire::{self, Frame};
use super::stripe::{Rx, Tx};
use crate::util::invalid_data;

#[cfg(test)]
mod tests;

const ID: u64 = 1;
const DEFAULT_STREAM_WINDOW: u64 = 8 << 20;
const DEFAULT_CONN_WINDOW: u64 = 32 << 20;
const RECEIVE_WINDOW: u64 = 256 << 10;
const CREDIT_STEP: u64 = RECEIVE_WINDOW / 8;
pub(super) const PAYLOAD: usize = 1100;
const KEEPALIVE: Duration = Duration::from_secs(20);

#[derive(Default)]
pub(super) struct Delivery {
    direct: usize,
    recovered: usize,
    repair: bool,
}

#[derive(Default)]
struct ReceiveLoss {
    window: Option<Instant>,
    direct: usize,
    recovered: usize,
    previous: bool,
    gap_since: Option<Instant>,
}

impl ReceiveLoss {
    fn observe(&mut self, now: Instant, delivery: Delivery, has_gap: bool) -> bool {
        let stalled = if has_gap {
            let since = self.gap_since.get_or_insert(now);
            if delivery.repair && now - *since >= 2 * ROUND_TIMEOUT {
                *since = now;
                true
            } else {
                false
            }
        } else {
            self.gap_since = None;
            false
        };
        self.observe_data(now, delivery) || stalled
    }

    fn observe_data(&mut self, now: Instant, delivery: Delivery) -> bool {
        if delivery.direct == 0 && delivery.recovered == 0 {
            return false;
        }
        let start = self.window.get_or_insert(now);
        if now - *start > 2 * ROUND_TIMEOUT {
            *start = now;
            self.direct = 0;
            self.recovered = 0;
            self.previous = false;
        }
        self.direct += delivery.direct;
        self.recovered += delivery.recovered;
        if now - *start < ROUND_TIMEOUT {
            return false;
        }
        let dominated = self.recovered >= CREDIT_STEP as usize && self.recovered >= self.direct;
        let sustained = dominated && self.previous;
        *start = now;
        self.direct = 0;
        self.recovered = 0;
        self.previous = dominated && !sustained;
        sustained
    }
}

pub(super) struct Reliable {
    flow: Flow,
    tx: Tx,
    rx: Rx,
    reports: Vec<u8>,
    last_send: Instant,
}

impl Reliable {
    pub(super) fn new(flow: Flow) -> Self {
        Self {
            flow,
            tx: Tx::new(),
            rx: Rx::new(),
            reports: Vec::new(),
            last_send: Instant::now(),
        }
    }

    pub(super) fn room(&self) -> usize {
        self.tx.room()
    }

    pub(super) fn deadline(&self) -> Instant {
        let ping = self.last_send + KEEPALIVE;
        self.tx
            .deadline()
            .map_or(ping, |deadline| deadline.min(ping))
    }

    pub(super) async fn reliable(&mut self, frames: Vec<Vec<u8>>) -> io::Result<()> {
        let packets = self.tx.queue(frames, Instant::now())?.to_vec();
        self.last_send = Instant::now();
        self.flow.send(packets).await
    }

    pub(super) async fn datagram(&mut self, frame: Frame<'_>) -> io::Result<()> {
        let mut packet = Vec::new();
        self.tx.control(frame, &mut packet)?;
        self.last_send = Instant::now();
        self.flow.send(vec![packet]).await
    }

    pub(super) async fn tick(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let mut packets = Vec::new();
        self.tx.repairs(now, &mut packets)?;
        if packets.is_empty() && now >= self.last_send + KEEPALIVE {
            return self.datagram(Frame::Ping).await;
        }
        if !packets.is_empty() {
            self.last_send = now;
        }
        self.flow.send(packets).await
    }

    pub(super) async fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.flow.receive().await
    }

    pub(super) async fn delivered(
        &mut self,
        wire: &[u8],
        mut deliver: impl FnMut(Frame<'_>) -> io::Result<()>,
    ) -> io::Result<Delivery> {
        let (report, own) = stream_wire::separate(wire)?;
        if let Some(report) = report {
            self.tx.acknowledge(&report, Instant::now())?;
        }
        if own.is_empty() {
            return Ok(Delivery::default());
        }
        let mut rebuilt = VecDeque::new();
        let (direct, repair) = self.handle(own, &mut deliver, &mut rebuilt)?;
        let mut recovered = 0;
        while let Some(packet) = rebuilt.pop_front() {
            recovered += self.handle(&packet, &mut deliver, &mut rebuilt)?.0;
        }
        let mut packet = Vec::new();
        self.rx.tally().encode(&mut packet, &mut self.reports);
        self.flow.send(vec![packet]).await?;
        Ok(Delivery {
            direct,
            recovered,
            repair,
        })
    }

    fn handle(
        &mut self,
        wire: &[u8],
        mut deliver: impl FnMut(Frame<'_>) -> io::Result<()>,
        rebuilt: &mut VecDeque<Vec<u8>>,
    ) -> io::Result<(usize, bool)> {
        let (number, floor, mut frames) = stream_wire::packet(wire)?;
        if !self.rx.admit(number, floor)? {
            return Ok((0, false));
        }
        let mut data = 0;
        let mut repair = false;
        while !frames.rest().is_empty() {
            let recovered = match Frame::read(&mut frames)? {
                Frame::Member { index, distance } => number
                    .checked_sub(distance)
                    .and_then(|first| self.rx.member(first, index as usize, wire)),
                Frame::Repair {
                    first,
                    span,
                    count,
                    seed,
                    coded,
                } => {
                    repair = true;
                    self.rx.repair(first, span, count as usize, seed, coded)
                }
                frame => {
                    if let Frame::Data { id: ID, bytes, .. } = frame {
                        data += bytes.len();
                    }
                    deliver(frame)?;
                    None
                }
            };
            if let Some(recovered) = recovered {
                rebuilt.extend(recovered);
            }
        }
        Ok((data, repair))
    }

    fn acknowledged(&self) -> bool {
        self.tx.is_idle()
    }

    async fn drain(&mut self) -> io::Result<()> {
        timeout(PEER_IDLE, async {
            while !self.acknowledged() {
                let deadline = self.deadline();
                tokio::select! {
                    packet = self.receive() => { self.delivered(&packet?, check_reset).await?; }
                    () = sleep_until(deadline) => self.tick().await?,
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}

pub(super) async fn open(
    link: &Arc<Link>,
    target: &Address,
    tasks: &Tasks,
) -> io::Result<BoxStream> {
    let mut driver = Reliable::new(link.open()?);
    let mut control = Vec::new();
    Frame::Windows {
        stream: RECEIVE_WINDOW,
        connection: RECEIVE_WINDOW,
    }
    .write(&mut control)?;
    Frame::Open {
        id: ID,
        target: target.to_string().as_bytes(),
    }
    .write(&mut control)?;
    driver.reliable(vec![control]).await?;
    let (app, worker) = tokio::io::duplex(RECEIVE_WINDOW as usize);
    let progress = Arc::new(WriteProgress::default());
    let writer = WorkerProgress(Arc::clone(&progress));
    let (finish, requested) = oneshot::channel();
    let stop = tasks.child_token();
    let stopped = stop.clone();
    tasks.spawn_detached(async move {
        let (mut read, mut write) = tokio::io::split(worker);
        let result = tokio::select! {
            biased;
            () = stopped.cancelled() => Ok(()),
            result = run_tcp(&mut driver, &mut read, &mut write, &writer, requested) => result,
        };
        let result = if stopped.is_cancelled() {
            if writer.fin_queued.load(Ordering::Acquire) {
                driver.drain().await
            } else {
                driver.datagram(Frame::Reset { id: ID, code: 4 }).await
            }
        } else {
            result
        };
        writer.end(result.as_ref().err().map(io::Error::kind));
        if let Err(err) = result {
            tracing::debug!(%err, "Tsubasa stream ended");
        }
    });
    Ok(Box::new(Tcp {
        app,
        progress,
        finish: Some(finish),
        written: 0,
        stop,
    }))
}

#[derive(Default)]
struct Download {
    delivered: u64,
    reported: u64,
    fin: Option<u64>,
    segments: BTreeMap<u64, Bytes>,
    front: Bytes,
    closed: bool,
}

impl Download {
    fn has_gap(&self) -> bool {
        self.front.is_empty()
            && self
                .segments
                .first_key_value()
                .map(|(&offset, _)| offset)
                .or(self.fin)
                .is_some_and(|offset| offset > self.delivered)
    }

    fn add(&mut self, mut offset: u64, fin: bool, mut bytes: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid_data("invalid Tsubasa stream offset"))?;
        if end > self.reported + RECEIVE_WINDOW
            || self
                .fin
                .is_some_and(|last| end > last || (fin && last != end))
        {
            return Err(invalid_data(
                "Tsubasa peer exceeded the stream receive window",
            ));
        }
        if fin {
            self.fin = Some(end);
        }
        let committed = self.delivered + self.front.len() as u64;
        if end <= committed {
            return Ok(());
        }
        if offset < committed {
            bytes = bytes
                .get((committed - offset) as usize..)
                .ok_or_else(|| invalid_data("invalid Tsubasa overlapping data"))?;
            offset = committed;
        }
        if !bytes.is_empty() {
            if let Some((before, block)) = self.segments.range(..=offset).next_back()
                && *before + block.len() as u64 > offset
            {
                return if *before == offset && block.as_ref() == bytes {
                    Ok(())
                } else {
                    Err(invalid_data("overlapping Tsubasa stream ranges"))
                };
            }
            if self.segments.range(offset..end).next().is_some() {
                return Err(invalid_data("overlapping Tsubasa stream ranges"));
            }
            self.segments.insert(offset, Bytes::copy_from_slice(bytes));
        }
        Ok(())
    }

    fn advance(&mut self, count: usize) {
        self.front.advance(count);
        self.delivered += count as u64;
        if self.front.is_empty()
            && let Some(segment) = self.segments.remove(&self.delivered)
        {
            self.front = segment;
        }
    }

    fn credit(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.delivered - self.reported < CREDIT_STEP {
            return Ok(None);
        }
        self.reported = self.delivered;
        let limit = self.delivered + RECEIVE_WINDOW;
        let mut packet = Vec::new();
        Frame::Credit { id: 0, limit }.write(&mut packet)?;
        Frame::Credit { id: ID, limit }.write(&mut packet)?;
        Ok(Some(packet))
    }
}

struct Upload {
    stream: u64,
    connection: u64,
    offset: u64,
    stream_credit: bool,
    conn_credit: bool,
    finish_at: Option<u64>,
    closed: bool,
}

impl Upload {
    fn new() -> Self {
        Self {
            stream: DEFAULT_STREAM_WINDOW,
            connection: DEFAULT_CONN_WINDOW,
            offset: 0,
            stream_credit: false,
            conn_credit: false,
            finish_at: None,
            closed: false,
        }
    }

    fn available(&self, room: usize) -> usize {
        let credit = self.stream.min(self.connection).saturating_sub(self.offset);
        (room * PAYLOAD).min(usize::try_from(credit).unwrap_or(usize::MAX))
    }

    fn build(&mut self, data: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut frames = Vec::with_capacity(data.len().div_ceil(PAYLOAD));
        for bytes in data.chunks(PAYLOAD) {
            let mut frame = Vec::new();
            Frame::Data {
                id: ID,
                offset: self.offset,
                fin: false,
                bytes,
            }
            .write(&mut frame)?;
            self.offset += bytes.len() as u64;
            frames.push(frame);
        }
        Ok(frames)
    }

    fn grant(&mut self, frame: Frame<'_>) {
        match frame {
            Frame::Windows { stream, connection } => {
                if !self.stream_credit {
                    self.stream = stream;
                }
                if !self.conn_credit {
                    self.connection = connection;
                }
            }
            Frame::Credit { id: 0, limit } => {
                self.connection = self.connection.max(limit);
                self.conn_credit = true;
            }
            Frame::Credit { id: ID, limit } => {
                self.stream = self.stream.max(limit);
                self.stream_credit = true;
            }
            _ => {}
        }
    }
}

async fn run_tcp(
    connection: &mut Reliable,
    mut from_app: impl AsyncRead + Unpin,
    mut to_app: impl AsyncWrite + Unpin,
    progress: &WriteProgress,
    mut finish: oneshot::Receiver<u64>,
) -> io::Result<()> {
    let mut input = vec![0; connection.room() * PAYLOAD];
    let mut upload = Upload::new();
    let mut download = Download::default();
    let mut loss = ReceiveLoss::default();
    loop {
        download.advance(0);
        if upload.finish_at == Some(upload.offset) && !upload.closed && connection.room() > 0 {
            let mut frame = Vec::new();
            Frame::Data {
                id: ID,
                offset: upload.offset,
                fin: true,
                bytes: &[],
            }
            .write(&mut frame)?;
            connection.reliable(vec![frame]).await?;
            upload.closed = true;
            progress.fin_queued.store(true, Ordering::Release);
            progress.writer.wake();
        }
        if connection.room() > 0
            && let Some(credit) = download.credit()?
        {
            connection.reliable(vec![credit]).await?;
        }
        if !download.closed && download.fin == Some(download.delivered) {
            to_app.shutdown().await?;
            download.closed = true;
        }
        if download.closed && upload.closed && connection.acknowledged() {
            return Ok(());
        }
        let deadline = connection.deadline();
        let capacity = upload.available(connection.room()).min(input.len());
        tokio::select! {
            end = &mut finish, if upload.finish_at.is_none() => {
                upload.finish_at = Some(end.map_err(|_| io::ErrorKind::BrokenPipe)?);
            }
            count = from_app.read(input.get_mut(..capacity).unwrap_or_default()), if !upload.closed && capacity > 0 => {
                let count = count?;
                if count == 0 { return Ok(()); }
                connection.reliable(upload.build(input.get(..count).unwrap_or_default())?).await?;
                progress.queued.store(upload.offset, Ordering::Release);
                progress.writer.wake();
            }
            count = to_app.write(&download.front), if !download.front.is_empty() => {
                download.advance(count?);
            }
            packet = connection.receive() => {
                let delivery = connection.delivered(&packet?, |frame| {
                    check_reset(frame)?;
                    match frame {
                        Frame::Data { id: ID, offset, fin, bytes } => download.add(offset, fin, bytes),
                        _ => { upload.grant(frame); Ok(()) }
                    }
                }).await?;
                if loss.observe(Instant::now(), delivery, download.has_gap()) {
                    connection.flow.request_probe();
                }
            }
            () = sleep_until(deadline) => connection.tick().await?,
        }
    }
}

fn check_reset(frame: Frame<'_>) -> io::Result<()> {
    if let Frame::Reset { id: ID, code } = frame {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("Tsubasa peer reset stream ({code})"),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct WriteProgress {
    queued: AtomicU64,
    fin_queued: AtomicBool,
    terminal: OnceLock<Option<io::ErrorKind>>,
    writer: AtomicWaker,
}

impl WriteProgress {
    fn end(&self, error: Option<io::ErrorKind>) {
        if self.terminal.set(error).is_ok() {
            self.writer.wake();
        }
    }

    fn poll(&self, cx: &mut Context<'_>, reached: impl Fn() -> bool) -> Poll<io::Result<()>> {
        if reached() {
            return Poll::Ready(Ok(()));
        }
        self.writer.register(cx.waker());
        let terminal = self.terminal.get();
        if reached() {
            Poll::Ready(Ok(()))
        } else if let Some(kind) = terminal {
            Poll::Ready(Err(io::Error::from(
                kind.unwrap_or(io::ErrorKind::BrokenPipe),
            )))
        } else {
            Poll::Pending
        }
    }
}

struct WorkerProgress(Arc<WriteProgress>);

impl std::ops::Deref for WorkerProgress {
    type Target = WriteProgress;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for WorkerProgress {
    fn drop(&mut self) {
        self.end(Some(io::ErrorKind::ConnectionAborted));
    }
}

struct Tcp {
    app: DuplexStream,
    progress: Arc<WriteProgress>,
    finish: Option<oneshot::Sender<u64>>,
    written: u64,
    stop: CancellationToken,
}

impl Drop for Tcp {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = out.remaining();
        ready!(Pin::new(&mut this.app).poll_read(cx, out))?;
        if before != 0
            && before == out.remaining()
            && let Some(Some(kind)) = this.progress.terminal.get()
        {
            return Poll::Ready(Err(io::Error::from(*kind)));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.finish.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let written = ready!(Pin::new(&mut this.app).poll_write(cx, input))?;
        this.written += written as u64;
        Poll::Ready(Ok(written))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.progress.poll(cx, || {
            self.progress.queued.load(Ordering::Acquire) >= self.written
        })
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(finish) = this.finish.take() {
            let _ = finish.send(this.written);
        }
        this.progress
            .poll(cx, || this.progress.fin_queued.load(Ordering::Acquire))
    }
}

impl Stream for Tcp {
    concord_common::stream_policy!(default: all);
}
