use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::time::Duration;

use tokio::time::Instant;

use super::codec::put_varint;
use super::fec::{self, Coefficients, Repair};
use super::secure::random_id;
use super::stream_wire::{Frame, StripeReport, StripeState, Tally};
use crate::util::invalid_data;

pub(super) const STRIPE_SIZE: usize = 64;
const MAX_STRIPE_SIZE: usize = 256;
const RECEIVED_SPAN: u64 = 4 * STRIPE_SIZE as u64 * 64;
const MAX_REPORT: usize = 32;
const SETTLE_DELAY: Duration = Duration::from_millis(5);
const MAX_IN_FLIGHT: usize = 4 * STRIPE_SIZE;
const REPAIR_INITIAL: Duration = Duration::from_millis(250);
const REPAIR_MAX: Duration = Duration::from_secs(4);

pub(super) struct Tx {
    next: u64,
    queued: usize,
    stripes: VecDeque<Sent>,
}

struct Sent {
    first: u64,
    packets: Vec<Vec<u8>>,
    held: usize,
    deadline: Instant,
    retry: Duration,
}

impl Tx {
    pub(super) fn new() -> Self {
        Self {
            next: 1,
            queued: 0,
            stripes: VecDeque::new(),
        }
    }

    pub(super) fn room(&self) -> usize {
        (MAX_IN_FLIGHT - self.queued).min(STRIPE_SIZE)
    }

    pub(super) fn is_idle(&self) -> bool {
        self.stripes.is_empty()
    }

    fn header(&mut self, floor: u64, out: &mut Vec<u8>) -> io::Result<u64> {
        let number = self.next;
        self.next = number
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Tsubasa stream packet counter exhausted"))?;
        out.clear();
        put_varint(out, number);
        put_varint(out, number - floor);
        Ok(number)
    }

    fn floor(&self) -> u64 {
        self.stripes
            .front()
            .map_or(self.next, |stripe| stripe.first)
    }

    pub(super) fn queue(&mut self, payloads: Vec<Vec<u8>>, now: Instant) -> io::Result<&[Vec<u8>]> {
        if payloads.is_empty() || payloads.len() > self.room() {
            return Err(invalid_data("invalid Tsubasa outgoing stripe size"));
        }
        let first = self.next;
        let floor = self.floor();
        let mut packets = Vec::with_capacity(payloads.len());
        for (index, payload) in payloads.into_iter().enumerate() {
            let mut packet = Vec::with_capacity(payload.len() + 24);
            let number = self.header(floor, &mut packet)?;
            packet.extend(payload);
            Frame::Member {
                index: index as u64,
                distance: number - first,
            }
            .write(&mut packet)?;
            packets.push(packet);
        }
        self.queued += packets.len();
        self.stripes.push_back(Sent {
            first,
            packets,
            held: 0,
            deadline: now + REPAIR_INITIAL,
            retry: REPAIR_INITIAL,
        });
        self.stripes
            .back()
            .map(|stripe| stripe.packets.as_slice())
            .ok_or_else(|| invalid_data("missing Tsubasa outgoing stripe"))
    }

    pub(super) fn control(&mut self, frame: Frame<'_>, out: &mut Vec<u8>) -> io::Result<()> {
        self.header(self.floor(), out)?;
        frame.write(out)
    }

    pub(super) fn acknowledge(&mut self, tally: &Tally, now: Instant) -> io::Result<()> {
        if tally.largest >= self.next {
            return Err(invalid_data("Tsubasa acknowledged an unsent packet"));
        }
        self.stripes.retain_mut(|stripe| {
            let count = stripe.packets.len();
            if tally.next >= stripe.first + count as u64 {
                self.queued -= count;
                return false;
            }
            if let Some(report) = tally.stripes.iter().find(|item| item.first == stripe.first) {
                match report.state {
                    StripeState::Complete => {
                        self.queued -= count;
                        return false;
                    }
                    StripeState::Partial { sources, repairs } => {
                        let held = (sources.saturating_mul(2).saturating_add(repairs))
                            .min(2 * count as u64) as usize;
                        if held > stripe.held {
                            stripe.held = held;
                            stripe.deadline = now + REPAIR_INITIAL;
                            stripe.retry = REPAIR_INITIAL;
                        }
                    }
                }
            }
            true
        });
        Ok(())
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.stripes.iter().map(|stripe| stripe.deadline).min()
    }

    pub(super) fn repairs(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        let floor = self.floor();
        let mut next = self.next;
        for stripe in self
            .stripes
            .iter_mut()
            .filter(|stripe| stripe.deadline <= now)
        {
            let sources: Vec<_> = stripe
                .packets
                .iter()
                .flat_map(|packet| {
                    let (a, b) = packet.split_at(packet.len().div_ceil(2));
                    [a, b]
                })
                .collect();
            let count = stripe.packets.len();
            let due = (2 * count)
                .saturating_sub(stripe.held)
                .clamp(1, STRIPE_SIZE);
            let mut coded = Vec::new();
            for _ in 0..due {
                let seed = random_id()?;
                fec::encode(&sources, seed, Coefficients::Stream, &mut coded);
                let mut packet = Vec::with_capacity(coded.len() + 32);
                put_varint(&mut packet, next);
                put_varint(&mut packet, next - floor);
                next = next
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("Tsubasa stream packet counter exhausted"))?;
                Frame::Repair {
                    first: stripe.first,
                    span: count as u64 - 1,
                    count: count as u64,
                    seed,
                    coded: &coded,
                }
                .write(&mut packet)?;
                out.push(packet);
            }
            stripe.retry = (stripe.retry * 2).min(REPAIR_MAX);
            stripe.deadline = now + stripe.retry;
        }
        self.next = next;
        Ok(())
    }
}

pub(super) struct Rx {
    floor: u64,
    next: u64,
    largest: u64,
    settled: u64,
    arrivals: VecDeque<(u64, Instant)>,
    received: BTreeSet<u64>,
    stripes: BTreeMap<u64, Received>,
}

#[derive(Default)]
struct Received {
    parts: BTreeMap<usize, Vec<u8>>,
    repairs: BTreeMap<u32, Vec<u8>>,
    shape: Option<(usize, usize)>,
    complete: bool,
}

impl Rx {
    pub(super) fn new() -> Self {
        Self {
            floor: 1,
            next: 1,
            largest: 0,
            settled: 1,
            arrivals: VecDeque::new(),
            received: BTreeSet::new(),
            stripes: BTreeMap::new(),
        }
    }

    pub(super) fn admit(&mut self, number: u64, floor: u64) -> io::Result<bool> {
        if number - floor > RECEIVED_SPAN || number > self.largest.saturating_add(RECEIVED_SPAN) {
            return Err(invalid_data("Tsubasa stream receive window exceeded"));
        }
        if floor > self.floor {
            self.received = self.received.split_off(&floor);
            self.stripes = self.stripes.split_off(&floor);
            self.floor = floor;
            self.next = self.next.max(floor);
        }
        if number < self.next || !self.received.insert(number) {
            return Ok(false);
        }
        while self.received.remove(&self.next) {
            self.next += 1;
        }
        if number > self.largest {
            self.largest = number;
            self.arrivals.push_back((number, Instant::now()));
        }
        Ok(true)
    }

    pub(super) fn member(&mut self, first: u64, index: usize, wire: &[u8]) -> Option<Vec<Vec<u8>>> {
        if first < self.floor || index >= MAX_STRIPE_SIZE {
            return None;
        }
        let stripe = self.stripes.entry(first).or_default();
        if !stripe.complete {
            stripe.parts.entry(index).or_insert_with(|| wire.to_vec());
        }
        stripe.recover()
    }

    pub(super) fn repair(
        &mut self,
        first: u64,
        span: u64,
        count: usize,
        seed: u32,
        coded: &[u8],
    ) -> Option<Vec<Vec<u8>>> {
        if first < self.floor
            || first > self.largest
            || !(1..=MAX_STRIPE_SIZE).contains(&count)
            || span >= 4 * MAX_STRIPE_SIZE as u64
            || count as u64 > span + 1
            || coded.len() < 2
        {
            return None;
        }
        let stripe = self.stripes.entry(first).or_default();
        if stripe.complete
            || *stripe.shape.get_or_insert((count, coded.len())) != (count, coded.len())
        {
            return None;
        }
        if stripe.repairs.len() < count * 2 + 8 {
            stripe.repairs.entry(seed).or_insert_with(|| coded.to_vec());
        }
        stripe.recover()
    }

    pub(super) fn tally(&mut self) -> Tally {
        let now = Instant::now();
        while self
            .arrivals
            .front()
            .is_some_and(|(_, at)| now.duration_since(*at) >= SETTLE_DELAY)
        {
            if let Some((number, _)) = self.arrivals.pop_front() {
                self.settled = self.settled.max(number + 1);
            }
        }
        self.settled = self.settled.max(self.next.min(self.largest + 1));
        let stripes = self
            .stripes
            .iter()
            .filter(|(_, stripe)| !stripe.complete)
            .take(MAX_REPORT)
            .map(|(&first, stripe)| StripeReport {
                first,
                state: StripeState::Partial {
                    sources: stripe.parts.len() as u64,
                    repairs: stripe.repairs.len() as u64,
                },
            });
        let mut reported: Vec<_> = stripes
            .chain(
                self.stripes
                    .iter()
                    .filter(|(_, stripe)| stripe.complete)
                    .take(MAX_REPORT)
                    .map(|(&first, _)| StripeReport {
                        first,
                        state: StripeState::Complete,
                    }),
            )
            .collect();
        reported.sort_unstable_by_key(|stripe| stripe.first);
        reported.truncate(MAX_REPORT);
        Tally {
            largest: self.largest,
            settled: self.settled,
            next: self.next.min(self.largest + 1),
            more: self.stripes.len() > reported.len(),
            stripes: reported,
        }
    }
}

impl Received {
    fn recover(&mut self) -> Option<Vec<Vec<u8>>> {
        let (count, _) = self.shape?;
        if self.complete || self.repairs.len() < 2 * count.saturating_sub(self.parts.len()) {
            return None;
        }
        let sources: Vec<_> = (0..count)
            .flat_map(|index| {
                let Some(data) = self.parts.get(&index) else {
                    return [None, None];
                };
                let (a, b) = data.split_at(data.len().div_ceil(2));
                [Some(a), Some(b)]
            })
            .collect();
        let repairs: Vec<_> = self
            .repairs
            .iter()
            .map(|(&seed, coded)| Repair { seed, coded })
            .collect();
        let fragments = fec::recover(&sources, &repairs, Coefficients::Stream)?;
        self.complete = true;
        self.parts.clear();
        self.repairs.clear();
        let mut packets = Vec::new();
        for [(_, a), (_, b)] in fragments.as_chunks::<2>().0 {
            let mut packet = Vec::with_capacity(a.len() + b.len());
            packet.extend_from_slice(a);
            packet.extend_from_slice(b);
            packets.push(packet);
        }
        Some(packets)
    }
}
