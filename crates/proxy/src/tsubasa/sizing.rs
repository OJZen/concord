use std::io;
use std::time::Duration;

use tokio::time::Instant;

use super::codec::Reader;

#[cfg(test)]
mod tests;

pub(super) const PROBE_REQUEST: u8 = 0x04;
pub(super) const PROBE: u8 = 0x05;
const SIZES: u8 = 0x11;
const MAX_WIRE: u16 = 1452;
const ANCHOR_SIZES: [u16; 12] = [
    576, 704, 896, 1152, 1232, 1264, 1296, 1328, 1360, 1392, 1424, MAX_WIRE,
];
const SWEEP_START: u16 = 1232;
const SWEEP_STEP: u16 = 32;
const PROBE_COUNT: u8 = 3;
const CONFIRM_COUNT: u8 = 9;
const CONTROL_MINIMUM: u8 = 8;
pub(super) const ROUND_TIMEOUT: Duration = Duration::from_millis(600);
const CALIBRATION_INTERVAL: Duration = Duration::from_secs(5 * 60);
const CALIBRATION_RETRY: Duration = Duration::from_secs(15);
const DECLARATION_RETRY: Duration = Duration::from_millis(250);
const DECLARATION_MAX_RETRY: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Unanswered,
    Passed,
    Dropped,
}

struct Sample {
    size: u16,
    evidence: Evidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    low: u16,
    high: u16,
    max: u16,
}

impl Shape {
    fn from_samples(samples: &[Sample]) -> Option<Self> {
        let top = samples
            .iter()
            .rposition(|sample| sample.evidence == Evidence::Passed)?;
        let max = samples.get(top)?.size;
        let mut missing = samples
            .iter()
            .take(top)
            .enumerate()
            .filter_map(|(index, sample)| (sample.evidence == Evidence::Dropped).then_some(index));
        let (low, high) = if let Some(first) = missing.next() {
            let last = missing.next_back().unwrap_or(first);
            let low = first
                .checked_sub(1)
                .and_then(|previous| samples.get(previous))
                .map_or(ANCHOR_SIZES[0], |previous| previous.size + 1);
            (low, samples.get(last + 1)?.size - 1)
        } else {
            (0, 0)
        };
        Some(Self { low, high, max })
    }
}

struct Round {
    samples: Vec<Sample>,
    confirmation: Option<Confirmation>,
}

struct Confirmation {
    index: usize,
    control: u16,
    control_received: u8,
    target_received: bool,
}

pub(super) struct Calibration {
    shape: Shape,
    version: u16,
    declare_at: Option<Instant>,
    declare_retry: Duration,
    probe_at: Instant,
    probe_retry: Duration,
    probe_advanced: bool,
    prompt_at: Instant,
    prompt_delay: Duration,
    round_id: u32,
    round: Option<Round>,
    sweep_offset: u16,
    loss_edges: Option<(u16, u16)>,
}

impl Calibration {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            shape: Shape {
                low: 0,
                high: 0,
                max: MAX_WIRE,
            },
            version: 0,
            declare_at: None,
            declare_retry: DECLARATION_RETRY,
            probe_at: now,
            probe_retry: CALIBRATION_RETRY,
            probe_advanced: false,
            prompt_at: now,
            prompt_delay: CALIBRATION_RETRY,
            round_id: 0,
            round: None,
            sweep_offset: SWEEP_STEP / 2,
            loss_edges: None,
        }
    }

    pub(super) fn deadline(&self) -> Instant {
        self.declare_at
            .map_or(self.probe_at, |at| at.min(self.probe_at))
    }

    pub(super) fn request_probe(&mut self, now: Instant) -> bool {
        let earlier = now.max(self.prompt_at);
        if self.round.is_some() || earlier >= self.probe_at {
            return false;
        }
        self.probe_at = earlier;
        self.probe_advanced = true;
        true
    }

    pub(super) fn seen(&mut self, fields: &[u8]) {
        let [hi, lo] = self.version.to_be_bytes();
        if self.declare_at.is_some() && fields.as_chunks::<3>().0.contains(&[SIZES, hi, lo]) {
            self.declare_at = None;
        }
    }

    pub(super) fn append_declaration(&self, fields: &mut Vec<u8>) {
        if self.declare_at.is_some() {
            fields.extend([SIZES, 8]);
            fields.extend(self.version.to_be_bytes());
            fields.extend(self.shape.low.to_be_bytes());
            fields.extend(self.shape.high.to_be_bytes());
            fields.extend(self.shape.max.to_be_bytes());
        }
    }

    pub(super) fn probe(&mut self, frame: &[u8], wire_len: usize) -> io::Result<()> {
        let Some(round) = &mut self.round else {
            return Ok(());
        };
        let mut fields = Reader::new(frame);
        let id = fields.u32()?;
        let size = fields.u16()?;
        if id != self.round_id || usize::from(size) != wire_len {
            return Ok(());
        }
        if let Some(confirm) = &mut round.confirmation {
            if size == confirm.control {
                confirm.control_received = confirm.control_received.saturating_add(1);
            } else if round
                .samples
                .get(confirm.index)
                .is_some_and(|sample| sample.size == size)
            {
                confirm.target_received = true;
            }
        } else if let Ok(index) = round
            .samples
            .binary_search_by_key(&size, |sample| sample.size)
            && let Some(sample) = round.samples.get_mut(index)
        {
            sample.evidence = Evidence::Passed;
        }
        Ok(())
    }

    pub(super) fn write_due(&mut self, now: Instant, out: &mut Vec<u8>) {
        out.clear();
        if self.declare_at.is_some_and(|at| at <= now) {
            out.push(0x80);
            self.append_declaration(out);
            let fields_len = (out.len() - 1) as u16;
            out.extend(fields_len.to_be_bytes());
            self.declare_at = Some(now + self.declare_retry);
            self.declare_retry = (self.declare_retry * 2).min(DECLARATION_MAX_RETRY);
            return;
        }
        if now < self.probe_at {
            return;
        }
        let Some(round) = self.round.take() else {
            self.start_sweep(now, out);
            return;
        };
        self.complete_round(now, round, out);
    }

    pub(super) fn retry_probe(&mut self, now: Instant) {
        self.round = None;
        self.probe_at = now + self.probe_retry;
        self.prompt_at = self.prompt_at.max(self.probe_at);
        self.probe_retry = (self.probe_retry * 2).min(CALIBRATION_INTERVAL);
    }

    fn complete_round(&mut self, now: Instant, mut round: Round, out: &mut Vec<u8>) {
        if let Some(confirm) = round.confirmation.take()
            && let Some(sample) = round.samples.get_mut(confirm.index)
        {
            if confirm.target_received {
                sample.evidence = Evidence::Passed;
            } else if confirm.control_received >= CONTROL_MINIMUM {
                sample.evidence = Evidence::Dropped;
            } else {
                self.retry_probe(now);
                return;
            }
        }

        let Some(control) = round
            .samples
            .iter()
            .find(|sample| sample.evidence == Evidence::Passed)
        else {
            self.retry_probe(now);
            return;
        };
        if let Some((index, target)) = round
            .samples
            .iter()
            .enumerate()
            .find(|(_, sample)| sample.evidence == Evidence::Unanswered)
        {
            let control = control.size;
            let target = target.size;
            round.confirmation = Some(Confirmation {
                index,
                control,
                control_received: 0,
                target_received: false,
            });
            let specs = (0..2 * CONFIRM_COUNT)
                .map(|index| (if index % 2 == 0 { target } else { control }, 1));
            self.start_round(now, round, out, specs);
            return;
        }

        self.probe_at = now + CALIBRATION_INTERVAL;
        self.probe_retry = CALIBRATION_RETRY;
        let mut dropped = round
            .samples
            .iter()
            .filter(|sample| sample.evidence == Evidence::Dropped);
        self.loss_edges = dropped
            .next()
            .map(|first| (first.size, dropped.next_back().unwrap_or(first).size));
        let changed = Shape::from_samples(&round.samples).filter(|shape| *shape != self.shape);
        if let Some(shape) = changed {
            tracing::debug!(?shape, "Tsubasa calibrated incoming UDP packet sizes");
            self.shape = shape;
            self.version = self.version.wrapping_add(1);
            self.declare_at = Some(now);
            self.declare_retry = DECLARATION_RETRY;
        }
        self.prompt_delay = if std::mem::take(&mut self.probe_advanced) && changed.is_none() {
            (self.prompt_delay * 2).min(CALIBRATION_INTERVAL)
        } else {
            CALIBRATION_RETRY
        };
        self.prompt_at = now + self.prompt_delay;
    }

    fn start_sweep(&mut self, now: Instant, out: &mut Vec<u8>) {
        let mut sizes = ANCHOR_SIZES.to_vec();
        sizes.extend((SWEEP_START + self.sweep_offset..MAX_WIRE).step_by(usize::from(SWEEP_STEP)));
        self.sweep_offset = self.sweep_offset % (SWEEP_STEP - 1) + 1;
        if let Some((first, last)) = self.loss_edges {
            sizes.extend([first, last]);
        }
        sizes.sort_unstable();
        sizes.dedup();
        let round = Round {
            samples: sizes
                .iter()
                .map(|&size| Sample {
                    size,
                    evidence: Evidence::Unanswered,
                })
                .collect(),
            confirmation: None,
        };
        self.start_round(
            now,
            round,
            out,
            sizes.into_iter().map(|size| (size, PROBE_COUNT)),
        );
    }

    fn start_round(
        &mut self,
        now: Instant,
        round: Round,
        out: &mut Vec<u8>,
        specs: impl ExactSizeIterator<Item = (u16, u8)>,
    ) {
        self.round_id = self.round_id.wrapping_add(1);
        self.round = Some(round);
        self.probe_at = now + ROUND_TIMEOUT;
        out.push(PROBE_REQUEST);
        out.extend(self.round_id.to_be_bytes());
        out.push(specs.len() as u8);
        for (size, count) in specs {
            out.extend(size.to_be_bytes());
            out.push(count);
        }
    }
}
