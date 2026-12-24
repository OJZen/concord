use std::io;

use super::codec::{Reader, put_varint};
use crate::util::invalid_data;

const DATA: u8 = 0x01;
const CREDIT: u8 = 0x03;
const RESET: u8 = 0x04;
const OPEN: u8 = 0x05;
const PING: u8 = 0x06;
const REPAIR: u8 = 0x07;
const ACK_FREQUENCY: u8 = 0x09;
const DATAGRAM: u8 = 0x0a;
const MEMBER: u8 = 0x0b;
const TALLY: u8 = 0x0d;
const WINDOWS: u8 = 0x0e;
const GONE: u8 = 0x0f;

#[derive(Clone, Copy)]
pub(super) enum Frame<'a> {
    Data {
        id: u64,
        offset: u64,
        fin: bool,
        bytes: &'a [u8],
    },
    Credit {
        id: u64,
        limit: u64,
    },
    Reset {
        id: u64,
        code: u8,
    },
    Open {
        id: u64,
        target: &'a [u8],
    },
    Ping,
    Repair {
        first: u64,
        span: u64,
        count: u64,
        seed: u32,
        coded: &'a [u8],
    },
    AckFrequency,
    Datagram {
        id: u64,
        bytes: &'a [u8],
    },
    Member {
        index: u64,
        distance: u64,
    },
    Windows {
        stream: u64,
        connection: u64,
    },
}

impl<'a> Frame<'a> {
    pub(super) fn read(input: &mut Reader<'a>) -> io::Result<Self> {
        Ok(match input.byte()? {
            DATA => Self::Data {
                fin: input.byte()? & 1 != 0,
                id: input.varint()?,
                offset: input.varint()?,
                bytes: input.var_bytes()?,
            },
            CREDIT => Self::Credit {
                id: input.varint()?,
                limit: input.varint()?,
            },
            RESET => Self::Reset {
                id: input.varint()?,
                code: input.byte()?,
            },
            OPEN => {
                let id = input.varint()?;
                let len = usize::from(input.byte()?);
                Self::Open {
                    id,
                    target: input.take(len)?,
                }
            }
            PING => Self::Ping,
            REPAIR => Self::Repair {
                first: input.varint()?,
                span: input.varint()?,
                count: input.varint()?,
                seed: input.u32()?,
                coded: input.var_bytes()?,
            },
            ACK_FREQUENCY => {
                for _ in 0..3 {
                    input.varint()?;
                }
                Self::AckFrequency
            }
            DATAGRAM => Self::Datagram {
                id: input.varint()?,
                bytes: input.var_bytes()?,
            },
            MEMBER => Self::Member {
                index: input.varint()?,
                distance: input.varint()?,
            },
            WINDOWS => Self::Windows {
                stream: input.varint()?,
                connection: input.varint()?,
            },
            _ => return Err(invalid_data("unknown Tsubasa stream frame")),
        })
    }

    pub(super) fn write(self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Data {
                id,
                offset,
                fin,
                bytes,
            } => {
                out.extend([DATA, u8::from(fin)]);
                put_varint(out, id);
                put_varint(out, offset);
                put_varint(out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Self::Credit { id, limit } => {
                out.push(CREDIT);
                put_varint(out, id);
                put_varint(out, limit);
            }
            Self::Reset { id, code } => {
                out.push(RESET);
                put_varint(out, id);
                out.push(code);
            }
            Self::Open { id, target } => {
                let len = u8::try_from(target.len())
                    .map_err(|_| invalid_data("Tsubasa stream address is too long"))?;
                out.push(OPEN);
                put_varint(out, id);
                out.push(len);
                out.extend_from_slice(target);
            }
            Self::Ping => out.push(PING),
            Self::Repair {
                first,
                span,
                count,
                seed,
                coded,
            } => {
                out.push(REPAIR);
                put_varint(out, first);
                put_varint(out, span);
                put_varint(out, count);
                out.extend(seed.to_be_bytes());
                put_varint(out, coded.len() as u64);
                out.extend_from_slice(coded);
            }
            Self::Datagram { id, bytes } => {
                out.push(DATAGRAM);
                put_varint(out, id);
                put_varint(out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Self::Member { index, distance } => {
                out.push(MEMBER);
                put_varint(out, index);
                put_varint(out, distance);
            }
            Self::Windows { stream, connection } => {
                out.push(WINDOWS);
                put_varint(out, stream);
                put_varint(out, connection);
            }
            Self::AckFrequency => return Err(invalid_data("cannot encode this Tsubasa frame")),
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct StripeReport {
    pub(super) first: u64,
    pub(super) state: StripeState,
}

#[derive(Clone, Copy)]
pub(super) enum StripeState {
    Complete,
    Partial { sources: u64, repairs: u64 },
}

pub(super) struct Tally {
    pub(super) largest: u64,
    pub(super) settled: u64,
    pub(super) next: u64,
    pub(super) more: bool,
    pub(super) stripes: Vec<StripeReport>,
}

impl Tally {
    fn read(input: &mut Reader<'_>) -> io::Result<Self> {
        let largest = input.varint()?;
        let limit = largest
            .checked_add(1)
            .ok_or_else(|| invalid_data("invalid Tsubasa tally"))?;
        let settled = limit
            .checked_sub(input.varint()?)
            .ok_or_else(|| invalid_data("invalid Tsubasa tally"))?;
        let next = limit
            .checked_sub(input.varint()?)
            .ok_or_else(|| invalid_data("invalid Tsubasa tally"))?;
        let state = input.varint()?;
        let count = state >> 1;
        if count > 32 {
            return Err(invalid_data("too many Tsubasa stripe reports"));
        }
        let mut previous = largest;
        let mut stripes = Vec::with_capacity(count as usize);
        for position in 0..count {
            let delta = input.varint()?;
            let first = if position == 0 {
                previous.checked_sub(delta)
            } else {
                previous.checked_add(delta).filter(|_| delta != 0)
            }
            .filter(|first| (1..=largest).contains(first))
            .ok_or_else(|| invalid_data("invalid Tsubasa stripe report"))?;
            previous = first;
            let state = match input.varint()? {
                0 => StripeState::Complete,
                count @ 1..=257 => StripeState::Partial {
                    sources: count - 1,
                    repairs: input.varint()?,
                },
                _ => return Err(invalid_data("invalid Tsubasa stripe source count")),
            };
            stripes.push(StripeReport { first, state });
        }
        Ok(Self {
            largest,
            settled,
            next,
            more: state & 1 != 0,
            stripes,
        })
    }

    pub(super) fn encode(&self, envelope: &mut Vec<u8>, report: &mut Vec<u8>) {
        report.clear();
        report.push(TALLY);
        put_varint(report, self.largest);
        put_varint(report, self.largest + 1 - self.settled);
        put_varint(report, self.largest + 1 - self.next);
        put_varint(
            report,
            ((self.stripes.len() as u64) << 1) | u64::from(self.more),
        );
        let mut previous = self.largest;
        for stripe in &self.stripes {
            put_varint(report, previous.abs_diff(stripe.first));
            previous = stripe.first;
            match stripe.state {
                StripeState::Complete => report.push(0),
                StripeState::Partial { sources, repairs } => {
                    put_varint(report, sources + 1);
                    put_varint(report, repairs);
                }
            }
        }
        envelope.push(0);
        put_varint(envelope, report.len() as u64);
        envelope.extend_from_slice(report);
    }
}

pub(super) fn separate(input: &[u8]) -> io::Result<(Option<Tally>, &[u8])> {
    let Some(report) = input.strip_prefix(&[0]) else {
        return Ok((None, input));
    };
    let mut envelope = Reader::new(report);
    let mut report = Reader::new(envelope.var_bytes()?);
    let tally = match report.byte()? {
        TALLY => Tally::read(&mut report)?,
        GONE => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Tsubasa peer lost the stream session",
            ));
        }
        _ => return Err(invalid_data("invalid Tsubasa stream report")),
    };
    if !report.rest().is_empty() {
        return Err(invalid_data("extra Tsubasa stream report data"));
    }
    Ok((Some(tally), envelope.rest()))
}

pub(super) fn packet(input: &[u8]) -> io::Result<(u64, u64, Reader<'_>)> {
    let mut frames = Reader::new(input);
    let number = frames.varint()?;
    let floor = number
        .checked_sub(frames.varint()?)
        .filter(|floor| *floor != 0)
        .ok_or_else(|| invalid_data("invalid Tsubasa packet watermark"))?;
    Ok((number, floor, frames))
}
