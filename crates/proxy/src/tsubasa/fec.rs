use std::collections::BTreeMap;

pub(super) struct Repair<'a> {
    pub(super) seed: u32,
    pub(super) coded: &'a [u8],
}

fn product(mut lhs: u8, mut rhs: u8) -> u8 {
    let mut result = 0;
    while rhs != 0 {
        if rhs & 1 == 1 {
            result ^= lhs;
        }
        let high = lhs & 0x80 != 0;
        lhs <<= 1;
        if high {
            lhs ^= 0x1d;
        }
        rhs >>= 1;
    }
    result
}

fn invert(value: u8) -> u8 {
    let mut result = 1;
    let mut squared = value;
    for power in 0..8 {
        if power != 0 {
            result = product(result, squared);
        }
        squared = product(squared, squared);
    }
    result
}

fn add_scaled(target: &mut [u8], source: &[u8], scale: u8) {
    if scale == 0 {
        return;
    }
    if scale == 1 {
        for (target, source) in target.iter_mut().zip(source) {
            *target ^= *source;
        }
        return;
    }
    let table: [u8; 256] = std::array::from_fn(|idx| product(idx as u8, scale));
    for (target, source) in target.iter_mut().zip(source) {
        *target ^= table.get(usize::from(*source)).copied().unwrap_or_default();
    }
}

#[derive(Clone, Copy)]
pub(super) enum Coefficients {
    Datagram,
    Stream,
}

fn coefficients(seed: u32, mode: Coefficients) -> impl Iterator<Item = u8> {
    const STEP: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut state = (u64::from(seed) << 1) | 1;
    let mut mix_state = u64::from(seed).wrapping_mul(STEP);
    let mut mixed = 0;
    let mut remaining = 0;
    std::iter::from_fn(move || {
        Some(match mode {
            Coefficients::Datagram => {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state as u8).max(1)
            }
            Coefficients::Stream => {
                if remaining == 0 {
                    mix_state = mix_state.wrapping_add(STEP);
                    let bits = (mix_state ^ (mix_state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    let bits = (bits ^ (bits >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    mixed = bits ^ (bits >> 31);
                    remaining = 8;
                }
                let value = (mixed as u8).max(1);
                mixed >>= 8;
                remaining -= 1;
                value
            }
        })
    })
}

fn add_symbol(coded: &mut [u8], bytes: &[u8], scale: u8) {
    let Some((length, payload)) = coded.split_at_mut_checked(2) else {
        return;
    };
    add_scaled(length, &(bytes.len() as u16).to_be_bytes(), scale);
    add_scaled(payload, bytes, scale);
}

pub(super) fn encode(sources: &[&[u8]], seed: u32, mode: Coefficients, out: &mut Vec<u8>) {
    out.clear();
    let width = sources.iter().map(|item| item.len()).max().unwrap_or(0);
    out.resize(width + 2, 0);
    for (source, scale) in sources.iter().zip(coefficients(seed, mode)) {
        add_symbol(out, source, scale);
    }
}

struct Row {
    weights: Vec<u8>,
    symbol: Vec<u8>,
}

impl Row {
    fn subtract(&mut self, other: &Self, scale: u8) {
        add_scaled(&mut self.weights, &other.weights, scale);
        add_scaled(&mut self.symbol, &other.symbol, scale);
    }

    fn normalize(&mut self, divisor: u8) {
        if divisor != 1 {
            let scale = invert(divisor);
            for byte in self.weights.iter_mut().chain(&mut self.symbol) {
                *byte = product(*byte, scale);
            }
        }
    }
}

pub(super) fn recover(
    known: &[Option<&[u8]>],
    repairs: &[Repair<'_>],
    mode: Coefficients,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let missing: Vec<_> = known
        .iter()
        .enumerate()
        .filter_map(|(idx, data)| data.is_none().then_some(idx))
        .collect();
    if missing.is_empty() {
        return Some(Vec::new());
    }
    if repairs.len() < missing.len() {
        return None;
    }
    let width = repairs.first()?.coded.len();
    let mut pivots: BTreeMap<usize, Row> = BTreeMap::new();
    for repair in repairs.iter().filter(|repair| repair.coded.len() == width) {
        let mut row = Row {
            weights: Vec::with_capacity(missing.len()),
            symbol: repair.coded.to_vec(),
        };
        for (source, scale) in known.iter().zip(coefficients(repair.seed, mode)) {
            match source {
                Some(source) => add_symbol(&mut row.symbol, source, scale),
                None => row.weights.push(scale),
            }
        }
        for (&column, known) in &pivots {
            let scale = *row.weights.get(column)?;
            row.subtract(known, scale);
        }
        let Some((column, &weight)) = row
            .weights
            .iter()
            .enumerate()
            .find(|(_, weight)| **weight != 0)
        else {
            continue;
        };
        row.normalize(weight);
        for known in pivots.values_mut() {
            let scale = *known.weights.get(column)?;
            known.subtract(&row, scale);
        }
        pivots.insert(column, row);
        if pivots.len() == missing.len() {
            return missing
                .into_iter()
                .zip(pivots.into_values())
                .map(|(idx, row)| {
                    let (length, bytes) = row.symbol.split_at_checked(2)?;
                    let length = usize::from(u16::from_be_bytes(length.try_into().ok()?));
                    Some((idx, bytes.get(..length)?.to_vec()))
                })
                .collect();
        }
    }
    None
}
