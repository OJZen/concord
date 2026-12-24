use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use tokio::time::{Instant, timeout_at};

use super::carrier::Carrier;
use super::codec::Reader;
use super::fec::{self, Coefficients, Repair};
use super::secure::{Keys, random_id, upgrade};
use crate::util::invalid_data;

const KEM: u8 = 0x0e;
const SYMBOL: usize = 89;
const CIPHERTEXT: usize = 1088;
const TIMEOUT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(250);

fn error(_: aws_lc_rs::error::Unspecified) -> io::Error {
    io::Error::other("Tsubasa ML-KEM exchange failed")
}

struct Flight {
    frames: Vec<Vec<u8>>,
}

impl Flight {
    fn new(public: &[u8]) -> io::Result<Self> {
        let n = public.len().div_ceil(SYMBOL);
        let mut full = public.to_vec();
        full.resize(n * SYMBOL, 0);
        let parts: Vec<_> = full
            .as_chunks::<SYMBOL>()
            .0
            .iter()
            .map(<[u8; SYMBOL]>::as_slice)
            .collect();
        let mut frames = Vec::with_capacity(n * 2);
        for (idx, symbol) in parts.iter().enumerate() {
            frames.push(frame(1, n as u8, idx as u8, 0, symbol)?);
        }
        let mut coded = Vec::new();
        for _ in 0..n {
            let seed = random_id()?;
            fec::encode(&parts, seed, Coefficients::Datagram, &mut coded);
            frames.push(frame(2, n as u8, 0, seed, &coded)?);
        }
        Ok(Self { frames })
    }

    async fn send(&self, wire: &mut Carrier, keys: &mut Keys, out: &mut Vec<u8>) -> io::Result<()> {
        for frame in &self.frames {
            keys.seal(out, frame)?;
            wire.send(out).await?;
        }
        Ok(())
    }
}

fn frame(kind: u8, count: u8, idx: u8, seed: u32, symbol: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = vec![KEM, kind, count, idx];
    bytes.extend(seed.to_be_bytes());
    bytes.push(symbol.len() as u8);
    bytes.extend_from_slice(symbol);
    bytes.resize(100 + (random_id()? % 153) as usize, 0);
    Ok(bytes)
}

struct Reply {
    symbols: Vec<Option<Vec<u8>>>,
    repairs: BTreeMap<u32, Vec<u8>>,
}

impl Reply {
    fn new() -> Self {
        Self {
            symbols: vec![None; CIPHERTEXT.div_ceil(SYMBOL)],
            repairs: BTreeMap::new(),
        }
    }

    fn have(&self) -> usize {
        self.repairs.len()
            + self
                .symbols
                .iter()
                .filter(|symbol| symbol.is_some())
                .count()
    }

    fn take(&mut self, wire: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let mut input = Reader::new(wire);
        if input.byte()? & 0x3f != KEM {
            return Ok(None);
        }
        let kind = input.byte()?;
        let count = usize::from(input.byte()?);
        let idx = usize::from(input.byte()?);
        let seed = input.u32()?;
        let len = usize::from(input.byte()?);
        if count != self.symbols.len() {
            return Ok(None);
        }
        let data = input.take(len)?;
        if kind == 3 && len == SYMBOL {
            if let Some(slot) = self.symbols.get_mut(idx) {
                slot.get_or_insert_with(|| data.to_vec());
            }
        } else if kind == 4 && len == SYMBOL + 2 && self.repairs.len() < count + 8 {
            self.repairs.entry(seed).or_insert_with(|| data.to_vec());
        }
        if self.have() < count {
            return Ok(None);
        }
        let known: Vec<_> = self.symbols.iter().map(Option::as_deref).collect();
        let repairs: Vec<_> = self
            .repairs
            .iter()
            .map(|(&seed, coded)| Repair { seed, coded })
            .collect();
        let Some(recovered) = fec::recover(&known, &repairs, Coefficients::Datagram) else {
            return Ok(None);
        };
        for (index, bytes) in recovered {
            if bytes.len() != SYMBOL {
                return Err(invalid_data("invalid Tsubasa ML-KEM symbol"));
            }
            if let Some(slot) = self.symbols.get_mut(index) {
                *slot = Some(bytes);
            }
        }
        let mut ciphertext: Vec<_> = self.symbols.iter().flatten().flatten().copied().collect();
        ciphertext.truncate(CIPHERTEXT);
        Ok(Some(ciphertext))
    }
}

pub(super) async fn exchange(
    wire: &mut Carrier,
    keys: &mut Keys,
    chain: &[u8; 32],
) -> io::Result<Keys> {
    let private = DecapsulationKey::generate(&ML_KEM_768).map_err(error)?;
    let public = private
        .encapsulation_key()
        .and_then(|key| key.key_bytes())
        .map_err(error)?;
    let flight = Flight::new(public.as_ref())?;
    let mut reply = Reply::new();
    let mut packet = Vec::new();
    let mut rx = vec![0; super::carrier::DATAGRAM_LIMIT];
    let expires = Instant::now() + TIMEOUT;
    let mut delay = RETRY;
    let mut retry = 0;
    flight.send(wire, keys, &mut packet).await?;
    while Instant::now() < expires {
        let next = expires.min(Instant::now() + delay);
        while let Ok(received) = timeout_at(next, wire.receive(&mut rx)).await {
            let Some((_, plain)) = rx
                .get_mut(..received?)
                .and_then(|datagram| keys.open(datagram))
            else {
                continue;
            };
            if let Some(ciphertext) = reply.take(plain)? {
                let secret = private
                    .decapsulate(Ciphertext::from(ciphertext.as_slice()))
                    .map_err(error)?;
                let mut transcript = Context::new(&SHA256);
                transcript.update(public.as_ref());
                transcript.update(&ciphertext);
                let mut upgraded =
                    upgrade(keys, chain, transcript.finish().as_ref(), secret.as_ref())?;
                upgraded.seal(&mut packet, &[0])?;
                wire.send(&packet).await?;
                return Ok(upgraded);
            }
        }
        retry += 1;
        if reply.have() == 0 {
            flight.send(wire, keys, &mut packet).await?;
        }
        let have = reply.have().min(reply.symbols.len() - 1) as u8;
        keys.seal(&mut packet, &frame(5, have, retry, 0, &[])?)?;
        wire.send(&packet).await?;
        delay *= 2;
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Tsubasa ML-KEM exchange timed out",
    ))
}
