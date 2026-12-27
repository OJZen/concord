use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::digest::{Context, Digest, SHA256};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use super::codec::Reader;
use crate::util::invalid_data;

#[cfg(test)]
mod tests;

pub(super) const PQ: u64 = 1;
pub(super) const STREAMS: u64 = 1 << 3;
pub(super) const STREAM_DATAGRAMS: u64 = 1 << 4;
pub(super) const VERSION: u8 = 2;
const LABEL: &[u8] = b"tsubasa-handshake-v1|";
const CLOCK_LIMIT: u64 = 120;
const PHASE: u64 = 1 << 63;
const COUNTER_LIMIT: u64 = 1 << 56;
const REPLAY_WORDS: usize = 128;

#[derive(Clone)]
pub(super) struct Password([u8; 32]);

impl Drop for Password {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl Password {
    pub(super) fn derive(password: &[u8]) -> io::Result<Self> {
        let params =
            Params::new(65_536, 3, 4, Some(32)).map_err(|err| io::Error::other(err.to_string()))?;
        let mut psk = Self([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, b"tsubasa-psk-v1\0\0", &mut psk.0)
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(psk)
    }

    pub(super) fn envelope_key(&self) -> Digest {
        let mut hash = Context::new(&SHA256);
        hash.update(b"tsubasa-obfs-v1\0");
        hash.update(&self.0);
        hash.finish()
    }
}

pub(super) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(crypto_error)?;
    Ok(bytes)
}

pub(super) fn random_id() -> io::Result<u32> {
    random().map(u32::from_be_bytes)
}

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}

fn crypto_error(_: aws_lc_rs::error::Unspecified) -> io::Error {
    io::Error::other("Tsubasa cryptographic operation failed")
}

struct KeyLen;

impl KeyType for KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn expand(prk: &Prk, info: &[&[u8]]) -> io::Result<[u8; 32]> {
    let mut value = [0; 32];
    prk.expand(info, KeyLen)
        .and_then(|key| key.fill(&mut value))
        .map_err(crypto_error)?;
    Ok(value)
}

fn aead(prk: &Prk, info: &[&[u8]]) -> io::Result<LessSafeKey> {
    let mut raw = expand(prk, info)?;
    let key = UnboundKey::new(&AES_256_GCM, &raw);
    raw.fill(0);
    key.map(LessSafeKey::new).map_err(crypto_error)
}

pub(super) struct Attempt {
    private: PrivateKey,
    public: [u8; 32],
}

pub(super) struct Established {
    pub(super) keys: Keys,
    pub(super) capabilities: u64,
    pub(super) chain: [u8; 32],
}

impl Attempt {
    pub(super) fn begin(
        password: &Password,
        capabilities: u64,
        packet: &mut Vec<u8>,
    ) -> io::Result<Self> {
        let private = PrivateKey::generate(&X25519).map_err(crypto_error)?;
        let public: [u8; 32] = private
            .compute_public_key()
            .map_err(crypto_error)?
            .as_ref()
            .try_into()
            .map_err(|_| io::Error::other("unexpected Tsubasa X25519 key length"))?;
        let prk = Prk::new_less_safe(HKDF_SHA256, &password.0);
        let key = aead(&prk, &[LABEL, &public])?;
        let nonce = random()?;
        let mut plain = Vec::with_capacity(216);
        plain.extend(now()?.to_be_bytes());
        plain.extend([1, 2, VERSION, VERSION, 2, 8]);
        plain.extend(capabilities.to_le_bytes());
        plain.resize(
            64 + usize::from(random::<1>()?.first().copied().unwrap_or_default() % 153),
            0,
        );
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&public),
            &mut plain,
        )
        .map_err(crypto_error)?;
        packet.clear();
        packet.extend([0; 4]);
        packet.extend(public);
        packet.extend(nonce);
        packet.extend(plain);
        Ok(Self { private, public })
    }

    pub(super) fn finish(
        &self,
        password: &Password,
        offered: u64,
        datagram: &[u8],
    ) -> io::Result<Option<Established>> {
        if datagram.len() < 128 {
            return Ok(None);
        }
        let mut wire = Reader::new(datagram);
        let peer: [u8; 32] = wire.array()?;
        let nonce = wire.array()?;
        let mut ciphertext = wire.rest().to_vec();
        let prk = Prk::new_less_safe(HKDF_SHA256, &password.0);
        let key = aead(&prk, &[LABEL, &self.public, &peer])?;
        let Ok(plaintext) = key.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&peer),
            &mut ciphertext,
        ) else {
            return Ok(None);
        };
        let mut fields = Reader::new(plaintext);
        if now()?.abs_diff(fields.u64()?) > CLOCK_LIMIT {
            return Err(invalid_data(
                "Tsubasa server timestamp is outside the handshake window",
            ));
        }
        let id = fields.u32()?;
        if id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tsubasa peer refused protocol version 2",
            ));
        }
        let (version, capabilities) = response_fields(fields)?;
        if version != Some(VERSION) {
            return Err(invalid_data(
                "Tsubasa server did not select protocol version 2",
            ));
        }
        let capabilities = offered & capabilities;
        let peer_key = UnparsedPublicKey::new(&X25519, peer);
        agree(
            &self.private,
            peer_key,
            invalid_data("invalid Tsubasa peer key"),
            |secret| {
                let session = Salt::new(HKDF_SHA256, &password.0).extract(secret);
                let client = &self.public;
                let version = &[VERSION];
                let send = aead(&session, &[b"tsubasa key c2s v0|", client, &peer, version])?;
                let receive = aead(&session, &[b"tsubasa key s2c v0|", client, &peer, version])?;
                let chain = expand(
                    &session,
                    &[
                        b"tsubasa chain v1|",
                        client,
                        &peer,
                        version,
                        &capabilities.to_le_bytes(),
                    ],
                )?;
                Ok(Some(Established {
                    keys: Keys::new(id, 0, send, receive),
                    capabilities,
                    chain,
                }))
            },
        )
    }
}

fn response_fields(mut fields: Reader<'_>) -> io::Result<(Option<u8>, u64)> {
    let mut version = None;
    let mut caps = [0; 8];
    while !fields.rest().is_empty() {
        let tag = fields.byte()?;
        if tag == 0 {
            break;
        }
        let len = usize::from(fields.byte()?);
        let field = fields.take(len)?;
        match (tag, field) {
            (1, [value]) => version = Some(*value),
            (2, value) => caps
                .iter_mut()
                .zip(value)
                .for_each(|(dst, src)| *dst = *src),
            _ => {}
        }
    }
    Ok((version, u64::from_le_bytes(caps)))
}

pub(super) fn upgrade(
    keys: &Keys,
    chain: &[u8; 32],
    hash: &[u8],
    secret: &[u8],
) -> io::Result<Keys> {
    let prk = Salt::new(HKDF_SHA256, chain).extract(secret);
    let send = aead(&prk, &[b"tsubasa key c2s pq v1|", hash])?;
    let receive = aead(&prk, &[b"tsubasa key s2c pq v1|", hash])?;
    Ok(Keys::new(keys.id, PHASE, send, receive))
}

pub(super) struct Keys {
    id: u32,
    phase: u64,
    next: u64,
    send: LessSafeKey,
    receive: LessSafeKey,
    replay: Replay,
}

fn nonce(counter: u64) -> Nonce {
    let mut value = [0; 12];
    if let Some(suffix) = value.get_mut(4..) {
        suffix.copy_from_slice(&counter.to_be_bytes());
    }
    Nonce::assume_unique_for_key(value)
}

impl Keys {
    fn new(id: u32, phase: u64, send: LessSafeKey, receive: LessSafeKey) -> Self {
        Self {
            id,
            phase,
            next: 0,
            send,
            receive,
            replay: Replay {
                newest: 0,
                words: [0; REPLAY_WORDS],
            },
        }
    }

    pub(super) fn seal(&mut self, packet: &mut Vec<u8>, frame: &[u8]) -> io::Result<()> {
        if self.next == COUNTER_LIMIT {
            return Err(io::Error::other("Tsubasa packet counter exhausted"));
        }
        let counter = self.phase | self.next;
        self.next += 1;
        packet.clear();
        packet.extend(self.id.to_be_bytes());
        packet.extend(counter.to_be_bytes());
        packet.extend_from_slice(frame);
        let Some((header, body)) = packet.split_at_mut_checked(12) else {
            return Err(invalid_data("invalid Tsubasa header"));
        };
        let tag = self
            .send
            .seal_in_place_separate_tag(nonce(counter), Aad::from(header), body)
            .map_err(crypto_error)?;
        packet.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub(super) fn open<'a>(&mut self, packet: &'a mut [u8]) -> Option<(u64, &'a mut [u8])> {
        let (header, body) = packet.split_at_mut_checked(12)?;
        let mut fields = Reader::new(header);
        let id = fields.u32().ok()?;
        let counter = fields.u64().ok()?;
        let number = counter & (COUNTER_LIMIT - 1);
        if id != self.id || counter ^ number != self.phase {
            return None;
        }
        let frame = self
            .receive
            .open_in_place(nonce(counter), Aad::from(header), body)
            .ok()?;
        self.replay.accept(number).then_some((counter, frame))
    }
}

struct Replay {
    newest: u64,
    words: [u64; REPLAY_WORDS],
}

impl Replay {
    fn accept(&mut self, number: u64) -> bool {
        let word = number / 64;
        let newest_word = self.newest / 64;
        if newest_word.saturating_sub(word) >= REPLAY_WORDS as u64 {
            return false;
        }
        if word > newest_word {
            for pos in newest_word.max(word.saturating_sub(REPLAY_WORDS as u64)) + 1..=word {
                if let Some(bits) = self.words.get_mut(pos as usize % REPLAY_WORDS) {
                    *bits = 0;
                }
            }
        }
        self.newest = self.newest.max(number);
        let Some(bits) = self.words.get_mut(word as usize % REPLAY_WORDS) else {
            return false;
        };
        let bit = 1 << (number % 64);
        let fresh = *bits & bit == 0;
        *bits |= bit;
        fresh
    }
}
