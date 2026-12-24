use std::io;

use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;

use super::secure::random;

const PREFIX: usize = 5;
const ENVELOPE: usize = PREFIX + 12;

pub(super) struct Envelope {
    seal: EncryptingKey,
    open: DecryptingKey,
    buffer: Vec<u8>,
}

impl Envelope {
    pub(super) fn new(key: &[u8]) -> io::Result<Self> {
        let seal = UnboundCipherKey::new(&AES_256, key)
            .and_then(EncryptingKey::ctr)
            .map_err(error)?;
        let open = UnboundCipherKey::new(&AES_256, key)
            .and_then(DecryptingKey::ctr)
            .map_err(error)?;
        Ok(Self {
            seal,
            open,
            buffer: Vec::new(),
        })
    }

    pub(super) fn seal(&mut self, wire: &[u8]) -> io::Result<&[u8]> {
        let header = random::<ENVELOPE>()?;
        let iv = counter(header.get(PREFIX..).unwrap_or_default());
        self.buffer.clear();
        self.buffer.extend(header);
        self.buffer.extend_from_slice(wire);
        let tail = self.buffer.get_mut(ENVELOPE..).unwrap_or_default();
        self.seal
            .less_safe_encrypt(tail, EncryptionContext::Iv128(FixedLength::from(&iv)))
            .map_err(error)?;
        Ok(&self.buffer)
    }

    pub(super) fn open(&self, wire: &mut [u8]) -> Option<usize> {
        let (header, body) = wire.split_at_mut_checked(ENVELOPE)?;
        let iv = counter(header.get(PREFIX..)?);
        self.open
            .decrypt(body, DecryptionContext::Iv128(FixedLength::from(&iv)))
            .ok()?;
        wire.copy_within(ENVELOPE.., 0);
        Some(wire.len() - ENVELOPE)
    }
}

fn counter(nonce: &[u8]) -> [u8; 16] {
    let mut iv = [0; 16];
    if let Some(prefix) = iv.get_mut(..12) {
        prefix.copy_from_slice(nonce);
    }
    iv
}

fn error(_: aws_lc_rs::error::Unspecified) -> io::Error {
    io::Error::other("Tsubasa datagram envelope failed")
}
