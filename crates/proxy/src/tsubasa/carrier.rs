use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{
    Address, DialCx, PacketBuf, PacketSession, SockOpts, recv_packet, send_packet,
};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use super::kem;
use super::obfs::Envelope;
use super::secure::{Attempt, Keys, PQ, Password, STREAM_DATAGRAMS, STREAMS};
use crate::node::{Egress, resolve_server};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_RETRY: Duration = Duration::from_millis(250);
pub(super) const DATAGRAM_LIMIT: usize = 65_535;

pub(super) struct Carrier {
    peer: SocketAddr,
    link: Link,
    envelope: Option<Envelope>,
}

enum Link {
    Udp(UdpSocket),
    Session(Arc<dyn PacketSession>),
}

impl Carrier {
    pub(super) async fn open(
        cx: &DialCx<'_>,
        egress: &Egress,
        address: &Address,
        envelope: Option<Envelope>,
    ) -> io::Result<Self> {
        let peer = resolve_server(cx, address, egress.version()).await?;
        let link = if let Some(session) = egress.carrier(cx, peer).await? {
            Link::Session(session)
        } else {
            let opts = SockOpts {
                tunnel_udp_buffers: true,
                ..egress.sock_opts(cx.env)
            };
            Link::Udp(cx.env.sockets.bind_udp(peer.ip(), &opts)?)
        };
        Ok(Self {
            peer,
            link,
            envelope,
        })
    }

    pub(super) async fn send(&mut self, wire: &[u8]) -> io::Result<()> {
        let wire = match &mut self.envelope {
            Some(envelope) => envelope.seal(wire)?,
            None => wire,
        };
        match &self.link {
            Link::Udp(socket) => {
                socket.send_to(wire, self.peer).await?;
            }
            Link::Session(session) => {
                let mut packet = PacketBuf::with_headroom(session.headroom());
                packet.extend_from_slice(wire);
                send_packet(&**session, &mut packet, &Address::Socket(self.peer)).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn receive(&self, read: &mut [u8]) -> io::Result<usize> {
        self.receive_wire(read).await.map(|(len, _)| len)
    }

    pub(super) async fn receive_wire(&self, read: &mut [u8]) -> io::Result<(usize, usize)> {
        loop {
            match &self.link {
                Link::Udp(socket) => {
                    let (len, sender) = socket.recv_from(read).await?;
                    if sender == self.peer
                        && let Some(decoded) = self.open_received(read, len)
                    {
                        return Ok((decoded, len));
                    }
                }
                Link::Session(session) => {
                    let (packet, sender) = recv_packet(&**session).await?;
                    if sender == Address::Socket(self.peer) {
                        let len = packet.len();
                        let dest = read.get_mut(..len).ok_or_else(|| {
                            io::Error::other("Tsubasa receive buffer is too small")
                        })?;
                        dest.copy_from_slice(packet.as_slice());
                        if let Some(decoded) = self.open_received(read, len) {
                            return Ok((decoded, len));
                        }
                    }
                }
            }
        }
    }

    fn open_received(&self, read: &mut [u8], len: usize) -> Option<usize> {
        match &self.envelope {
            Some(envelope) => envelope.open(read.get_mut(..len)?),
            None => Some(len),
        }
    }

    pub(super) async fn handshake(&mut self, password: &Password) -> io::Result<(Keys, u64)> {
        let capabilities = STREAMS | STREAM_DATAGRAMS | PQ;
        let mut pending = Vec::new();
        let mut delay = INITIAL_RETRY;
        let expires = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut outgoing = Vec::new();
        let mut rx = vec![0; DATAGRAM_LIMIT];
        while Instant::now() < expires {
            pending.push(Attempt::begin(password, capabilities, &mut outgoing)?);
            self.send(&outgoing).await?;
            let next = expires.min(Instant::now() + delay);
            while let Ok(result) = timeout_at(next, self.receive(&mut rx)).await {
                let data = rx
                    .get(..result?)
                    .ok_or_else(|| io::Error::other("invalid Tsubasa datagram length"))?;
                for attempt in pending.iter().rev() {
                    if let Some(mut session) = attempt.finish(password, capabilities, data)? {
                        let result = if session.capabilities & PQ != 0 {
                            kem::exchange(self, &mut session.keys, &session.chain).await
                        } else {
                            return Ok((session.keys, session.capabilities));
                        };
                        session.chain.fill(0);
                        return Ok((result?, session.capabilities));
                    }
                }
            }
            delay *= 2;
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Tsubasa server did not authenticate the handshake",
        ))
    }
}
