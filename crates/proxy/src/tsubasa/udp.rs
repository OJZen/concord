use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use concord_common::{Address, PacketBuf, PacketSession, Tasks, sync::lock, waiters::Ticket};
use tokio::sync::mpsc;
use tokio::time::sleep_until;
use tokio_util::sync::CancellationToken;

use super::link::Link;
use super::secure::STREAM_DATAGRAMS;
use super::stream::Reliable;
use super::stream_wire::Frame;

const ID: u64 = 1;
const QUEUE: usize = 64;
const MAX_DATAGRAM: usize = 1232;

pub(super) async fn associate(
    link: &Arc<Link>,
    target: &Address,
    tasks: &Tasks,
) -> io::Result<Arc<dyn PacketSession>> {
    if link.capabilities & STREAM_DATAGRAMS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Tsubasa server does not support UDP streams",
        ));
    }
    let mut flow = Reliable::new(link.open()?);
    let target_name = format!("udp:{target}");
    let mut open = Vec::new();
    Frame::Open {
        id: ID,
        target: target_name.as_bytes(),
    }
    .write(&mut open)?;
    flow.reliable(vec![open]).await?;
    let (outgoing, send) = mpsc::channel(QUEUE);
    let (receive, incoming) = mpsc::channel(QUEUE);
    let stop = tasks.child_token();
    let shutdown = stop.clone();
    tasks.spawn_detached(async move {
        if let Err(err) = drive(&mut flow, send, &receive, &shutdown).await {
            tracing::debug!(%err, "Tsubasa datagram stream ended");
        }
        shutdown.cancel();
    });
    Ok(Arc::new(Datagrams {
        target: target.clone(),
        outgoing,
        incoming: Mutex::new(incoming),
        stop,
    }))
}

async fn drive(
    flow: &mut Reliable,
    mut send: mpsc::Receiver<Vec<u8>>,
    receive: &mpsc::Sender<Vec<u8>>,
    stop: &CancellationToken,
) -> io::Result<()> {
    loop {
        let deadline = flow.deadline();
        tokio::select! {
            () = stop.cancelled() => break,
            datagram = send.recv() => {
                let Some(bytes) = datagram else { break; };
                flow.datagram(Frame::Datagram { id: ID, bytes: &bytes }).await?;
            }
            packet = flow.receive() => {
                flow.delivered(&packet?, |frame| {
                    match frame {
                        Frame::Datagram { id: ID, bytes } => { let _ = receive.try_send(bytes.to_vec()); }
                        Frame::Reset { id: ID, .. } | Frame::Data { id: ID, fin: true, .. } => return Err(closed()),
                        _ => {}
                    }
                    Ok(())
                }).await?;
            }
            () = sleep_until(deadline) => flow.tick().await?,
        }
    }
    flow.datagram(Frame::Reset { id: ID, code: 4 }).await
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "Tsubasa datagram stream closed")
}

struct Datagrams {
    target: Address,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    stop: CancellationToken,
}

impl Drop for Datagrams {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl PacketSession for Datagrams {
    fn poll_send_with(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        packet: &mut PacketBuf,
        target: &Address,
    ) -> Poll<io::Result<()>> {
        if self.stop.is_cancelled() {
            return Poll::Ready(Err(closed()));
        }
        if target != &self.target || packet.len() > MAX_DATAGRAM {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid destination or size for a Tsubasa datagram",
            )));
        }
        let result = match self.outgoing.try_send(packet.as_slice().to_vec()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(closed()),
        };
        Poll::Ready(result)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, packet: &mut PacketBuf) -> Poll<io::Result<Address>> {
        let Some(bytes) = ready!(lock(&self.incoming).poll_recv(cx)) else {
            return Poll::Ready(Err(closed()));
        };
        packet.clear();
        packet.extend_from_slice(&bytes);
        Poll::Ready(Ok(self.target.clone()))
    }

    fn close(&self) {
        self.stop.cancel();
    }
}
