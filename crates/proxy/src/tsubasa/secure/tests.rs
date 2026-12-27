#![allow(clippy::unwrap_used, reason = "test fixture and assertions")]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxStream, DialCx, Initiator, NodeDialer, PacketBuf, PacketSession};
use concord_config::proxy::CommonOpts;
use tokio::sync::mpsc;
use tokio::time::{advance, timeout};

use super::{AES_256_GCM, Keys, LessSafeKey, STREAMS, UnboundKey};
use crate::node::Egress;
use crate::testing::{Tracked, test_env_with};
use crate::tsubasa::carrier::Carrier;
use crate::tsubasa::link::Link;
use crate::tsubasa::sizing::PROBE_REQUEST;

struct ProbeFailure {
    peer_keys: Mutex<Keys>,
    sent: mpsc::UnboundedSender<u8>,
}

impl PacketSession for ProbeFailure {
    fn poll_send_with(
        &self,
        _cx: &mut TaskContext<'_>,
        _ticket: Option<&mut Ticket>,
        packet: &mut PacketBuf,
        _dst: &Address,
    ) -> Poll<std::io::Result<()>> {
        let kind = lock(&self.peer_keys)
            .open(packet.as_mut_slice())
            .unwrap()
            .1
            .first()
            .copied()
            .unwrap()
            & 0x3f;
        self.sent.send(kind).unwrap();
        if kind == PROBE_REQUEST {
            return Poll::Ready(Err(std::io::ErrorKind::WouldBlock.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        &self,
        _: &mut TaskContext<'_>,
        _: &mut PacketBuf,
    ) -> Poll<std::io::Result<Address>> {
        Poll::Pending
    }
}

struct Hop(Arc<ProbeFailure>);

#[async_trait]
impl NodeDialer for Hop {
    async fn dial_via(&self, _: &str, _: &DialCx<'_>, _: &Address) -> std::io::Result<BoxStream> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn associate_via(
        &self,
        name: &str,
        _: &DialCx<'_>,
        _: &Address,
    ) -> std::io::Result<Arc<dyn PacketSession>> {
        assert_eq!(name, "hop");
        Ok(self.0.clone())
    }
}

async fn expect_frame(sent: &mut mpsc::UnboundedReceiver<u8>, wanted: u8) {
    timeout(Duration::from_secs(1), async {
        while sent.recv().await != Some(wanted) {
            assert!(
                !sent.is_closed(),
                "driver ended before sending frame {wanted:#x}"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn failing_probes_leave_the_stream_route_open_on_startup_and_retry() {
    let wire_key = |value| LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[value; 32]).unwrap());
    let client_keys = Keys::new(1, 0, wire_key(1), wire_key(2));
    let peer_keys = Keys::new(1, 0, wire_key(2), wire_key(1));
    let (tx, mut sent) = mpsc::unbounded_channel();
    let env = test_env_with(Arc::new(Hop(Arc::new(ProbeFailure {
        peer_keys: Mutex::new(peer_keys),
        sent: tx,
    }))));
    let target = Address::Socket(SocketAddr::from(([127, 0, 0, 1], 12345)));
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let egress = Egress::new(
        "tsubasa-test",
        &CommonOpts {
            dialer_proxy: "hop".into(),
            ..Default::default()
        },
    );
    let carrier = Carrier::open(&cx, &egress, &target, None).await.unwrap();
    let tracked = Tracked::new();
    let link = Link::start(carrier, client_keys, STREAMS, &tracked.tasks);
    let flow = link.open().unwrap();

    expect_frame(&mut sent, PROBE_REQUEST).await;
    flow.send(vec![vec![1]]).await.unwrap();
    expect_frame(&mut sent, 0x0f).await;

    advance(Duration::from_secs(16)).await;
    expect_frame(&mut sent, PROBE_REQUEST).await;
    flow.send(vec![vec![2]]).await.unwrap();
    expect_frame(&mut sent, 0x0f).await;
    assert!(link.usable());

    drop(flow);
    link.close();
    assert!(tracked.ended_within(Duration::from_secs(1)).await);
}
