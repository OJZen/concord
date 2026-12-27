#![allow(clippy::unwrap_used, reason = "test assertions")]

use std::pin::pin;
use std::time::Duration;

use concord_common::{Address, BoxStream};
use futures_util::poll;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::*;
use crate::testing::Tracked;
use crate::tsubasa::codec::put_varint;
use crate::tsubasa::secure::STREAMS;
use crate::tsubasa::stream;
use crate::tsubasa::stream_wire::{self, Frame, Tally};

struct Peer {
    routes: Routes,
    outgoing: mpsc::Receiver<Outgoing>,
    token: u32,
}

impl Peer {
    async fn open(tasks: &Tasks) -> (Self, BoxStream) {
        let routes = Routes::default();
        let (send, mut outgoing) = mpsc::channel(FLOW_QUEUE);
        let link = Arc::new(Link {
            capabilities: STREAMS,
            stop: tasks.child_token(),
            reprobe: Arc::new(Notify::new()),
            outgoing: send,
            routes: Arc::clone(&routes),
        });
        let app = stream::open(&link, &Address::new("example.test", 7), tasks)
            .await
            .unwrap();
        let (token, open) = outgoing.recv().await.unwrap();
        let mut peer = Self {
            routes,
            outgoing,
            token,
        };
        let [packet] = open.as_slice() else {
            panic!("expected one open packet");
        };
        let (number, _, _) = stream_wire::packet(packet).unwrap();
        peer.ack(number);
        (peer, app)
    }

    async fn next(&mut self) -> Vec<Vec<u8>> {
        let (token, packets) = timeout(Duration::from_secs(2), self.outgoing.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token, self.token);
        packets
    }

    fn send(&self, wire: Vec<u8>) {
        lock(&self.routes)
            .get(&self.token)
            .unwrap()
            .try_send(wire)
            .unwrap();
    }

    fn send_numbered(&self, frame: Frame<'_>) {
        let mut wire = Vec::new();
        put_varint(&mut wire, 1);
        put_varint(&mut wire, 0);
        frame.write(&mut wire).unwrap();
        self.send(wire);
    }

    fn ack(&mut self, through: u64) {
        let mut wire = Vec::new();
        Tally {
            largest: through,
            next: through + 1,
            settled: through + 1,
            more: false,
            stripes: Vec::new(),
        }
        .encode(&mut wire, &mut Vec::new());
        self.send(wire);
    }
}

#[tokio::test(start_paused = true)]
async fn successful_shutdown_sends_fin_at_zero_credit_and_repairs_it_after_drop() {
    let tracked = Tracked::new();
    let (mut peer, mut app) = Peer::open(&tracked.tasks).await;
    let message = b"the complete upload";
    peer.send_numbered(Frame::Windows {
        stream: message.len() as u64,
        connection: message.len() as u64,
    });
    let _window_ack = peer.next().await;
    app.write_all(message).await.unwrap();

    {
        let mut shutdown = pin!(app.shutdown());
        assert!(poll!(shutdown.as_mut()).is_pending());
        timeout(Duration::from_secs(2), shutdown)
            .await
            .unwrap()
            .unwrap();
    }
    drop(app);

    let upload = peer.next().await;
    let [upload] = upload.as_slice() else {
        panic!("expected one data packet");
    };
    let (data_number, _, mut data) = stream_wire::packet(upload).unwrap();
    match Frame::read(&mut data).unwrap() {
        Frame::Data {
            offset: 0,
            fin: false,
            bytes,
            ..
        } => assert_eq!(bytes, message),
        _ => panic!("expected the buffered upload"),
    }
    let fin = peer.next().await;
    let [fin] = fin.as_slice() else {
        panic!("expected one FIN packet");
    };
    let (fin_number, _, mut frames) = stream_wire::packet(fin).unwrap();
    assert!(
        matches!(Frame::read(&mut frames).unwrap(), Frame::Data { fin: true, offset, bytes: [], .. } if offset == message.len() as u64)
    );
    peer.ack(data_number);

    let repair = peer.next().await;
    assert!(!repair.is_empty());
    for packet in repair {
        let (_, _, mut frames) = stream_wire::packet(&packet).unwrap();
        assert!(
            matches!(Frame::read(&mut frames).unwrap(), Frame::Repair { first, .. } if first == fin_number)
        );
    }
    peer.ack(fin_number);
    assert!(tracked.ended_within(Duration::from_secs(1)).await);
    assert!(lock(&peer.routes).is_empty());
    assert!(peer.outgoing.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn peer_reset_wakes_a_shutdown_waiting_for_buffered_data() {
    let tracked = Tracked::new();
    let (mut peer, mut app) = Peer::open(&tracked.tasks).await;
    peer.send_numbered(Frame::Windows {
        stream: 0,
        connection: 0,
    });
    let _window_ack = peer.next().await;
    app.write_all(b"buffered").await.unwrap();
    {
        let mut flush = pin!(app.flush());
        assert!(poll!(flush.as_mut()).is_pending());
    }
    let mut shutdown = pin!(app.shutdown());
    assert!(poll!(shutdown.as_mut()).is_pending());
    let mut reset = vec![2, 0];
    Frame::Reset { id: 1, code: 3 }.write(&mut reset).unwrap();
    peer.send(reset);
    let err = timeout(Duration::from_secs(2), shutdown)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    assert!(tracked.ended_within(Duration::from_secs(1)).await);
}
