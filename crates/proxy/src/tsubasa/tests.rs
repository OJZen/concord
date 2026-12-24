#![allow(clippy::unwrap_used, reason = "test assertions")]

use std::net::SocketAddr;
use std::time::Duration;

use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, recv_packet, send_packet};
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::codec::{Reader, put_varint};
use super::fec::{Coefficients, Repair, encode, recover};

#[test]
fn stream_varints_reject_truncated_and_overflowing_values() {
    for value in [0, 127, 128, 16_383, 16_384, u32::MAX as u64, u64::MAX] {
        let mut encoded = Vec::new();
        put_varint(&mut encoded, value);
        assert_eq!(Reader::new(&encoded).varint().unwrap(), value);
        encoded.pop();
        assert!(Reader::new(&encoded).varint().is_err());
    }
    assert!(Reader::new(&[0xff; 10]).varint().is_err());
}

#[test]
fn repairs_rebuild_missing_variable_length_symbols() {
    let sources: &[&[u8]] = &[b"short", b"longer symbol", b"", b"another symbol"];
    for mode in [Coefficients::Datagram, Coefficients::Stream] {
        let mut symbols = [Vec::new(), Vec::new(), Vec::new()];
        for (seed, out) in (13..).zip(&mut symbols) {
            encode(sources, seed, mode, out);
        }
        let equations: Vec<_> = (13..)
            .zip(&symbols)
            .map(|(seed, coded)| Repair { seed, coded })
            .collect();
        let original = [
            Some(b"short".as_slice()),
            None,
            None,
            Some(b"another symbol".as_slice()),
        ];
        assert_eq!(
            recover(&original, &equations, mode).unwrap(),
            vec![(1, b"longer symbol".to_vec()), (2, vec![])]
        );
        assert!(recover(&original, equations.get(..1).unwrap(), mode).is_none());
    }
}

#[tokio::test]
#[ignore = "requires the loopback Tsubasa reference server and TCP echo target"]
async fn upstream_stream_round_trip() {
    let outbound = upstream("concord-local-interop");
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let target = Address::new("tcp-echo.example", 7);
    let connection = outbound.connect(&cx, &target).await.unwrap();
    let (mut read, mut write) = connection.into_split();
    let bytes: Vec<u8> = (0..512 * 1024).map(|idx| (idx % 251) as u8).collect();
    let mut echo = Vec::new();
    let completed = tokio::time::timeout(Duration::from_secs(35), async {
        tokio::try_join!(
            async {
                write.write_all(&bytes).await?;
                write.shutdown().await
            },
            async { read.read_to_end(&mut echo).await }
        )
        .unwrap();
    })
    .await;
    assert!(completed.is_ok(), "echo stopped after {} bytes", echo.len());
    assert_eq!(echo, bytes);
}

fn upstream(password: &str) -> Arc<dyn Outbound> {
    let server: SocketAddr = std::env::var("CONCORD_TSUBASA_TEST_SERVER")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(server.ip().is_loopback());
    crate::testing::outbound(&json!({
        "name": "fixture", "type": "tsubasa", "server": server.ip().to_string(), "port": server.port(),
        "password": password, "udp": true, "obfs": std::env::var_os("CONCORD_PROBE_OBFS").is_some(),
    }))
}

#[tokio::test]
#[ignore = "requires the loopback Tsubasa reference server and UDP echo target"]
async fn upstream_datagram_round_trip() {
    let outbound = upstream("concord-local-interop");
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let target = Address::new("udp-echo.example", 7);
    let session = outbound.associate(&cx, &target).await.unwrap();
    let bytes = [0x5a; 1200];
    send_packet(&*session, &mut PacketBuf::from_slice(&bytes), &target)
        .await
        .unwrap();
    let (received, sender) = tokio::time::timeout(Duration::from_secs(5), recv_packet(&*session))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, target);
    assert_eq!(received.as_slice(), &bytes);
}

#[tokio::test]
#[ignore = "requires the loopback Tsubasa reference server with streams disabled"]
async fn upstream_missing_stream_capability_is_rejected() {
    let outbound = upstream("concord-local-interop");
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let Err(error) = outbound
        .connect(&cx, &Address::new("tcp-echo.example", 7))
        .await
    else {
        panic!("accepted a packet-only server");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}
