//! Microbenchmarks for the buffered relay primitives.
//!
//! Each iteration relays a fixed payload through in-memory duplex streams, so
//! the benchmark needs no sockets, network, filesystem, or privileges. The
//! payload travels in both directions to exercise both relay halves.

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use xudao_proxy::relay::{relay, relay_counted};

const PAYLOAD_BYTES: usize = 16 * 1024;

fn run_relay(runtime: &Runtime, payload: &[u8], counted: bool) {
    let upload = AtomicU64::new(0);
    let download = AtomicU64::new(0);

    runtime.block_on(async {
        let (client, mut client_peer) = tokio::io::duplex(PAYLOAD_BYTES);
        let (remote, mut remote_peer) = tokio::io::duplex(PAYLOAD_BYTES);

        let client_side = async {
            client_peer
                .write_all(payload)
                .await
                .expect("client should write the payload");
            client_peer
                .shutdown()
                .await
                .expect("client should close its write half");
            let mut echoed = vec![0u8; payload.len()];
            client_peer
                .read_exact(&mut echoed)
                .await
                .expect("client should read the echo");
            assert_eq!(echoed, payload);
        };
        let remote_side = async {
            let mut received = vec![0u8; payload.len()];
            remote_peer
                .read_exact(&mut received)
                .await
                .expect("remote should read the payload");
            remote_peer
                .write_all(&received)
                .await
                .expect("remote should write the echo");
            remote_peer
                .shutdown()
                .await
                .expect("remote should close its write half");
        };

        let relayed = async {
            if counted {
                relay_counted(client, remote, &upload, &download).await
            } else {
                relay(client, remote).await
            }
        };
        let (relayed, (), ()) = tokio::join!(relayed, client_side, remote_side);
        relayed.expect("relay should complete");
    });

    if counted {
        assert_eq!(upload.load(Ordering::Relaxed), PAYLOAD_BYTES as u64);
        assert_eq!(download.load(Ordering::Relaxed), PAYLOAD_BYTES as u64);
    }
}

fn relay_primitives(c: &mut Criterion) {
    let payload = vec![0x5a; PAYLOAD_BYTES];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("benchmark runtime should build");

    let mut group = c.benchmark_group("relay");
    group.throughput(Throughput::Bytes((PAYLOAD_BYTES * 2) as u64));
    group.bench_function("copy_bidirectional/16KiB", |b| {
        b.iter(|| run_relay(&runtime, black_box(&payload), false));
    });
    group.bench_function("counted/16KiB", |b| {
        b.iter(|| run_relay(&runtime, black_box(&payload), true));
    });
    group.finish();
}

criterion_group!(benches, relay_primitives);
criterion_main!(benches);
