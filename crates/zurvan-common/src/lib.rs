#![forbid(unsafe_code)]

pub mod address;
pub mod cancel;
pub mod error;
pub mod pool;
pub mod relay;
pub mod session;
pub mod tracker;
pub mod traits;

pub use address::{Address, Host, Network};
pub use cancel::{
    ConnectionCancellation, HalfCancellation, HalfDirection, RootCancellation, ServiceCancellation,
};
pub use error::{Result, ZurvanError};
pub use pool::{
    DEFAULT_MAX_SLABS_PER_BUCKET, PoolStats, PooledBuf, SizeClass, clear_thread_pool, pool_stats,
    set_thread_pool_cap, thread_pool_cached,
};
pub use relay::{
    FastPathHook, NoopFastPath, RelayConfig, RelayStats, copy_bidirectional_pooled,
    copy_bidirectional_with_hook,
};
pub use session::{SessionId, SessionMeta, TrafficCounters, TrafficSnapshot};
pub use tracker::{
    ConnectionTracker, SessionGuard, SessionInfo, TaskGuard, TimeoutPolicy, TrackerConfig,
    TrackerSnapshot,
};
pub use traits::{
    BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Inbound, Outbound, PacketConn, ProxyStream,
    Transport,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[test]
    fn address_parsing_and_formatting() {
        let ipv4: Address = "1.1.1.1:443".parse().unwrap();
        assert_eq!(ipv4.to_string(), "1.1.1.1:443");
        assert!(ipv4.as_socket_addr().is_some());

        let ipv6: Address = "[2606:4700:4700::1111]:443".parse().unwrap();
        assert_eq!(ipv6.to_string(), "[2606:4700:4700::1111]:443");

        let domain: Address = "example.com:8443".parse().unwrap();
        assert_eq!(domain.domain(), Some("example.com"));
        assert_eq!(domain.port, 8443);
        assert_eq!(domain.to_string(), "example.com:8443");
    }

    #[test]
    fn cancellation_tree_cascades_downward_only() {
        let root = RootCancellation::new();
        let svc_a = root.child_service("inbound-a");
        let svc_b = root.child_service("inbound-b");
        let conn_a = svc_a.child_connection(SessionId::next());
        let (read_half, write_half) = conn_a.split_halves();

        read_half.cancel();
        assert!(read_half.is_cancelled());
        assert!(!write_half.is_cancelled());
        assert!(!conn_a.is_cancelled());

        svc_a.cancel();
        assert!(conn_a.is_cancelled());
        assert!(write_half.is_cancelled());
        assert!(!svc_b.is_cancelled());
        assert!(!root.is_cancelled());

        root.cancel();
        assert!(svc_b.is_cancelled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_50k_abruptly_aborted_sessions_return_to_exact_zero() {
        const TOTAL_SESSIONS: usize = 50_000;
        const BATCH_SIZE: usize = 2_500;

        let tracker = ConnectionTracker::new(TrackerConfig {
            max_connections: 10_000,
            max_connections_per_user: Some(5_000),
            timeouts: TimeoutPolicy::default(),
        });
        let root = RootCancellation::new();
        let service = root.child_service("stress-inbound");
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
        let dst = Address::from_domain("target.example", 443);

        let start = Instant::now();
        for batch in 0..(TOTAL_SESSIONS / BATCH_SIZE) {
            let mut handles = Vec::with_capacity(BATCH_SIZE);
            for i in 0..BATCH_SIZE {
                let idx = batch * BATCH_SIZE + i;
                let meta = SessionMeta::new(Network::Tcp, src, dst.clone(), "stress-inbound")
                    .with_user(format!("user-{}", idx % 100));
                let conn_cancel = service.child_connection(meta.id);
                let guard = tracker.try_register(meta, conn_cancel.clone()).unwrap();
                let token = conn_cancel.token();
                let handle = tracker.spawn_tracked(token, async move {
                    let _guard = guard;
                    if idx.is_multiple_of(3) {
                        tokio::task::yield_now().await;
                    } else if idx % 3 == 1 {
                        std::future::pending::<()>().await;
                    } else {
                        panic!("synthetic session panic");
                    }
                });
                handles.push((handle, conn_cancel));
            }

            for (i, (handle, conn_cancel)) in handles.iter().enumerate() {
                if i % 2 == 0 {
                    handle.abort();
                } else {
                    conn_cancel.cancel();
                }
            }

            for (handle, _) in handles {
                let _ = handle.await;
            }
        }

        let cleanup_start = Instant::now();
        loop {
            let snap = tracker.snapshot();
            if snap.active_connections == 0
                && snap.active_tasks == 0
                && snap.tracked_entries == 0
                && snap.active_user_buckets == 0
                && snap.available_global_permits == 10_000
            {
                break;
            }
            assert!(
                cleanup_start.elapsed() < Duration::from_secs(1),
                "leaked resources after aborting 50k sessions: {snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let final_snap = tracker.snapshot();
        assert_eq!(final_snap.active_connections, 0);
        assert_eq!(final_snap.active_tasks, 0);
        assert_eq!(final_snap.tracked_entries, 0);
        assert_eq!(final_snap.active_user_buckets, 0);
        assert_eq!(final_snap.available_global_permits, 10_000);
        assert_eq!(final_snap.total_connections, TOTAL_SESSIONS as u64);
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn slab_pool_reuses_buffers_and_enforces_bucket_cap() {
        clear_thread_pool();
        set_thread_pool_cap(4);

        let before = pool_stats();
        let b1 = PooledBuf::acquire(SizeClass::Small);
        assert_eq!(b1.slab_len(), 4096);
        drop(b1);
        assert_eq!(thread_pool_cached(SizeClass::Small), 1);

        let b2 = PooledBuf::acquire(SizeClass::Small);
        let after = pool_stats();
        assert!(after.hits > before.hits);
        drop(b2);

        let slabs: Vec<_> = (0..8)
            .map(|_| PooledBuf::acquire(SizeClass::Medium))
            .collect();
        drop(slabs);
        assert_eq!(thread_pool_cached(SizeClass::Medium), 4);

        set_thread_pool_cap(DEFAULT_MAX_SLABS_PER_BUCKET);
        clear_thread_pool();
    }

    #[tokio::test]
    async fn pooled_bidirectional_relay_transfers_bulk_and_propagates_half_close() {
        let (mut client, mut proxy_a) = tokio::io::duplex(64 * 1024);
        let (mut proxy_b, mut upstream) = tokio::io::duplex(64 * 1024);

        let counters = Arc::new(TrafficCounters::new());
        let cancel = CancellationToken::new();
        let relay_counters = Arc::clone(&counters);
        let relay_cancel = cancel.clone();

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_pooled(
                &mut proxy_a,
                &mut proxy_b,
                &relay_counters,
                &relay_cancel,
                RelayConfig::default(),
            )
            .await
        });

        let payload = vec![0xAB_u8; 512 * 1024];
        let response = vec![0xCD_u8; 256 * 1024];

        let client_payload = payload.clone();
        let expected_resp = response.clone();
        let client_task = tokio::spawn(async move {
            client.write_all(&client_payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_resp);
        });

        let upstream_task = tokio::spawn(async move {
            let mut got = Vec::new();
            upstream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);
            upstream.write_all(&response).await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        client_task.await.unwrap();
        upstream_task.await.unwrap();

        let stats = relay_task.await.unwrap().unwrap();
        assert_eq!(stats.a_to_b, (512 * 1024) as u64);
        assert_eq!(stats.b_to_a, (256 * 1024) as u64);
        assert!(!stats.used_fast_path);

        let snap = counters.snapshot();
        assert_eq!(snap.bytes_up, (512 * 1024) as u64);
        assert_eq!(snap.bytes_down, (256 * 1024) as u64);
        assert!(snap.packets_up > 0);
        assert!(snap.packets_down > 0);
    }

    #[tokio::test]
    async fn fast_path_hook_invoked_for_splice_eligible_tcp_streams() {
        struct MockSpliceHook {
            called: AtomicBool,
        }

        impl FastPathHook for MockSpliceHook {
            fn try_relay<'a, A, B>(
                &'a self,
                _a: &'a mut A,
                _b: &'a mut B,
                _counters: &'a TrafficCounters,
                _cancel: &'a CancellationToken,
            ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
            where
                A: ProxyStream,
                B: ProxyStream,
            {
                self.called.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(Some((123, 456))) })
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect_a = tokio::net::TcpStream::connect(addr);
        let accept_a = listener.accept();
        let (mut stream_a, _) = tokio::try_join!(connect_a, accept_a).unwrap();

        let connect_b = tokio::net::TcpStream::connect(addr);
        let accept_b = listener.accept();
        let (mut stream_b, _) = tokio::try_join!(connect_b, accept_b).unwrap();

        assert_eq!(stream_a.is_splice_eligible(), cfg!(target_os = "linux"));
        assert_eq!(stream_b.is_splice_eligible(), cfg!(target_os = "linux"));
        if !cfg!(target_os = "linux") {
            return;
        }

        let hook = MockSpliceHook {
            called: AtomicBool::new(false),
        };
        let counters = TrafficCounters::new();
        let cancel = CancellationToken::new();

        let stats = copy_bidirectional_with_hook(
            &mut stream_a,
            &mut stream_b,
            &counters,
            &cancel,
            RelayConfig::default(),
            &hook,
        )
        .await
        .unwrap();

        assert!(hook.called.load(Ordering::SeqCst));
        assert!(stats.used_fast_path);
        assert_eq!(stats.a_to_b, 123);
        assert_eq!(stats.b_to_a, 456);
    }
}
