pub mod backend;
pub mod dial_mode;
pub mod factory;
pub mod happy_eyeballs;
pub mod offload;
pub mod options;
mod platform;
pub mod tproxy;
pub mod uds;

pub use backend::{AsyncTcpListener, IoBackend, IoBackendKind, TokioIoBackend};
pub use dial_mode::{
    DialModeOption, DialModeOptions, DialModeStream, DialStep, default_dial_mode,
    set_default_dial_mode,
};
pub use factory::{
    SocketProtector, TcpDialer, TcpListenerFactory, UdpSocketFactory, connect_tcp_host,
    default_outbound_fwmark, default_outbound_if_index, protect_raw_fd, resolve_host_cached,
    set_default_outbound_fwmark, set_default_outbound_if_index, set_protect_socket_path,
    set_socket_protector,
};
pub use happy_eyeballs::{
    DEFAULT_ATTEMPT_DELAY, DnsResolver, DomainStrategy, HappyEyeballsConfig, HappyEyeballsDialer,
    SystemResolver, order_addresses, race_connect_with,
};
pub use offload::{
    AdaptiveIoBackend, IoUringCapabilities, KernelOffloadCaps, KtlsCapabilities, KtlsCipher,
    KtlsDirection, KtlsVersion, LinuxSpliceFastPath, probe_io_uring_support, probe_ktls_support,
};
pub use options::{KeepaliveOptions, TcpDialerOptions, TcpListenerOptions, UdpSocketOptions};
pub use platform::{
    bind_interface_index, detect_default_egress_gateway, detect_default_egress_interface,
    fast_exit_process, parse_macos_route_get_default, protect_fd_via_unix_socket,
};
pub use tproxy::{
    TproxyConfig, TproxyGuard, TproxyRollbackExecutor, enable_udp_recv_origdstaddr,
    generate_nftables_ruleset, generate_tproxy_ip_rules, get_original_dst, recv_tproxy_udp,
};
pub use uds::UdsAddress;
#[cfg(unix)]
pub use uds::{bind_uds_listener, connect_uds};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use socket2::SockRef;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zurvan_common::Address;

    use super::*;

    #[tokio::test]
    async fn tcp_listener_supports_reuse_port_nodelay_and_custom_buffers() {
        let opts = TcpListenerOptions {
            reuse_port: true,
            nodelay: true,
            recv_buffer_size: Some(128 * 1024),
            send_buffer_size: Some(128 * 1024),
            ..TcpListenerOptions::default()
        };

        let factory = TcpListenerFactory::new(opts);
        let l1 = factory
            .bind_tokio(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
        let bound_addr = l1.local_addr().unwrap();

        let l2 = factory.bind_tokio(bound_addr).unwrap();
        assert_eq!(l2.local_addr().unwrap(), bound_addr);

        let sock_ref = SockRef::from(&l1);
        assert!(sock_ref.recv_buffer_size().unwrap() >= 128 * 1024);
        assert!(sock_ref.send_buffer_size().unwrap() >= 128 * 1024);
        assert!(sock_ref.tcp_nodelay().unwrap());

        let accept_task = tokio::spawn(async move {
            tokio::select! {
                res = l1.accept() => res.unwrap(),
                res = l2.accept() => res.unwrap(),
            }
        });

        let dialer = TcpDialer::new(TcpDialerOptions {
            nodelay: true,
            recv_buffer_size: Some(64 * 1024),
            send_buffer_size: Some(64 * 1024),
            ..TcpDialerOptions::default()
        });

        let mut client = dialer.connect(bound_addr).await.unwrap();
        assert!(client.nodelay().unwrap());
        let client_ref = SockRef::from(&client);
        assert!(client_ref.recv_buffer_size().unwrap() >= 64 * 1024);
        assert!(client_ref.send_buffer_size().unwrap() >= 64 * 1024);

        let (mut server, _peer) = accept_task.await.unwrap();
        client.write_all(b"ping-zurvan").await.unwrap();
        let mut buf = [0_u8; 11];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-zurvan");
    }

    #[tokio::test]
    async fn dual_stack_ipv6_listener_accepts_ipv4_mapped_connections() {
        let dual_opts = TcpListenerOptions {
            only_v6: Some(false),
            ..TcpListenerOptions::default()
        };

        let Ok(listener) = TcpListenerFactory::new(dual_opts)
            .bind_tokio(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
        else {
            return;
        };

        let sock_ref = SockRef::from(&listener);
        assert!(!sock_ref.only_v6().unwrap());
        let port = listener.local_addr().unwrap().port();

        let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let dialer = TcpDialer::default();
        let accept_fut = listener.accept();
        let connect_fut = dialer.connect(v4_target);
        let ((mut server, peer), mut client) = tokio::try_join!(
            async { accept_fut.await.map_err(zurvan_common::ZurvanError::Io) },
            connect_fut
        )
        .unwrap();

        assert!(peer.ip().is_ipv6());
        client.write_all(b"dual").await.unwrap();
        let mut buf = [0_u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"dual");
    }

    #[tokio::test]
    async fn tokio_io_backend_handles_tcp_and_udp_end_to_end() {
        let backend = TokioIoBackend::new();
        assert_eq!(backend.kind(), IoBackendKind::TokioReadiness);

        let listener = backend
            .bind_tcp(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                TcpListenerOptions::default(),
            )
            .await
            .unwrap();
        let tcp_addr = listener.local_addr().unwrap();

        let accept = listener.accept();
        let connect = backend.connect_tcp(tcp_addr, TcpDialerOptions::default());
        let ((mut srv, _), mut cli) = tokio::try_join!(accept, connect).unwrap();

        assert_eq!(srv.is_splice_eligible(), cfg!(target_os = "linux"));
        assert_eq!(cli.is_splice_eligible(), cfg!(target_os = "linux"));

        cli.write_all(b"hello-backend").await.unwrap();
        let mut tcp_buf = [0_u8; 13];
        srv.read_exact(&mut tcp_buf).await.unwrap();
        assert_eq!(&tcp_buf, b"hello-backend");

        let udp_opts = UdpSocketOptions {
            reuse_port: true,
            recv_buffer_size: Some(128 * 1024),
            send_buffer_size: Some(128 * 1024),
            ..UdpSocketOptions::default()
        };
        let udp_a = backend
            .bind_udp(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                udp_opts.clone(),
            )
            .await
            .unwrap();
        let udp_b = backend
            .bind_udp(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                udp_opts,
            )
            .await
            .unwrap();

        let target_b = Address::from_socket_addr(udp_b.local_addr().unwrap());
        let sent = udp_a.send_to(b"udp-zurvan", &target_b).await.unwrap();
        assert_eq!(sent, 10);

        let mut dgram = [0_u8; 64];
        let (n, from) = udp_b.recv_from(&mut dgram).await.unwrap();
        assert_eq!(&dgram[..n], b"udp-zurvan");
        assert_eq!(from, Address::from_socket_addr(udp_a.local_addr().unwrap()));
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_to_ipv4_under_300ms_on_ipv6_blackhole() {
        use std::time::{Duration, Instant};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });

        let ordered = order_addresses(
            &[
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            DomainStrategy::PreferIpv6,
        );
        assert_eq!(
            ordered,
            vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            ]
        );

        let targets = vec![
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v4_addr.port()),
            v4_addr,
        ];

        let start = Instant::now();
        let stream = race_connect_with(targets, DEFAULT_ATTEMPT_DELAY, |target| async move {
            if target.is_ipv6() {
                std::future::pending::<zurvan_common::Result<tokio::net::TcpStream>>().await
            } else {
                TcpDialer::default().connect(target).await
            }
        })
        .await
        .unwrap();
        let elapsed = start.elapsed();

        assert!(stream.peer_addr().unwrap().is_ipv4());
        assert!(
            elapsed < Duration::from_millis(300),
            "expected IPv4 fallback in < 300ms, took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(240),
            "expected RFC 8305 250ms stagger before IPv4, took {elapsed:?}"
        );
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn linux_splice_fast_path_relays_4mib_zero_copy_over_loopback() {
        use tokio_util::sync::CancellationToken;
        use zurvan_common::{RelayConfig, TrafficCounters, copy_bidirectional_with_hook};
        const BYTES: usize = 4 * 1024 * 1024;

        let caps = KernelOffloadCaps::detect();
        assert_eq!(caps.splice_supported, cfg!(target_os = "linux"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (mut client, (mut proxy_a, _)) =
            tokio::try_join!(tokio::net::TcpStream::connect(addr), listener.accept()).unwrap();
        let (mut proxy_b, (mut upstream, _)) =
            tokio::try_join!(tokio::net::TcpStream::connect(addr), listener.accept()).unwrap();

        let payload = vec![0x5E_u8; BYTES];
        let expected = payload.clone();

        let counters = std::sync::Arc::new(TrafficCounters::new());
        let relay_counters = std::sync::Arc::clone(&counters);
        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_hook(
                &mut proxy_a,
                &mut proxy_b,
                &relay_counters,
                &CancellationToken::new(),
                RelayConfig::default(),
                &LinuxSpliceFastPath::default(),
            )
            .await
            .unwrap()
        });

        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"splice-ack");
        });

        let reader = tokio::spawn(async move {
            let mut got = Vec::with_capacity(BYTES);
            upstream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);
            upstream.write_all(b"splice-ack").await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        writer.await.unwrap();
        reader.await.unwrap();
        let stats = relay_task.await.unwrap();

        assert_eq!(stats.a_to_b, BYTES as u64);
        assert_eq!(stats.b_to_a, 10);
        if cfg!(target_os = "linux") {
            assert!(stats.used_fast_path);
        }
        let snap = counters.snapshot();
        assert_eq!(snap.bytes_up, BYTES as u64);
        assert_eq!(snap.bytes_down, 10);
    }

    #[tokio::test]
    async fn tproxy_udp_recvmsg_and_nftables_ruleset_generation() {
        let cfg = TproxyConfig::default();
        let nft = generate_nftables_ruleset(&cfg);
        assert!(nft.contains("table inet zurvan_tproxy"));
        assert!(nft.contains("meta mark 0xff return"));
        assert!(nft.contains("tproxy ip to :12345"));

        let (apply, teardown) = generate_tproxy_ip_rules(&cfg);
        assert_eq!(apply.len(), 4);
        assert_eq!(teardown.len(), 5);

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        if cfg!(target_os = "linux") {
            enable_udp_recv_origdstaddr(&receiver).unwrap();
        }
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send_addr = sender.local_addr().unwrap();
        sender.send_to(b"tproxy-dgram", recv_addr).await.unwrap();

        let mut buf = [0_u8; 64];
        if cfg!(target_os = "linux") {
            let (n, src, orig_dst) = recv_tproxy_udp(&receiver, &mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"tproxy-dgram");
            assert_eq!(src, send_addr);
            assert_eq!(orig_dst, recv_addr);
        } else {
            assert!(recv_tproxy_udp(&receiver, &mut buf).await.is_err());
        }
    }

    #[test]
    fn adaptive_io_backend_reports_tokio_readiness_honestly() {
        let backend = AdaptiveIoBackend::new(true);
        assert!(backend.prefer_io_uring());
        assert!(!backend.is_io_uring_active());
        assert_eq!(backend.kind(), IoBackendKind::TokioReadiness);
    }

    #[test]
    fn nftables_ruleset_includes_ipv6_tproxy_and_rejects_injection() {
        let cfg = TproxyConfig {
            bypass_cidrs: vec![
                "10.0.0.0/8".to_owned(),
                "2001:db8::/32".to_owned(),
                "127.0.0.0/8 }; flush ruleset; #".to_owned(),
            ],
            ..TproxyConfig::default()
        };
        let nft = generate_nftables_ruleset(&cfg);
        assert!(nft.contains("10.0.0.0/8"));
        assert!(nft.contains("2001:db8::/32"));
        assert!(!nft.contains("flush ruleset"));
        assert!(nft.contains("tproxy ip6 to :12345"));
        assert!(nft.contains("ip6 daddr @bypass_v6 return"));
        assert!(!nft.contains("admin-prohibited"));
    }
}
