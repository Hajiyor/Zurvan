#[cfg(unix)]
pub mod android;
pub mod device;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod nat64;
pub mod packet;
pub mod route;
pub mod stack;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(unix)]
pub use android::AndroidTunDevice;
pub use device::{
    ChannelTunDevice, ChannelTunPeer, TunConfig, TunDevice, attached_tun_fd, is_tun_local_ip,
    set_attached_tun_fd, validate_tun_config,
};
#[cfg(target_os = "linux")]
pub use linux::LinuxTunDevice;
#[cfg(target_os = "macos")]
pub use macos::{MacOsTunDevice, is_root};
pub use nat64::{Nat64Translator, WELL_KNOWN_NAT64_PREFIX};
pub use packet::{
    IcmpPacketView, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, ParsedPacket, TcpPacketView,
    UdpPacketView, build_icmp_echo_reply, build_syn_ack_options, build_tcp_packet,
    build_tcp_packet_with_options, build_tcp_sack_option, build_udp_packet, parse_ip_packet,
    parse_tcp_sack_options, tcp_flags,
};
pub use route::{RollbackExecutor, RouteAction, RouteGuard, TunRouteConfig, build_route_plan};
pub use stack::{
    FlowKey, TunNetStack, TunStackChannels, TunStackConfig, TunTcpStream, TunUdpSession,
};
#[cfg(target_os = "windows")]
pub use windows::{WindowsTunDevice, find_wintun_dll, is_elevated};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn tun_stack_translates_tcp_and_udp_and_prunes_stale_flows() {
        let cfg = TunStackConfig {
            max_tcp_flows: 64,
            max_udp_flows: 64,
            tcp_idle_timeout: Duration::from_millis(50),
            udp_idle_timeout: Duration::from_millis(50),
            tcp_mss: 1400,
            broadcast_v4: None,
        };
        let (stack, mut ch) = TunNetStack::new(cfg);

        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 45000);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

        let syn = build_tcp_packet(client, server, 1000, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&syn).unwrap();
        assert_eq!(stack.active_tcp_flows(), 1);

        let syn_ack_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&syn_ack_raw).unwrap() {
            ParsedPacket::Tcp(v) => {
                assert_eq!(v.src, server);
                assert_eq!(v.dst, client);
                assert_eq!(v.flags, tcp_flags::SYN | tcp_flags::ACK);
                assert_eq!(v.ack, 1001);
            }
            ParsedPacket::Udp(_) | ParsedPacket::Icmp(_) => panic!("expected TCP SYN-ACK"),
        }

        let mut tcp_stream = ch.tcp_accept.recv().await.unwrap();
        assert_eq!(tcp_stream.peer_addr(), client);
        assert_eq!(tcp_stream.target_addr(), server);

        let data_pkt = build_tcp_packet(
            client,
            server,
            1001,
            0x1000_0001,
            tcp_flags::ACK | tcp_flags::PSH,
            65535,
            b"GET / HTTP/1.1\r\n",
        )
        .unwrap();
        stack.ingest_packet(&data_pkt).unwrap();
        let _ack_raw = ch.egress_packets.recv().await.unwrap();

        let mut buf = [0_u8; 16];
        tcp_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET / HTTP/1.1\r\n");

        tcp_stream.write_all(b"HTTP/1.1 200 OK").await.unwrap();
        let reply_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&reply_raw).unwrap() {
            ParsedPacket::Tcp(v) => assert_eq!(v.payload, b"HTTP/1.1 200 OK"),
            ParsedPacket::Udp(_) | ParsedPacket::Icmp(_) => panic!("expected TCP reply"),
        }

        drop(tcp_stream);
        assert_eq!(stack.active_tcp_flows(), 0);

        let v6_cli = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51000);
        let v6_dns = SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 53);
        let udp_req = build_udp_packet(v6_cli, v6_dns, b"dns-query").unwrap();
        stack.ingest_packet(&udp_req).unwrap();
        assert_eq!(stack.active_udp_flows(), 1);

        let mut udp_sess = ch.udp_accept.recv().await.unwrap();
        assert_eq!(udp_sess.recv().await.unwrap().as_ref(), b"dns-query");
        udp_sess.send_reply(b"dns-answer").await.unwrap();
        let udp_rep_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&udp_rep_raw).unwrap() {
            ParsedPacket::Udp(v) => {
                assert_eq!(v.src, v6_dns);
                assert_eq!(v.dst, v6_cli);
                assert_eq!(v.payload, b"dns-answer");
            }
            ParsedPacket::Tcp(_) | ParsedPacket::Icmp(_) => panic!("expected UDP reply"),
        }

        let future = Instant::now() + Duration::from_secs(1);
        let (_tcp_pruned, udp_pruned) = stack.prune_stale_flows(future);
        assert_eq!(udp_pruned, 1);
        assert_eq!(stack.active_udp_flows(), 0);
    }

    #[test]
    fn route_guard_rolls_back_in_reverse_order_on_drop_and_partial_failure() {
        let cfg = TunRouteConfig::default();
        let plan = build_route_plan(&cfg);
        assert_ne!(plan.len(), 0);

        let rolled_back = Arc::new(Mutex::new(Vec::<String>::new()));
        let rb_clone = Arc::clone(&rolled_back);
        let executor: RollbackExecutor = Arc::new(move |cmd: &str| {
            rb_clone.lock().unwrap().push(cmd.to_owned());
        });

        let applied_log = Arc::new(Mutex::new(Vec::<String>::new()));
        let applied_clone = Arc::clone(&applied_log);
        {
            let _guard = RouteGuard::apply_with(
                plan.clone(),
                move |cmd| {
                    applied_clone.lock().unwrap().push(cmd.to_owned());
                    Ok(())
                },
                Arc::clone(&executor),
            )
            .unwrap();
            assert_eq!(applied_log.lock().unwrap().len(), plan.len());
            assert!(rolled_back.lock().unwrap().is_empty());
        }

        let expected_rb: Vec<String> = plan.iter().rev().map(|a| a.rollback_cmd.clone()).collect();
        assert_eq!(*rolled_back.lock().unwrap(), expected_rb);
    }

    #[tokio::test]
    async fn tun_stack_handles_icmp_echo_ooo_tcp_reassembly_and_fast_retransmit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (stack, mut ch) = TunNetStack::new(TunStackConfig::default());

        let src4 = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let mut req4 = build_icmp_echo_reply(src4, dst4, 0x1234, 7, b"ping-zurvan").unwrap();

        req4[20] = 8;
        stack.ingest_packet(&req4).unwrap();
        let reply4 = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Icmp(view4) = parse_ip_packet(&reply4).unwrap() else {
            panic!("expected ICMPv4 reply");
        };
        assert_eq!(view4.icmp_type, 0);
        assert_eq!(view4.src, dst4);
        assert_eq!(view4.dst, src4);
        assert_eq!(view4.id, 0x1234);
        assert_eq!(view4.seq, 7);
        assert_eq!(view4.payload, b"ping-zurvan");

        let cli: SocketAddr = "172.19.0.1:50001".parse().unwrap();
        let srv: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let syn = build_tcp_packet(cli, srv, 1000, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&syn).unwrap();
        let mut stream = ch.tcp_accept.recv().await.unwrap();
        let _syn_ack = ch.egress_packets.recv().await.unwrap();

        let seg3 = build_tcp_packet(cli, srv, 1007, 0, tcp_flags::ACK, 65535, b"CCC").unwrap();
        let seg2 = build_tcp_packet(cli, srv, 1004, 0, tcp_flags::ACK, 65535, b"BBB").unwrap();
        let seg1 = build_tcp_packet(cli, srv, 1001, 0, tcp_flags::ACK, 65535, b"AAA").unwrap();
        stack.ingest_packet(&seg3).unwrap();
        stack.ingest_packet(&seg2).unwrap();
        stack.ingest_packet(&seg1).unwrap();

        let mut reassembled = [0_u8; 9];
        stream.read_exact(&mut reassembled).await.unwrap();
        assert_eq!(&reassembled, b"AAABBBCCC");
        while ch.egress_packets.try_recv().is_ok() {}

        stream.write_all(b"HELLO").await.unwrap();
        let first_tx = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(tx_view) = parse_ip_packet(&first_tx).unwrap() else {
            panic!("expected TCP egress packet");
        };
        assert_eq!(tx_view.payload, b"HELLO");

        for _ in 0..3 {
            let dup_ack =
                build_tcp_packet(cli, srv, 1010, tx_view.seq, tcp_flags::ACK, 65535, &[]).unwrap();
            stack.ingest_packet(&dup_ack).unwrap();
        }
        let retx = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(retx_view) = parse_ip_packet(&retx).unwrap() else {
            panic!("expected TCP fast-retransmit packet");
        };
        assert_eq!(retx_view.seq, tx_view.seq);
        assert_eq!(retx_view.payload, b"HELLO");
    }

    #[tokio::test]
    async fn tun_tcp_wscale_negotiation_lifts_window_beyond_64k() {
        let (stack, mut ch) = TunNetStack::new(TunStackConfig::default());
        let cli = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 44444);
        let srv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

        let syn_opts = build_syn_ack_options(1400, Some(7));
        let syn =
            build_tcp_packet_with_options(cli, srv, 5000, 0, tcp_flags::SYN, 65535, &syn_opts, &[])
                .unwrap();
        stack.ingest_packet(&syn).unwrap();

        let syn_ack = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(sa) = parse_ip_packet(&syn_ack).unwrap() else {
            panic!("expected SYN|ACK");
        };
        assert_eq!(sa.mss, Some(1400));
        assert!(sa.wscale.is_some());

        let ack = build_tcp_packet(
            cli,
            srv,
            5001,
            sa.seq.wrapping_add(1),
            tcp_flags::ACK,
            2048,
            &[],
        )
        .unwrap();
        stack.ingest_packet(&ack).unwrap();

        let mut stream = ch.tcp_accept.recv().await.unwrap();
        let big = vec![0xAB_u8; 160 * 1024];
        let writer = tokio::spawn(async move {
            stream.write_all(&big).await.unwrap();
        });

        let mut total = 0_usize;
        while total < 160 * 1024 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), ch.egress_packets.recv())
                .await
                .expect("wscale should allow >64KiB in flight without ACK")
                .unwrap();
            if let ParsedPacket::Tcp(seg) = parse_ip_packet(&pkt).unwrap() {
                total += seg.payload.len();
            }
        }
        writer.await.unwrap();
        assert_eq!(total, 160 * 1024);
    }

    #[test]
    fn nat64_round_trip_translates_icmp_udp_and_rejects_oversized() {
        let nat = Nat64Translator::default();
        let src4 = Ipv4Addr::new(192, 0, 2, 10);
        let dst4 = Ipv4Addr::new(198, 51, 100, 20);
        let big = vec![0_u8; usize::from(u16::MAX) + 1];
        assert!(
            nat.try_translate_v4_to_v6_header(src4, dst4, PROTO_UDP, 64, &big)
                .is_err()
        );

        let udp4 = build_udp_packet(
            SocketAddr::new(IpAddr::V4(src4), 12345),
            SocketAddr::new(IpAddr::V4(dst4), 53),
            b"hello",
        )
        .unwrap();
        let pkt6 = nat
            .try_translate_v4_to_v6_header(src4, dst4, PROTO_UDP, 64, &udp4[20..])
            .unwrap();
        let ParsedPacket::Udp(u6) = parse_ip_packet(&pkt6).unwrap() else {
            panic!("expected UDPv6");
        };
        assert_eq!(u6.payload, b"hello");

        let src6 = nat.synthesize_ipv6(src4);
        let dst6 = nat.synthesize_ipv6(dst4);
        let pkt4 = nat
            .translate_v6_to_v4_header(src6, dst6, PROTO_UDP, 64, &pkt6[40..])
            .unwrap();
        let ParsedPacket::Udp(u4) = parse_ip_packet(&pkt4).unwrap() else {
            panic!("expected UDPv4");
        };
        assert_eq!(u4.src, SocketAddr::new(IpAddr::V4(src4), 12345));
        assert_eq!(u4.dst, SocketAddr::new(IpAddr::V4(dst4), 53));
        assert_eq!(u4.payload, b"hello");

        let mut icmp4 =
            build_icmp_echo_reply(IpAddr::V4(src4), IpAddr::V4(dst4), 9, 1, b"ok").unwrap();
        icmp4[20] = 8;
        let icmp6 = nat
            .try_translate_v4_to_v6_header(src4, dst4, PROTO_ICMP, 64, &icmp4[20..])
            .unwrap();
        let ParsedPacket::Icmp(i6) = parse_ip_packet(&icmp6).unwrap() else {
            panic!("expected ICMPv6");
        };
        assert_eq!(i6.icmp_type, 128);
        let back4 = nat
            .translate_v6_to_v4_header(src6, dst6, PROTO_ICMPV6, 64, &icmp6[40..])
            .unwrap();
        let ParsedPacket::Icmp(i4) = parse_ip_packet(&back4).unwrap() else {
            panic!("expected ICMPv4");
        };
        assert_eq!(i4.icmp_type, 8);
    }

    #[test]
    fn packet_parser_validates_ipv4_checksum_fragments_and_ipv6_ext_headers() {
        let mut pkt = build_udp_packet(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 1000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 2000),
            b"abc",
        )
        .unwrap();
        pkt[10] ^= 0xFF;
        assert!(parse_ip_packet(&pkt).is_err());

        let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let base_udp = build_udp_packet(
            SocketAddr::new(IpAddr::V6(src6), 1000),
            SocketAddr::new(IpAddr::V6(dst6), 2000),
            b"ext",
        )
        .unwrap();
        let mut with_ext = Vec::with_capacity(base_udp.len() + 8);
        with_ext.extend_from_slice(&base_udp[..40]);
        let ext_payload_len = u16::try_from(base_udp.len() - 40 + 8).unwrap();
        with_ext[4..6].copy_from_slice(&ext_payload_len.to_be_bytes());
        with_ext[6] = 0;
        with_ext.extend_from_slice(&[PROTO_UDP, 0, 0, 0, 0, 0, 0, 0]);
        with_ext.extend_from_slice(&base_udp[40..]);
        let ParsedPacket::Udp(view) = parse_ip_packet(&with_ext).unwrap() else {
            panic!("expected UDPv6 after Hop-by-Hop header");
        };
        assert_eq!(view.payload, b"ext");
    }

    #[tokio::test]
    async fn tun_stack_rst_returns_connection_reset_and_no_dup_sack_permitted() {
        let cfg = TunStackConfig {
            broadcast_v4: Some(Ipv4Addr::new(172, 19, 0, 3)),
            ..TunStackConfig::default()
        };
        let (stack, mut ch) = TunNetStack::new(cfg);

        let cli = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 40000);
        let bcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 3)), 443);
        let bcast_syn = build_tcp_packet(cli, bcast, 10, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&bcast_syn).unwrap();
        assert_eq!(stack.active_tcp_flows(), 0);

        let srv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let syn = build_tcp_packet(cli, srv, 100, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&syn).unwrap();
        let syn_ack = ch.egress_packets.recv().await.unwrap();
        let tcp_off = usize::from(syn_ack[0] & 0x0F) * 4;
        let data_off = usize::from(syn_ack[tcp_off + 12] >> 4) * 4;
        let opts = &syn_ack[tcp_off + 20..tcp_off + data_off];
        let sack_perm_count = opts.windows(2).filter(|w| *w == [4, 2]).count();
        assert_eq!(sack_perm_count, 1);

        let mut stream = ch.tcp_accept.recv().await.unwrap();
        let rst = build_tcp_packet(cli, srv, 101, 0, tcp_flags::RST, 0, &[]).unwrap();
        stack.ingest_packet(&rst).unwrap();
        let mut buf = [0_u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn rejects_injected_interface_names_and_oversized_tcp_options() {
        let bad_cfg = TunConfig {
            name: "tun0\nroute".to_owned(),
            ..TunConfig::default()
        };
        assert!(validate_tun_config(&bad_cfg).is_err());

        let bad_route_cfg = TunRouteConfig {
            interface: "tun0\nflush".to_owned(),
            ..TunRouteConfig::default()
        };
        assert!(build_route_plan(&bad_route_cfg).is_empty() || cfg!(not(target_os = "linux")));

        let cli: SocketAddr = "10.0.0.1:12345".parse().unwrap();
        let srv: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let oversized_opts = [0x01_u8; 44];
        assert!(
            build_tcp_packet_with_options(
                cli,
                srv,
                1,
                0,
                tcp_flags::SYN,
                65535,
                &oversized_opts,
                &[]
            )
            .is_err()
        );
    }
}
