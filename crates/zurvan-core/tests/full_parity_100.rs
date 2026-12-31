use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zurvan_core::{BalancerGroup, BalancerStrategy, LeastLoadConfig, NodeHealth};
use zurvan_dns::{
    DhcpResolver, HostsResolver, MultiPoolFakeIp, RcodeResolver, TailscaleDnsResolver,
    encode_edns0_client_subnet,
};
use zurvan_net::UdsAddress;
use zurvan_proto::{
    CSTP_TYPE_DATA, DerpClient, DerpServer, Hysteria1XPlusObfuscator, MasqueCapsule, MieruStream,
    ReversePortal, ReversePortalConfig, TailscaleNodeState, TorOutbound, TorOutboundConfig,
    build_stun_binding_response, decode_cstp_frame, decode_http3_ip_datagram,
    decode_masque_capsule, decode_naive_padded_frame, decode_openvpn_data_v2, derive_mieru_key,
    encode_cstp_frame, encode_http3_ip_datagram, encode_hy1_client_hello, encode_masque_capsule,
    encode_naive_padded_frame, encode_openvpn_data_v2, read_reverse_handshake,
    write_reverse_handshake,
};
use zurvan_route::{ExtendedRouteContext, LogicalMode, RoutePredicate};
use zurvan_tls::BrowserProfile;
use zurvan_transport::{
    HeaderCustomMask, MKCP_CMD_PUSH, MkcpSegment, QuicFinalmaskParams, SudokuMask,
    build_meek_post_request, decode_mkcp_segment, encode_mkcp_segment, parse_meek_http_response,
};
use zurvan_tun::{
    Nat64Translator, build_syn_ack_options, build_tcp_sack_option, parse_tcp_sack_options,
};

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn section1_protocols_masque_derp_server_naive_mieru_hy1_vpn_tor_reverse() {
    let cap = MasqueCapsule::AddressAssign {
        request_id: 7,
        ip: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
        prefix_len: 32,
    };
    let enc_cap = encode_masque_capsule(&cap).unwrap();
    let (dec_cap, n) = decode_masque_capsule(&enc_cap).unwrap();
    assert_eq!(dec_cap, cap);
    assert_eq!(n, enc_cap.len());

    let dgram = encode_http3_ip_datagram(0, 0, b"ip-payload").unwrap();
    let (qsid, cid, body) = decode_http3_ip_datagram(&dgram).unwrap();
    assert_eq!((qsid, cid, body), (0, 0, b"ip-payload".as_slice()));

    let padded = encode_naive_padded_frame(b"naive-hello", 9);
    let (unpadded, consumed) = decode_naive_padded_frame(&padded).unwrap();
    assert_eq!(unpadded, b"naive-hello");
    assert_eq!(consumed, padded.len());

    let hy1_obfs = Hysteria1XPlusObfuscator::new("hy1-secret");
    let salt = [0x42_u8; 16];
    let wrapped = hy1_obfs.obfuscate(&salt, b"hy1-udp");
    assert_eq!(hy1_obfs.deobfuscate(&wrapped).unwrap(), b"hy1-udp");
    assert_ne!(
        encode_hy1_client_hello("auth", 50, 100).unwrap(),
        [] as [u8; 0]
    );

    let (m_cli, m_srv) = tokio::io::duplex(4096);
    let m_key = derive_mieru_key("alice", "pass");
    let mut mc = MieruStream::new(m_cli, m_key, 1200);
    let mut ms = MieruStream::new(m_srv, m_key, 1200);
    mc.write_all(b"mieru-stream-data").await.unwrap();
    mc.flush().await.unwrap();
    let mut mbuf = [0_u8; 17];
    ms.read_exact(&mut mbuf).await.unwrap();
    assert_eq!(&mbuf, b"mieru-stream-data");

    let ovpn = encode_openvpn_data_v2(3, 0x0012_3456, b"ovpn-pkt");
    assert_eq!(
        decode_openvpn_data_v2(&ovpn).unwrap(),
        (3, 0x0012_3456, b"ovpn-pkt".as_slice())
    );
    let cstp = encode_cstp_frame(CSTP_TYPE_DATA, b"cstp-pkt").unwrap();
    assert_eq!(
        decode_cstp_frame(&cstp).unwrap(),
        (CSTP_TYPE_DATA, b"cstp-pkt".as_slice())
    );

    let tor = TorOutbound::new(TorOutboundConfig::default());
    assert!(tor.build_tor_args().iter().any(|a| a == "--SocksPort"));

    let mut stun_req = [0_u8; 20];
    stun_req[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    stun_req[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
    stun_req[8..20].copy_from_slice(&[9_u8; 12]);
    let stun_resp =
        build_stun_binding_response(&stun_req, SocketAddr::from(([203, 0, 113, 5], 41641)))
            .unwrap();
    assert_eq!(&stun_resp[0..2], &0x0101_u16.to_be_bytes());

    let srv_state = TailscaleNodeState::generate();
    let c1_state = TailscaleNodeState::generate();
    let c2_state = TailscaleNodeState::generate();
    let clients = Arc::new(dashmap::DashMap::new());
    let (c1_io, s1_io) = tokio::io::duplex(64 * 1024);
    let (c2_io, s2_io) = tokio::io::duplex(64 * 1024);
    let sk = srv_state.node_private_key;
    let cl1 = Arc::clone(&clients);
    let cl2 = Arc::clone(&clients);
    tokio::spawn(async move {
        let _ = DerpServer::serve_stream(sk, cl1, s1_io).await;
    });
    tokio::spawn(async move {
        let _ = DerpServer::serve_stream(sk, cl2, s2_io).await;
    });
    let dc1 = DerpClient::connect_on_stream(
        c1_io,
        "derp.local",
        c1_state.node_private_key,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let dc2 = DerpClient::connect_on_stream(
        c2_io,
        "derp.local",
        c2_state.node_private_key,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut rx2 = dc2.subscribe_peer(c1_state.node_public_key());
    dc1.send_packet(c2_state.node_public_key(), b"wg-over-derper".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"wg-over-derper");

    let portal = ReversePortal::new(ReversePortalConfig {
        tag: "portal".to_owned(),
        domain: "private.zurvan".to_owned(),
    });
    let mut bridge_rx = portal.register_bridge("b1".to_owned());
    let (mut rev_c, mut rev_s) = tokio::io::duplex(1024);
    write_reverse_handshake(&mut rev_c, "private.zurvan")
        .await
        .unwrap();
    assert_eq!(
        read_reverse_handshake(&mut rev_s).await.unwrap(),
        "private.zurvan"
    );
    portal.dispatch_to_bridge(Box::new(rev_c)).await.unwrap();
    assert!(bridge_rx.recv().await.is_some());
}

#[test]
fn section2_transports_finalmask_v26_mkcp_meek_uds_and_utls_matrix() {
    let hcm = HeaderCustomMask {
        client_prefix: b"ZURV".to_vec(),
        server_prefix: b"RESP".to_vec(),
    };
    assert_eq!(hcm.wrap_outbound(b"data"), b"ZURVdata");
    assert_eq!(hcm.unwrap_inbound(b"RESPok"), Some(b"ok".as_slice()));

    let sudoku = SudokuMask::new("s3cr3t", true);
    let masked = sudoku.encode(b"high-entropy-tls-hello");
    assert!(masked.iter().all(u8::is_ascii_alphabetic));
    assert_eq!(sudoku.decode(&masked).unwrap(), b"high-entropy-tls-hello");

    let qp = QuicFinalmaskParams {
        congestion: Some("brutal".to_owned()),
        brutal_up_mbps: Some(100),
        brutal_down_mbps: Some(200),
        udp_hop_ports: Some("20000-30000".to_owned()),
        udp_hop_interval_secs: Some(30),
    };
    assert_eq!(qp.udp_hop_interval_secs, Some(30));

    let seg = MkcpSegment {
        conv: 42,
        cmd: MKCP_CMD_PUSH,
        frg: 0,
        wnd: 128,
        ts: 1000,
        sn: 1,
        una: 0,
        payload: b"mkcp-body".to_vec(),
    };
    let enc = encode_mkcp_segment(&seg).unwrap();
    let (dec, consumed) = decode_mkcp_segment(&enc).unwrap();
    assert_eq!(dec, seg);
    assert_eq!(consumed, enc.len());

    let post = build_meek_post_request("cdn.test", "/meek", "sid-1", b"hello");
    assert!(String::from_utf8_lossy(&post).contains("X-Session-Id: sid-1"));
    assert_eq!(
        parse_meek_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap(),
        b"ok"
    );

    assert_eq!(
        UdsAddress::parse("/dev/shm/zurvan.sock,0666"),
        Some(UdsAddress::Path {
            path: "/dev/shm/zurvan.sock".into(),
            mode: Some(0o666),
        })
    );
    assert_eq!(
        UdsAddress::parse("@zurvan_abs"),
        Some(UdsAddress::Abstract("zurvan_abs".to_owned()))
    );
    assert_eq!(
        UdsAddress::parse("@@zurvan_pad"),
        Some(UdsAddress::PaddedAbstract("zurvan_pad".to_owned()))
    );

    for name in [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
        "randomizednoalpn",
    ] {
        let prof = BrowserProfile::parse(name).unwrap();
        let spec = prof.spec();
        if name == "randomizednoalpn" {
            assert_eq!(spec.alpn, [] as [&str; 0]);
        } else {
            assert_ne!(spec.cipher_suites, [] as [u16; 0]);
        }
    }
}

#[test]
fn section4_5_routing_dns_balancers_sack_nat64() {
    let pred = RoutePredicate::Logical {
        mode: LogicalMode::And,
        rules: vec![
            RoutePredicate::ClashMode("rule".to_owned()),
            RoutePredicate::NetworkType("wifi".to_owned()),
            RoutePredicate::Logical {
                mode: LogicalMode::Or,
                rules: vec![RoutePredicate::DomainSuffix("blocked.ir".to_owned())],
                invert: true,
            },
        ],
        invert: false,
    };
    let ctx = ExtendedRouteContext {
        domain: Some("api.github.com".to_owned()),
        clash_mode: Some("rule".to_owned()),
        network_type: Some("wifi".to_owned()),
        ..ExtendedRouteContext::default()
    };
    assert!(pred.matches(&ctx));

    let mut hosts = HostsResolver::new();
    hosts.parse_hosts_text("127.0.0.1 local.zurvan\n");
    assert_eq!(
        hosts.lookup("local.zurvan"),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    let _dhcp = DhcpResolver::from_resolv_conf(None);
    assert_eq!(RcodeResolver::new(3).rcode, 3);
    let ts_dns = TailscaleDnsResolver::new();
    ts_dns.set_record(
        "exit.ts.net",
        vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
    );
    assert_eq!(ts_dns.lookup("exit.ts.net").len(), 1);

    let mp = MultiPoolFakeIp::new(vec![
        ("198.18.0.0/16".parse().unwrap(), 64),
        ("fc00::/18".parse().unwrap(), 64),
    ]);
    let f4 = mp.allocate_v4("alpha.test").unwrap();
    assert_eq!(mp.reverse_lookup(f4).as_deref(), Some("alpha.test"));
    let ecs = encode_edns0_client_subnet("203.0.113.0/24".parse().unwrap());
    assert_eq!(&ecs[0..2], &8_u16.to_be_bytes());

    let mut bal = BalancerGroup::new("ll", BalancerStrategy::LeastLoad, Some("direct".to_owned()));
    bal.least_load = LeastLoadConfig {
        expected: 1,
        ..LeastLoadConfig::default()
    };
    let chosen = bal.select(&[
        NodeHealth {
            tag: "slow".to_owned(),
            alive: true,
            rtt: Duration::from_millis(300),
            error_rate: 0.0,
        },
        NodeHealth {
            tag: "fast".to_owned(),
            alive: true,
            rtt: Duration::from_millis(20),
            error_rate: 0.0,
        },
    ]);
    assert_eq!(chosen.as_deref(), Some("fast"));

    let syn_opts = build_syn_ack_options(1400, Some(7));
    let (sack_perm, _) = parse_tcp_sack_options(&syn_opts);
    assert!(sack_perm);
    let sack_opt = build_tcp_sack_option(&[(1000, 2200), (3400, 4600)]);
    let (_, blocks) = parse_tcp_sack_options(&sack_opt);
    assert_eq!(blocks, vec![(1000, 2200), (3400, 4600)]);

    let nat64 = Nat64Translator::default();
    let v4 = Ipv4Addr::new(1, 1, 1, 1);
    let v6 = nat64.synthesize_ipv6(v4);
    assert_eq!(nat64.extract_ipv4(v6), Some(v4));
    let pkt6 = nat64.translate_v4_to_v6_header(Ipv4Addr::new(192, 0, 2, 1), v4, 6, 64, b"tcp");
    assert_eq!(pkt6.len(), 43);
}
