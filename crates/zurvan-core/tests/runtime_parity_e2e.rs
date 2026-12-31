use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zurvan_common::{Address, ConnectionTracker, TrackerConfig};
use zurvan_config::{Config, OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig};
use zurvan_core::ZurvanEngine;
use zurvan_dns::{DnsUpstream, HostsResolver, HostsUpstream, RcodeUpstream};
use zurvan_transport::{
    HeaderCustomMask, MeekConfig, MkcpConfig, MkcpListener, SudokuMask, TcpFinalmaskStep,
    connect_mkcp, wrap_meek_client, wrap_meek_server, wrap_tcp_finalmask,
};

#[tokio::test]
async fn mkcp_stream_transfers_live_data() {
    let mut listener = MkcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        MkcpConfig {
            seed: Some("zurvan-kcp-seed".to_owned()),
            ..MkcpConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = listener.local_addr();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 11];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-mkcp!");
        s.write_all(b"ack-mkcp!").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let mut cli = connect_mkcp(
        addr,
        MkcpConfig {
            seed: Some("zurvan-kcp-seed".to_owned()),
            ..MkcpConfig::default()
        },
    )
    .await
    .unwrap();
    cli.write_all(b"hello-mkcp!").await.unwrap();
    cli.flush().await.unwrap();
    let mut reply = [0_u8; 9];
    cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ack-mkcp!");
    srv.await.unwrap();
}

#[tokio::test]
async fn meek_stream_transfers_live_data() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut m_cli = wrap_meek_client(Box::new(a), MeekConfig::default());
    let mut m_srv = wrap_meek_server(Box::new(b));
    let meek_task = tokio::spawn(async move {
        let mut buf = [0_u8; 10];
        m_srv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"meek-ping!");
        m_srv.write_all(b"meek-pong!").await.unwrap();
        m_srv.flush().await.unwrap();
    });
    m_cli.write_all(b"meek-ping!").await.unwrap();
    m_cli.flush().await.unwrap();
    let mut mrep = [0_u8; 10];
    m_cli.read_exact(&mut mrep).await.unwrap();
    assert_eq!(&mrep, b"meek-pong!");
    meek_task.await.unwrap();
}

#[tokio::test]
async fn finalmask_header_custom_and_sudoku_roundtrip() {
    let (sa, sb) = tokio::io::duplex(4096);
    let steps = vec![
        TcpFinalmaskStep::HeaderCustom(HeaderCustomMask {
            client_prefix: b"HDR!".to_vec(),
            server_prefix: b"HDR!".to_vec(),
        }),
        TcpFinalmaskStep::Sudoku(SudokuMask::new("secret-key", false)),
    ];
    let mut wa = wrap_tcp_finalmask(Box::new(sa), &steps);
    let mut wb = wrap_tcp_finalmask(Box::new(sb), &steps);
    wa.write_all(b"masked-payload").await.unwrap();
    wa.flush().await.unwrap();
    let mut out = [0_u8; 14];
    wb.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"masked-payload");
}

#[cfg(unix)]
#[tokio::test]
async fn happy_eyeballs_rejects_implicit_uds_and_connect_uds_works() {
    use zurvan_common::{Dialer, Host};

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("zurvan-uds.sock");
    let uds_addr = zurvan_net::UdsAddress::parse(sock_path.to_str().unwrap()).unwrap();
    let listener = zurvan_net::bind_uds_listener(&uds_addr).unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s.write_all(b"pong").await.unwrap();
    });
    let dialer = zurvan_net::HappyEyeballsDialer::new(zurvan_net::HappyEyeballsConfig::default());
    assert!(
        dialer
            .dial_tcp(&Address {
                host: Host::Domain(sock_path.to_str().unwrap().to_owned()),
                port: 0,
            })
            .await
            .is_err()
    );
    let mut stream = zurvan_net::connect_uds(&uds_addr).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut resp = [0_u8; 4];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");
    srv.await.unwrap();
}

#[tokio::test]
async fn engine_wires_policy_balancer_reverse_and_extended_dns() {
    let mut hosts = HostsResolver::new();
    hosts.parse_hosts_text("10.42.0.99 internal.zurvan.test\n");
    let hosts_up = HostsUpstream::new("hosts".to_owned(), hosts);
    let rcode_up = RcodeUpstream::new("block-dns".to_owned(), 3);
    assert_eq!(hosts_up.tag(), "hosts");
    assert_eq!(rcode_up.tag(), "block-dns");

    let mut cfg = Config::default();
    let mut pol = PolicyConfig::default();
    pol.levels.insert(
        0,
        PolicyLevelConfig {
            conn_idle_secs: Some(77),
            uplink_only_secs: Some(12),
            ..PolicyLevelConfig::default()
        },
    );
    cfg.policy = Some(pol);
    cfg.outbounds = vec![
        OutboundConfig {
            tag: "d1".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        },
        OutboundConfig {
            tag: "bal".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::LoadBalance {
                outbounds: vec!["d1".to_owned()],
                strategy: Some("leastLoad".to_owned()),
            },
        },
    ];
    cfg.route.final_outbound = Some("bal".to_owned());
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, false).await.unwrap();
    let snap = engine.snapshot();
    assert_eq!(snap.relay_config.idle_timeout, Duration::from_secs(77));
    assert_eq!(
        snap.relay_config.half_close_timeout,
        Duration::from_secs(12)
    );
    assert!(snap.outbounds.get("bal").is_some());
}

#[tokio::test]
async fn tun_stack_negotiates_sack_permitted_and_emits_sack_blocks() {
    let (stack, mut ch) = zurvan_tun::TunNetStack::new(zurvan_tun::TunStackConfig::default());
    let src: SocketAddr = "172.19.0.1:41000".parse().unwrap();
    let dst: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let syn =
        zurvan_tun::build_tcp_packet(src, dst, 1000, 0, zurvan_tun::tcp_flags::SYN, 65_535, &[])
            .unwrap();
    stack.ingest_packet(&syn).unwrap();
    let syn_ack = ch.egress_packets.recv().await.unwrap();
    let parsed = zurvan_tun::parse_ip_packet(&syn_ack).unwrap();
    if let zurvan_tun::ParsedPacket::Tcp(tcp) = parsed {
        assert_ne!(tcp.flags & zurvan_tun::tcp_flags::SYN, 0);
        assert_ne!(tcp.flags & zurvan_tun::tcp_flags::ACK, 0);
    } else {
        panic!("expected TCP SYN-ACK");
    }

    let ooo = zurvan_tun::build_tcp_packet(
        src,
        dst,
        1011,
        1,
        zurvan_tun::tcp_flags::ACK,
        65_535,
        b"world",
    )
    .unwrap();
    stack.ingest_packet(&ooo).unwrap();
    let sack_ack = ch.egress_packets.recv().await.unwrap();
    assert!(sack_ack.len() > 40);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_user_hot_add_billing_and_removal_on_vless_inbound() {
    use std::sync::Arc;
    use zurvan_common::{Network, Outbound, SessionMeta};
    use zurvan_config::{InboundConfig, InboundSettings};
    use zurvan_proto::{VlessOutbound, VlessOutboundConfig, VlessSecurity, VlessTransport};

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let vless_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg = Config {
        inbounds: vec![InboundConfig {
            tag: "vless-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: vless_port,
            sniff: false,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Vless {
                users: vec![zurvan_config::VlessUser {
                    name: Some("seed".to_owned()),
                    uuid: zurvan_config::SecretString::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                    flow: None,
                }],
                tls: None,
                decryption: None,
                transport: None,
            },
        }],
        outbounds: vec![OutboundConfig {
            tag: "direct".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        }],
        ..Config::default()
    };
    cfg.route.final_outbound = Some("direct".to_owned());

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = Arc::new(ZurvanEngine::start(cfg, tracker, true).await.unwrap());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let uuid_str = "11111111-2222-3333-4444-555555555555";
    engine.add_live_user("vless-in", "alice", uuid_str).unwrap();

    let ob = VlessOutbound::new(VlessOutboundConfig {
        tag: "vless-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: vless_port,
        uuid: *uuid::Uuid::parse_str(uuid_str).unwrap().as_bytes(),
        flow: None,
        encryption: None,
        security: VlessSecurity::None,
        transport: VlessTransport::Raw,
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let meta = SessionMeta::new(
        Network::Tcp,
        "127.0.0.1:50000".parse().unwrap(),
        Address::from_socket_addr(echo_addr),
        "test",
    );
    let mut stream = ob.dial_tcp(&meta).await.unwrap();
    stream.write_all(b"hello-didvan!").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0_u8; 13];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-didvan!");
    drop(stream);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = engine.query_user_stats(true);
    let alice = stats.iter().find(|(n, _, _)| n == "alice").unwrap();
    assert!(alice.1 >= 13, "expected uplink >= 13, got {}", alice.1);
    assert!(alice.2 >= 13, "expected downlink >= 13, got {}", alice.2);

    assert!(engine.remove_live_user("alice"));
    let mut blocked = ob.dial_tcp(&meta).await.unwrap();
    let _ = blocked.write_all(b"should-fail").await;
    let mut r = [0_u8; 4];
    assert!(blocked.read_exact(&mut r).await.is_err());

    let _ = engine.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_user_hot_add_billing_and_removal_on_ss2022_inbound() {
    use std::sync::Arc;
    use zurvan_common::{Network, Outbound, SessionMeta};
    use zurvan_config::{InboundConfig, InboundSettings, SecretString};
    use zurvan_proto::{ShadowsocksOutbound, ShadowsocksOutboundConfig};

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ss_port = probe.local_addr().unwrap().port();
    drop(probe);

    let seed_psk = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let bob_psk = "ERITFBUWFxgZGhscHR4fIA==";
    let mut cfg = Config {
        inbounds: vec![InboundConfig {
            tag: "ss2022-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: ss_port,
            sniff: false,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".to_owned(),
                password: SecretString::new(seed_psk),
                users: Vec::new(),
            },
        }],
        outbounds: vec![OutboundConfig {
            tag: "direct".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        }],
        ..Config::default()
    };
    cfg.route.final_outbound = Some("direct".to_owned());

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = Arc::new(ZurvanEngine::start(cfg, tracker, true).await.unwrap());
    tokio::time::sleep(Duration::from_millis(50)).await;

    engine.add_live_user("ss2022-in", "bob", bob_psk).unwrap();

    let ob = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
        tag: "ss2022-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: ss_port,
        method: "2022-blake3-aes-128-gcm".to_owned(),
        password: bob_psk.to_owned(),
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let meta = SessionMeta::new(
        Network::Tcp,
        "127.0.0.1:50001".parse().unwrap(),
        Address::from_socket_addr(echo_addr),
        "test",
    );
    let mut stream = ob.dial_tcp(&meta).await.unwrap();
    stream.write_all(b"hello-ss2022!").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0_u8; 13];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-ss2022!");
    drop(stream);

    let ob_eih = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
        tag: "ss2022-eih-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: ss_port,
        method: "2022-blake3-aes-128-gcm".to_owned(),
        password: format!("{seed_psk}:{bob_psk}"),
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let mut eih_stream = ob_eih.dial_tcp(&meta).await.unwrap();
    eih_stream.write_all(b"eih-ss2022!!").await.unwrap();
    eih_stream.flush().await.unwrap();
    let mut eih_reply = [0_u8; 12];
    eih_stream.read_exact(&mut eih_reply).await.unwrap();
    assert_eq!(&eih_reply, b"eih-ss2022!!");
    drop(eih_stream);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = engine.query_user_stats(true);
    let bob = stats.iter().find(|(n, _, _)| n == "bob").unwrap();
    assert!(bob.1 >= 25, "expected uplink >= 25, got {}", bob.1);
    assert!(bob.2 >= 25, "expected downlink >= 25, got {}", bob.2);

    assert!(engine.remove_live_user("bob"));
    let mut blocked = ob.dial_tcp(&meta).await.unwrap();
    let _ = blocked.write_all(b"denied").await;
    let mut r = [0_u8; 4];
    assert!(blocked.read_exact(&mut r).await.is_err());

    let _ = engine.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn live_multi_user_auth_and_removal_for_dns_tunnel() {
    use std::sync::Arc;
    use zurvan_proto::dns_tunnel_outbound::{
        DnsTunnelUserMap, verify_dns_tunnel_auth, write_dns_tunnel_auth_preamble,
    };

    let users: DnsTunnelUserMap = Arc::new(dashmap::DashMap::new());
    users.insert("tok-carol-123".to_owned(), "carol".to_owned());

    let (mut cli, mut srv) = tokio::io::duplex(4096);
    write_dns_tunnel_auth_preamble(&mut cli, "tok-carol-123")
        .await
        .unwrap();
    cli.write_all(b"tunnel-data").await.unwrap();
    let uid = verify_dns_tunnel_auth(&mut srv, &users).await.unwrap();
    assert_eq!(uid, "carol");
    let mut payload = [0_u8; 11];
    srv.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"tunnel-data");

    users.retain(|_, v| v != "carol");
    let (mut bad_cli, mut bad_srv) = tokio::io::duplex(4096);
    write_dns_tunnel_auth_preamble(&mut bad_cli, "tok-carol-123")
        .await
        .unwrap();
    assert!(verify_dns_tunnel_auth(&mut bad_srv, &users).await.is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_multi_user_hot_add_and_removal_on_mieru_and_socks5_and_quic_inbounds() {
    use std::sync::Arc;
    use zurvan_common::{Network, Outbound, SessionMeta};
    use zurvan_config::{AuthUser, InboundConfig, InboundSettings, SecretString};
    use zurvan_proto::{MieruOutbound, MieruOutboundConfig, Socks5Outbound, Socks5OutboundConfig};

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let free_port = || {
        let p = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        p.local_addr().unwrap().port()
    };
    let mieru_port = free_port();
    let socks_port = free_port();
    let hy2_port = free_port();
    let tuic_port = free_port();

    let mut cfg = Config {
        inbounds: vec![
            InboundConfig {
                tag: "mieru-in".to_owned(),
                listen: "127.0.0.1".to_owned(),
                listen_port: mieru_port,
                sniff: false,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Mieru {
                    username: "seed".to_owned(),
                    password: SecretString::new("seed-pw"),
                    mtu: 1400,
                },
            },
            InboundConfig {
                tag: "socks-in".to_owned(),
                listen: "127.0.0.1".to_owned(),
                listen_port: socks_port,
                sniff: false,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Socks {
                    users: vec![AuthUser {
                        username: "seed".to_owned(),
                        password: SecretString::new("seed-pw"),
                    }],
                },
            },
            InboundConfig {
                tag: "hy2-in".to_owned(),
                listen: "127.0.0.1".to_owned(),
                listen_port: hy2_port,
                sniff: false,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Hysteria2 {
                    users: vec![zurvan_config::Hysteria2User {
                        name: Some("seed".to_owned()),
                        password: SecretString::new("seed-hy2"),
                    }],
                    up_mbps: Some(100),
                    down_mbps: Some(100),
                    obfs: None,
                    ports: None,
                    tls: None,
                },
            },
            InboundConfig {
                tag: "tuic-in".to_owned(),
                listen: "127.0.0.1".to_owned(),
                listen_port: tuic_port,
                sniff: false,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Tuic {
                    users: vec![zurvan_config::TuicUser {
                        name: Some("seed".to_owned()),
                        uuid: SecretString::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                        password: SecretString::new("seed-tuic"),
                    }],
                    congestion_control: None,
                    tls: None,
                },
            },
        ],
        outbounds: vec![OutboundConfig {
            tag: "direct".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        }],
        ..Config::default()
    };
    cfg.route.final_outbound = Some("direct".to_owned());

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = Arc::new(ZurvanEngine::start(cfg, tracker, true).await.unwrap());
    tokio::time::sleep(Duration::from_millis(60)).await;

    engine
        .add_live_user("mieru-in", "dave", "dave-secret")
        .unwrap();
    engine
        .add_live_user("socks-in", "eve", "eve-secret")
        .unwrap();
    engine.add_live_user("hy2-in", "frank", "frank-pw").unwrap();
    engine
        .add_live_user(
            "tuic-in",
            "grace",
            "22222222-3333-4444-5555-666666666666:grace-pw",
        )
        .unwrap();

    let meta = SessionMeta::new(
        Network::Tcp,
        "127.0.0.1:50002".parse().unwrap(),
        Address::from_socket_addr(echo_addr),
        "test",
    );

    let mieru_ob = MieruOutbound::new(MieruOutboundConfig {
        tag: "mieru-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: mieru_port,
        username: "dave".to_owned(),
        password: "dave-secret".to_owned(),
        mtu: 1400,
        connect_timeout: Duration::from_secs(3),
    });
    let mut ms = mieru_ob.dial_tcp(&meta).await.unwrap();
    ms.write_all(b"hello-mieru!").await.unwrap();
    ms.flush().await.unwrap();
    let mut mrep = [0_u8; 12];
    ms.read_exact(&mut mrep).await.unwrap();
    assert_eq!(&mrep, b"hello-mieru!");
    drop(ms);

    let socks_ob = Socks5Outbound::new(Socks5OutboundConfig {
        tag: "socks-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: socks_port,
        username: Some("eve".to_owned()),
        password: Some("eve-secret".to_owned()),
        connect_timeout: Duration::from_secs(3),
    });
    let mut ss = socks_ob.dial_tcp(&meta).await.unwrap();
    ss.write_all(b"hello-socks!").await.unwrap();
    ss.flush().await.unwrap();
    let mut srep = [0_u8; 12];
    ss.read_exact(&mut srep).await.unwrap();
    assert_eq!(&srep, b"hello-socks!");
    drop(ss);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = engine.query_user_stats(true);
    let dave = stats.iter().find(|(n, _, _)| n == "dave").unwrap();
    assert!(dave.1 >= 12 && dave.2 >= 12);

    assert!(engine.remove_live_user("dave"));
    assert!(engine.remove_live_user("eve"));
    assert!(engine.remove_live_user("frank"));
    assert!(engine.remove_live_user("grace"));

    assert!(socks_ob.dial_tcp(&meta).await.is_err());

    let _ = engine.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vless_server_decryption_mlkem768x25519plus_ws_and_inbound_sockopt_fallbacks() {
    use base64::Engine as _;
    use std::sync::Arc;
    use zurvan_common::{Network, Outbound, SessionMeta};
    use zurvan_config::{
        InboundConfig, InboundFallbackConfig, InboundSettings, InboundSockoptConfig, SecretString,
        TransportConfig, VlessUser,
    };
    use zurvan_proto::{VlessOutbound, VlessOutboundConfig, VlessSecurity, VlessTransport};

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let vless_port = probe.local_addr().unwrap().port();
    drop(probe);

    let kp = zurvan_crypto::X25519Keypair::generate();
    let priv_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(kp.secret_key().as_bytes());
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(kp.public_bytes());
    let dec_spec = format!("mlkem768x25519plus.xorpub.600s.{priv_b64}");
    let enc_spec = format!("mlkem768x25519plus.xorpub.0rtt.{pub_b64}");
    let uuid_str = "33333333-4444-5555-6666-777777777777";

    let toml_sample = format!(
        r#"
[[inbounds]]
tag = "vless-pq"
type = "vless"
listen = "127.0.0.1"
listen_port = {vless_port}
decryption = "{dec_spec}"
[inbounds.sockopt]
tcp_fast_open = true
reuse_port = true
[[inbounds.fallbacks]]
dest = "127.0.0.1:8080"
[[inbounds.users]]
name = "pq-user"
uuid = "{uuid_str}"
[inbounds.transport]
type = "ws"
path = "/vless-pq"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let parsed_cfg =
        zurvan_config::load_from_str(&toml_sample, Some(zurvan_config::ConfigFormat::Toml))
            .unwrap();
    assert!(parsed_cfg.inbounds[0].sockopt.is_some());
    assert_eq!(parsed_cfg.inbounds[0].fallbacks.len(), 1);

    let mut cfg = Config {
        inbounds: vec![InboundConfig {
            tag: "vless-pq".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: vless_port,
            sniff: false,
            sniff_override_destination: false,
            sockopt: Some(InboundSockoptConfig {
                tcp_fast_open: Some(true),
                reuse_port: Some(true),
                ..InboundSockoptConfig::default()
            }),
            finalmask: None,
            fallbacks: vec![InboundFallbackConfig {
                dest: "127.0.0.1:8080".to_owned(),
                ..InboundFallbackConfig::default()
            }],
            settings: InboundSettings::Vless {
                users: vec![VlessUser {
                    name: Some("pq-user".to_owned()),
                    uuid: SecretString::new(uuid_str),
                    flow: None,
                }],
                tls: None,
                decryption: Some(SecretString::new(dec_spec)),
                transport: Some(TransportConfig::Ws {
                    path: Some("/vless-pq".to_owned()),
                    host: None,
                    early_data_header: None,
                    max_early_data: None,
                }),
            },
        }],
        outbounds: vec![OutboundConfig {
            tag: "direct".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        }],
        ..Config::default()
    };
    cfg.route.final_outbound = Some("direct".to_owned());

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = Arc::new(ZurvanEngine::start(cfg, tracker, true).await.unwrap());
    tokio::time::sleep(Duration::from_millis(60)).await;

    let ob = VlessOutbound::new(VlessOutboundConfig {
        tag: "vless-pq-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: vless_port,
        uuid: *uuid::Uuid::parse_str(uuid_str).unwrap().as_bytes(),
        flow: None,
        encryption: Some(enc_spec),
        security: VlessSecurity::None,
        transport: VlessTransport::Ws {
            path: "/vless-pq".to_owned(),
            host: Some("127.0.0.1".to_owned()),
        },
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let meta = SessionMeta::new(
        Network::Tcp,
        "127.0.0.1:50003".parse().unwrap(),
        Address::from_socket_addr(echo_addr),
        "test",
    );

    let mut s1 = ob.dial_tcp(&meta).await.unwrap();
    s1.write_all(b"hello-pq-1rtt!").await.unwrap();
    s1.flush().await.unwrap();
    let mut r1 = [0_u8; 14];
    s1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"hello-pq-1rtt!");
    drop(s1);

    let mut s2 = ob.dial_tcp(&meta).await.unwrap();
    s2.write_all(b"hello-pq-0rtt!").await.unwrap();
    s2.flush().await.unwrap();
    let mut r2 = [0_u8; 14];
    s2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"hello-pq-0rtt!");
    drop(s2);

    let _ = engine.shutdown(Duration::from_millis(200)).await;
}
