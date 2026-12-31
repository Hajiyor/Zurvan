use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zurvan_common::{
    Address, Network, Outbound, PacketConn, ProxyStream, Result, SessionMeta, ZurvanError,
};
use zurvan_config::{
    CompatSource, InboundSettings, OutboundSettings, RuleAction, TransportConfig,
    convert_compat_json, parse_share_uri,
};
use zurvan_core::{CircuitBreakerConfig, NoResponseFallbackOutbound, OutboundManager};
use zurvan_proto::tailscale::{
    DerpFrame, DerpMap, DiscoEndpointTable, DiscoMessage, MagicDnsConfig, NetMap,
    TailscaleControlConfig, TailscaleNodeState, TailscaleOutbound, TailscaleOutboundConfig,
    TailscalePeer, decode_disco_message, encode_disco_message, read_derp_frame, write_derp_frame,
};
use zurvan_route::{
    MmapRuleSet, RouteContext, Router, RuleSetCompiler, RuleSpec, SRS_VERSION_3, encode_srs,
};
use zurvan_transport::{AdaptivePaddingProfile, XhttpH2Stream, XhttpMode, accept_xhttp_h2};

#[derive(Debug)]
struct SilentHangOutbound;

impl Outbound for SilentHangOutbound {
    fn tag(&self) -> &'static str {
        "silent-primary"
    }

    fn dial_tcp<'a>(
        &'a self,
        _meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _hold = server;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            Ok(Box::new(client) as Box<dyn ProxyStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move { Err(ZurvanError::Other("unused".into())) })
    }
}

#[derive(Debug)]
struct EchoFallbackOutbound;

impl Outbound for EchoFallbackOutbound {
    fn tag(&self) -> &'static str {
        "echo-fallback"
    }

    fn dial_tcp<'a>(
        &'a self,
        _meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = server.read(&mut buf).await
                    && n > 0
                {
                    let _ = server.write_all(&buf[..n]).await;
                    let _ = server.flush().await;
                }
            });
            Ok(Box::new(client) as Box<dyn ProxyStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move { Err(ZurvanError::Other("unused".into())) })
    }
}

#[tokio::test]
async fn phase1_xhttp_split_and_extra_config_parity() {
    let uri = "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?type=xhttp&mode=packet-up&path=%2Fx&extra=%7B%22scMaxEachPostBytes%22%3A524288%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A8%2C%22maxConnections%22%3A2%7D%7D#xhttp-node";
    let ob = parse_share_uri(uri).unwrap();
    let OutboundSettings::Vless { transport, .. } = ob.settings else {
        panic!("expected VLESS");
    };
    let Some(TransportConfig::Xhttp {
        mode,
        sc_max_each_post_bytes,
        xmux,
        ..
    }) = transport
    else {
        panic!("expected XHTTP transport");
    };
    assert_eq!(mode.as_deref(), Some("packet-up"));
    assert_eq!(sc_max_each_post_bytes, Some(524_288));
    assert_eq!(xmux.unwrap().max_concurrency, Some(8));

    let pad = AdaptivePaddingProfile::default();
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        let mut s = accept_xhttp_h2(s_io, "/x").await.unwrap();
        let mut buf = [0_u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let mut cli =
        XhttpH2Stream::connect_mode(c_io, "example.com", "/x", XhttpMode::PacketUp, &pad, None)
            .await
            .unwrap();
    cli.write_all(b"phase1-xhttp!!").await.unwrap();
    let mut got = [0_u8; 14];
    cli.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"phase1-xhttp!!");
    cli.shutdown().await.unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn phase2_xray_sockopt_finalmask_and_no_response_fallback_replay() {
    let xray_json = r#"{
        "outbounds": [
            {
                "tag": "direct-ff",
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {
                        "dialMode": "oob",
                        "tcpUserTimeout": 5000,
                        "fallback": {
                            "noResponseFallbackDialerProxy": {
                                "dialerProxy": "backup-proxy",
                                "waitMs": 200,
                                "maxBufferSize": 4096
                            }
                        }
                    },
                    "finalmask": {
                        "tcp": [
                            { "type": "fragment", "settings": { "packets": "tlshello", "lengths": "10-20", "delays": "1-2" } }
                        ]
                    }
                }
            },
            { "tag": "backup-proxy", "protocol": "freedom" }
        ]
    }"#;
    let res = convert_compat_json(xray_json, CompatSource::XrayCore).unwrap();
    let first = &res.config.outbounds[0];
    assert_eq!(
        first.sockopt.as_ref().and_then(|s| s.dial_mode.as_deref()),
        Some("oob")
    );
    assert_eq!(
        first
            .sockopt
            .as_ref()
            .and_then(|s| s.no_response_fallback.as_ref())
            .map(|f| f.dialer_proxy.as_str()),
        Some("backup-proxy")
    );
    assert_eq!(first.finalmask.as_ref().map(|f| f.tcp.len()), Some(1));

    let mgr = Arc::new(OutboundManager::new(CircuitBreakerConfig::default()));
    mgr.register_shared(Arc::new(EchoFallbackOutbound), None);
    let fb = NoResponseFallbackOutbound::new(
        "fb-test".to_owned(),
        Arc::new(SilentHangOutbound),
        "echo-fallback".to_owned(),
        Arc::clone(&mgr),
        Duration::from_millis(120),
        4096,
    );
    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555),
        Address::from_domain("example.com".to_owned(), 443),
        "test",
    );
    let mut stream = fb.dial_tcp(&meta).await.unwrap();
    stream.write_all(b"replayed-client-hello").await.unwrap();
    let mut reply = [0_u8; 21];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
        .await
        .expect("fallback should replay buffered write and respond")
        .unwrap();
    assert_eq!(&reply, b"replayed-client-hello");
}

#[test]
fn phase4_srs_binary_ruleset_and_singbox_actions() {
    let mut comp = RuleSetCompiler::new();
    comp.add_suffix_domain("tailscale.com");
    comp.add_cidr("100.64.0.0/10".parse().unwrap());
    let srs_bytes = encode_srs(&comp.finish(), SRS_VERSION_3).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let srs_path = dir.path().join("ts.srs");
    std::fs::write(&srs_path, &srs_bytes).unwrap();
    let loaded = Arc::new(MmapRuleSet::open(&srs_path).unwrap());

    let router = Router::new(
        vec![RuleSpec {
            rule_sets: vec![loaded],
            outbound: "tailscale".to_owned(),
            ..RuleSpec::default()
        }],
        "direct".to_owned(),
    )
    .unwrap();
    let ctx = RouteContext {
        inbound_tag: "tun",
        network: Network::Tcp,
        protocol: None,
        domain: Some("login.tailscale.com"),
        dest_ip: None,
        dest_port: 443,
        source_ip: None,
        source_port: None,
        user_id: None,
        process_name: None,
        process_uid: None,
        wifi_ssid: None,
        wifi_bssid: None,
    };
    assert_eq!(router.route(&ctx).outbound.as_ref(), "tailscale");

    let sb_json = r#"{
        "inbounds": [
            { "type": "tailscale", "tag": "ts-in", "advertise_exit_node": true }
        ],
        "endpoints": [
            { "type": "tailscale", "tag": "ts-out", "exit_node": "exit-eu", "accept_routes": true }
        ],
        "route": {
            "rule_set": [
                { "tag": "geoip-ir", "type": "remote", "url": "https://example.com/geoip.srs", "update_interval": "1d" }
            ],
            "rules": [
                { "protocol": "dns", "action": "hijack-dns" },
                { "domain_suffix": ["ads.example"], "action": "reject", "method": "drop" }
            ],
            "final": "ts-out"
        }
    }"#;
    let conv = convert_compat_json(sb_json, CompatSource::SingBox).unwrap();
    assert!(matches!(
        conv.config.inbounds[0].settings,
        InboundSettings::Tailscale {
            advertise_exit_node: true,
            ..
        }
    ));
    assert!(matches!(
        conv.config.outbounds[0].settings,
        OutboundSettings::Tailscale { .. }
    ));
    assert_eq!(conv.config.route.rule_sets.len(), 1);
    assert_eq!(
        conv.config.route.rule_sets[0].update_interval_secs,
        Some(86_400)
    );
    assert_eq!(conv.config.route.rules[1].action, RuleAction::RejectDrop);
}

#[tokio::test]
async fn phase5_and_6_tailscale_server_client_derp_disco_magicdns() {
    let state = TailscaleNodeState::generate();
    let ctrl = TailscaleControlConfig {
        advertise_exit_node: true,
        ..TailscaleControlConfig::default()
    };
    let req = ctrl.build_register_request(&state);
    assert!(req.advertise_routes.iter().any(|r| r == "0.0.0.0/0"));

    let (mut a, mut b) = tokio::io::duplex(4096);
    let ping = DerpFrame::Ping(*b"12345678");
    write_derp_frame(&mut a, &ping).await.unwrap();
    assert_eq!(read_derp_frame(&mut b).await.unwrap(), ping);

    let cmm = DiscoMessage::CallMeMaybe {
        my_endpoints: vec!["198.51.100.10:41641".parse().unwrap()],
    };
    assert_eq!(
        decode_disco_message(&encode_disco_message(&cmm)).unwrap(),
        cmm
    );

    let ts_ob = TailscaleOutbound::new(TailscaleOutboundConfig {
        tag: "ts-client".to_owned(),
        exit_node: Some("exit-node".to_owned()),
        ..TailscaleOutboundConfig::default()
    })
    .unwrap();
    let peer_ip: IpAddr = "100.64.0.42".parse().unwrap();
    ts_ob.update_netmap(NetMap {
        self_addresses: vec!["100.64.0.2".parse().unwrap()],
        self_node_key: ts_ob.node_state().node_public_key(),
        peers: vec![TailscalePeer {
            id: 7,
            name: "exit-node.tailnet.ts.net".to_owned(),
            node_key: [0x99; 32],
            disco_key: [0x88; 32],
            addresses: vec![peer_ip],
            allowed_ips: vec!["10.0.0.0/8".parse().unwrap()],
            endpoints: vec!["198.51.100.10:41641".parse().unwrap()],
            home_derp: 1,
            is_exit_node: true,
        }],
        derp_map: DerpMap::default(),
        dns: MagicDnsConfig {
            suffix: "tailnet.ts.net".to_owned(),
            resolvers: vec!["100.100.100.100".parse().unwrap()],
        },
    });
    assert_eq!(
        ts_ob.resolve_magic_dns("exit-node.tailnet.ts.net"),
        vec![peer_ip]
    );

    let mut disco = DiscoEndpointTable::new();
    disco.record_pong(
        [0x99; 32],
        "198.51.100.10:41641".parse().unwrap(),
        Duration::from_millis(8),
    );
    assert_eq!(
        disco.best_direct_endpoint(&[0x99; 32], Duration::from_secs(30)),
        Some("198.51.100.10:41641".parse().unwrap())
    );

    for scheme in ["tailscale", "ts", "tc"] {
        let uri = format!(
            "{scheme}://hskey-auth-test@65.109.191.197:8443?exit_node=zurvan-hel1&hostname=mybox#ts-hel1"
        );
        let parsed = parse_share_uri(&uri).unwrap();
        assert_eq!(parsed.tag, "ts-hel1");
        let OutboundSettings::Tailscale {
            control_url,
            exit_node,
            hostname,
            ..
        } = &parsed.settings
        else {
            panic!("expected Tailscale outbound");
        };
        assert_eq!(control_url.as_deref(), Some("https://65.109.191.197:8443"));
        assert_eq!(exit_node.as_deref(), Some("zurvan-hel1"));
        assert_eq!(hostname.as_deref(), Some("mybox"));
    }
}
