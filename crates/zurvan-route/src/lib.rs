pub mod domain_trie;
pub mod logical;
pub mod process;
pub mod router;
pub mod sniff;
pub mod srs;
pub mod zrs;

pub use domain_trie::DomainTrie;
pub use logical::{ExtendedRouteContext, LogicalMode, RoutePredicate};
pub use process::{
    ProcessInfo, ProcessLookupHook, lookup_process_by_socket, set_process_lookup_hook,
};
pub use router::{
    CompiledRule, RouteActionKind, RouteContext, RouteDecision, Router, RuleSpec,
    current_wifi_info, set_wifi_info,
};
pub use sniff::{
    PeekedStream, SniffConfig, SniffProtocol, SniffResult, sniff_stream, sniff_tcp, sniff_udp,
};
pub use srs::{
    SRS_MAGIC, SRS_VERSION_1, SRS_VERSION_2, SRS_VERSION_3, SrsDecoded, compile_srs_bytes_to_zrs,
    decode_srs, encode_srs, is_srs_bytes,
};
pub use zrs::{
    CompileSummary, MmapRuleSet, RuleSetCompiler, RuleSetData, ZRS_MAGIC, ZRS_VERSION,
    compile_to_zrs_file, encode_zrs,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::AsyncReadExt;
    use zurvan_common::Network;

    use crate::sniff::quic::build_test_quic_v1_initial_packet;

    use super::*;

    fn build_tls_client_hello_handshake(sni: &str, alpn: &str) -> Vec<u8> {
        let mut exts = Vec::new();

        let sni_bytes = sni.as_bytes();
        let sni_list_len = (3 + sni_bytes.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_bytes);

        let alpn_bytes = alpn.as_bytes();
        let alpn_list_len = (1 + alpn_bytes.len()) as u16;
        let alpn_ext_len = 2 + alpn_list_len;
        exts.extend_from_slice(&0x0010_u16.to_be_bytes());
        exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
        exts.extend_from_slice(&alpn_list_len.to_be_bytes());
        exts.push(alpn_bytes.len() as u8);
        exts.extend_from_slice(alpn_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0x00);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xFF) as u8);
        hs.push(((len >> 8) & 0xFF) as u8);
        hs.push((len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[test]
    fn sniffer_extracts_tls_fragmented_http_quic_and_bittorrent() {
        let hs = build_tls_client_hello_handshake("www.cloudflare.com", "h2");
        let rec = wrap_tls_record(&hs);
        let tls = sniff_tcp(&rec).unwrap();
        assert_eq!(tls.protocol, SniffProtocol::Tls);
        assert_eq!(tls.domain.as_deref(), Some("www.cloudflare.com"));
        assert_eq!(tls.alpn.as_deref(), Some("h2"));

        let split = hs.len() / 2;
        let mut frag = wrap_tls_record(&hs[..split]);
        frag.extend_from_slice(&wrap_tls_record(&hs[split..]));
        let tls_frag = sniff_tcp(&frag).unwrap();
        assert_eq!(tls_frag.domain.as_deref(), Some("www.cloudflare.com"));

        let http =
            sniff_tcp(b"GET /index.html HTTP/1.1\r\nHost: api.zurvan.io:8080\r\n\r\n").unwrap();
        assert_eq!(http.protocol, SniffProtocol::Http);
        assert_eq!(http.domain.as_deref(), Some("api.zurvan.io"));

        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let quic_pkt = build_test_quic_v1_initial_packet(&dcid, &hs).unwrap();
        let quic = sniff_udp(&quic_pkt).unwrap();
        assert_eq!(quic.protocol, SniffProtocol::Quic);
        assert_eq!(quic.domain.as_deref(), Some("www.cloudflare.com"));
        assert_eq!(quic.alpn.as_deref(), Some("h2"));

        let bt = sniff_tcp(b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
        assert_eq!(bt.protocol, SniffProtocol::BitTorrent);
    }

    #[tokio::test]
    async fn sniff_stream_falls_through_cleanly_on_server_speaks_first_ssh() {
        let (client, server_side) = tokio::io::duplex(1024);
        let start = Instant::now();
        let (res, mut peeked) = sniff_stream(
            server_side,
            SniffConfig {
                timeout: Duration::from_millis(40),
                ..SniffConfig::default()
            },
        )
        .await
        .unwrap();
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_millis(200));

        drop(client);
        let mut buf = [0_u8; 8];
        assert_eq!(peeked.read(&mut buf).await.unwrap(), 0);
    }

    #[test]
    fn zrs_mmap_ruleset_and_router_match_cidrs_domains_keywords_and_ports() {
        let mut compiler = RuleSetCompiler::new();
        compiler.parse_text_list(
            r"
            # Sample geoip & geosite list
            10.0.0.0/8
            192.168.0.0/16
            2001:db8::/32
            full:exact.only.example
            domain:internal.corp
            keyword:tracker
            ",
        );
        let data = compiler.finish();
        let file = tempfile::Builder::new().suffix(".zrs").tempfile().unwrap();
        let summary = compile_to_zrs_file(&data, file.path()).unwrap();
        assert_eq!(summary.v4_ranges, 2);
        assert_eq!(summary.v6_ranges, 1);

        let rs = Arc::new(MmapRuleSet::open(file.path()).unwrap());
        assert!(rs.matches_ip(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))));
        assert!(!rs.matches_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(rs.matches_domain("exact.only.example"));
        assert!(!rs.matches_domain("sub.exact.only.example"));
        assert!(rs.matches_domain("api.internal.corp"));
        assert!(rs.matches_domain("ads.tracker.net"));

        let router = Router::new(
            vec![
                RuleSpec {
                    name: Some("lan-and-corp".to_owned()),
                    outbound: "direct".to_owned(),
                    rule_sets: vec![Arc::clone(&rs)],
                    ..RuleSpec::default()
                },
                RuleSpec {
                    name: Some("block-ads".to_owned()),
                    outbound: "block".to_owned(),
                    domain_keywords: vec!["doubleclick".to_owned()],
                    port_ranges: vec![(80, 443)],
                    ..RuleSpec::default()
                },
            ],
            "proxy",
        )
        .unwrap();

        let d1 = router.route(&RouteContext {
            inbound_tag: "mixed-in",
            network: Network::Tcp,
            protocol: Some("tls"),
            domain: Some("db.internal.corp"),
            dest_ip: None,
            dest_port: 443,
            user_id: None,
            process_name: None,
            process_uid: None,
            ..RouteContext::default()
        });
        assert_eq!(d1.outbound.as_ref(), "direct");

        let d2 = router.route(&RouteContext {
            inbound_tag: "mixed-in",
            network: Network::Tcp,
            protocol: Some("tls"),
            domain: Some("stats.g.doubleclick.net"),
            dest_ip: None,
            dest_port: 443,
            user_id: None,
            process_name: None,
            process_uid: None,
            ..RouteContext::default()
        });
        assert_eq!(d2.outbound.as_ref(), "block");

        let d3 = router.route(&RouteContext {
            inbound_tag: "mixed-in",
            network: Network::Tcp,
            protocol: Some("tls"),
            domain: Some("rust-lang.org"),
            dest_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            dest_port: 443,
            user_id: None,
            process_name: None,
            process_uid: None,
            ..RouteContext::default()
        });
        assert_eq!(d3.outbound.as_ref(), "proxy");
    }

    #[test]
    fn sniffs_ssh_rdp_stun_dtls_and_routes_source_and_wifi_rules() {
        assert_eq!(
            sniff_tcp(b"SSH-2.0-OpenSSH_9.9\r\n").unwrap().protocol,
            SniffProtocol::Ssh
        );

        let rdp_pkt = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
            0x00, 0x03, 0x00, 0x00, 0x00,
        ];
        assert_eq!(sniff_tcp(&rdp_pkt).unwrap().protocol, SniffProtocol::Rdp);

        let mut stun_pkt = [0_u8; 20];
        stun_pkt[1] = 0x01;
        stun_pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(sniff_udp(&stun_pkt).unwrap().protocol, SniffProtocol::Stun);

        let mut dtls_pkt = [0_u8; 28];
        dtls_pkt[0] = 22;
        dtls_pkt[1] = 0xFE;
        dtls_pkt[2] = 0xFD;
        dtls_pkt[11..13].copy_from_slice(&15_u16.to_be_bytes());
        dtls_pkt[13] = 1;
        assert_eq!(sniff_udp(&dtls_pkt).unwrap().protocol, SniffProtocol::Dtls);

        let router = Router::new(
            vec![
                RuleSpec {
                    outbound: "lan-direct".into(),
                    source_ip_cidrs: vec!["192.168.1.0/24".parse().unwrap()],
                    source_ports: vec![55000],
                    ..RuleSpec::default()
                },
                RuleSpec {
                    outbound: "home-direct".into(),
                    wifi_ssids: vec!["HomeWiFi".into()],
                    ..RuleSpec::default()
                },
            ],
            "proxy",
        )
        .unwrap();

        let d_src = router.route(&RouteContext {
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))),
            source_port: Some(55000),
            ..RouteContext::default()
        });
        assert_eq!(d_src.outbound.as_ref(), "lan-direct");

        let d_wifi = router.route(&RouteContext {
            wifi_ssid: Some("HomeWiFi"),
            ..RouteContext::default()
        });
        assert_eq!(d_wifi.outbound.as_ref(), "home-direct");
    }
}
