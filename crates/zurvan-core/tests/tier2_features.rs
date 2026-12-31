use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zurvan_common::{ConnectionTracker, Network, TrackerConfig};
use zurvan_config::{ConfigFormat, load_from_str};
use zurvan_core::{
    Observatory, ZurvanEngine, build_outbounds_with_observatory, build_subscription_config,
    fetch_and_compile_geodata, fetch_subscription_outbounds,
};
use zurvan_route::{
    MmapRuleSet, RouteActionKind, RouteContext, RuleSetCompiler, compile_to_zrs_file,
};

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn outbound_groups_observatory_rule_actions_sub_rules_and_zrs_load() {
    let tmp = tempfile::tempdir().unwrap();
    let zrs_path = tmp.path().join("geo-test.zrs");
    let mut compiler = RuleSetCompiler::new();
    compiler.parse_text_list("DOMAIN-SUFFIX,iran-local.ir\nIP-CIDR,198.51.100.0/24\n");
    let data = compiler.finish();
    compile_to_zrs_file(&data, &zrs_path).unwrap();

    let toml_cfg = format!(
        r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 18990

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"

[[outbounds]]
tag = "auto"
type = "url-test"
outbounds = ["direct"]
interval_secs = 60
tolerance_ms = 50

[[outbounds]]
tag = "fb"
type = "fallback"
outbounds = ["direct"]

[[outbounds]]
tag = "lb"
type = "load-balance"
outbounds = ["direct"]
strategy = "round-robin"

[[outbounds]]
tag = "proxy"
type = "selector"
outbounds = ["auto", "fb", "lb", "direct"]
default = "auto"

[route]
final = "proxy"

[[route.rule_sets]]
tag = "geo-test"
path = "{}"

[[route.rules]]
domain_suffix = [".ads.example"]
action = "reject"

[[route.rules]]
rule_set = ["geo-test"]
outbound = "direct"

[[route.rules]]
port = [443]
sub_rule = "https-special"

[[route.sub_rules.https-special]]
domain = ["special.example"]
outbound = "lb"
"#,
        zrs_path.display().to_string().replace('\\', "/")
    );

    let cfg = load_from_str(&toml_cfg, Some(ConfigFormat::Toml)).unwrap();
    let (mgr, obs_groups) = build_outbounds_with_observatory(&cfg).unwrap();
    assert!(mgr.get("auto").is_some());
    assert!(mgr.get("proxy").is_some());
    assert!(mgr.get("fb").is_some());
    assert!(mgr.get("lb").is_some());
    assert_eq!(obs_groups.len(), 1);

    let http204 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http204_addr = http204.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = http204.accept().await {
            let mut req = [0_u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
        }
    });
    let mut custom_groups = obs_groups;
    custom_groups[0].url = format!("http://127.0.0.1:{}/generate_204", http204_addr.port());
    let obs = Observatory::new(Arc::clone(&mgr), custom_groups);
    obs.probe_once().await;
    let snap = obs.snapshot();
    assert!(
        snap.get("direct")
            .is_some_and(|st| st.alive && st.rtt_ms.is_some())
    );

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, false).await.unwrap();
    let router = &engine.snapshot().router;

    let d_ad = router.route(&RouteContext {
        inbound_tag: "mixed-in",
        network: Network::Tcp,
        protocol: None,
        domain: Some("tracker.ads.example"),
        dest_ip: None,
        dest_port: 443,
        user_id: None,
        process_name: None,
        process_uid: None,
        ..RouteContext::default()
    });
    assert_eq!(d_ad.action, RouteActionKind::Reject);

    let d_zrs_dom = router.route(&RouteContext {
        inbound_tag: "mixed-in",
        network: Network::Tcp,
        protocol: None,
        domain: Some("shop.iran-local.ir"),
        dest_ip: None,
        dest_port: 443,
        user_id: None,
        process_name: None,
        process_uid: None,
        ..RouteContext::default()
    });
    assert_eq!(d_zrs_dom.outbound.as_ref(), "direct");

    let d_zrs_ip = router.route(&RouteContext {
        inbound_tag: "mixed-in",
        network: Network::Tcp,
        protocol: None,
        domain: None,
        dest_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        dest_port: 80,
        user_id: None,
        process_name: None,
        process_uid: None,
        ..RouteContext::default()
    });
    assert_eq!(d_zrs_ip.outbound.as_ref(), "direct");

    let d_sub = router.route(&RouteContext {
        inbound_tag: "mixed-in",
        network: Network::Tcp,
        protocol: None,
        domain: Some("special.example"),
        dest_ip: None,
        dest_port: 443,
        user_id: None,
        process_name: None,
        process_uid: None,
        ..RouteContext::default()
    });
    assert_eq!(d_sub.outbound.as_ref(), "lb");

    let _ = engine.shutdown(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn subscription_fetcher_and_geodata_updater_work_over_http_with_redirect_and_chunked() {
    let raw_uris = "vless://005eb207-839f-4e13-95ea-274ccb863d24@de.example.com:443?security=tls&sni=de.example.com#DE-1\ntrojan://secretpass@nl.example.com:443?sni=nl.example.com#NL-1\n";
    let b64_sub = STANDARD.encode(raw_uris);
    let geo_list = "DOMAIN-SUFFIX,direct-site.org\nIP-CIDR,203.0.113.0/24\n";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0_u8; 1024];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if path == "/sub-old" {
                let resp = "HTTP/1.1 302 Found\r\nLocation: /sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            } else if path == "/sub" {
                let chunk_hdr = format!("{:x}\r\n", b64_sub.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk_hdr}{b64_sub}\r\n0\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            } else if path == "/geo.list" {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{geo_list}",
                    geo_list.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let sub_url = format!("http://{addr}/sub-old");
    let nodes = fetch_subscription_outbounds(&sub_url, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 2);
    let cfg = build_subscription_config(nodes, "127.0.0.1", 1080);
    zurvan_config::validate_config(&cfg).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let out_zrs = tmp.path().join("remote-geo.zrs");
    let geo_url = format!("http://{addr}/geo.list");
    let summary = fetch_and_compile_geodata(&geo_url, &out_zrs, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(summary.suffix_domains, 1);
    assert_eq!(summary.v4_ranges, 1);

    let mmap_rs = MmapRuleSet::open(&out_zrs).unwrap();
    assert!(mmap_rs.matches_domain("api.direct-site.org"));
    assert!(mmap_rs.matches_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));

    let _ = srv_task.await;
}
