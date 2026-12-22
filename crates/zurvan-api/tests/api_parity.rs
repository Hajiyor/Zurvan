use std::sync::Arc;

use zurvan_api::{
    CacheFile, ControlPlane, MetricsRegistry, NtpService, ResolvedServiceConfig, SsmApiHandler,
    V2RayApiDispatcher, V2RayServiceKind, build_sntp_request, decode_grpc_frame, encode_grpc_frame,
    parse_sntp_transmit_unix_secs,
};
use zurvan_common::{ConnectionTracker, TrackerConfig};

#[test]
fn section3_v2ray_grpc_ssm_cache_file_ntp_and_resolved() {
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let metrics = Arc::new(MetricsRegistry::new());
    let cp = ControlPlane::new(tracker, metrics, None, None);

    let v2 = V2RayApiDispatcher::new(
        Arc::clone(&cp),
        vec![
            V2RayServiceKind::StatsService,
            V2RayServiceKind::HandlerService,
            V2RayServiceKind::RoutingService,
            V2RayServiceKind::LoggerService,
        ],
    );
    let _ = v2
        .handle_rpc(
            "/xray.app.proxyman.command.HandlerService/AlterInbound",
            br#"{"email":"bob","tag":"vless-in","uuid":"u1"}"#,
        )
        .unwrap();
    cp.record_user_traffic("bob", 512, 1024);
    let stats_json = v2
        .handle_rpc(
            "/xray.app.stats.command.StatsService/QueryStats",
            br#"{"reset":false}"#,
        )
        .unwrap();
    assert!(String::from_utf8_lossy(&stats_json).contains("1024"));
    let framed = encode_grpc_frame(&stats_json).unwrap();
    assert_eq!(decode_grpc_frame(&framed).unwrap().0, stats_json.as_slice());

    let ssm = SsmApiHandler::new(Arc::clone(&cp));
    assert_eq!(ssm.handle_request("GET", "/servers/v1/stats", &[]).0, 200);

    let tmp_cache = std::env::temp_dir().join(format!("zurvan-cache-{}.json", std::process::id()));
    let cf = CacheFile::open(&tmp_cache).unwrap();
    cf.set_selected("proxy-group", "hel1");
    cf.set_fakeip("198.18.0.1", "example.com");
    cf.save().unwrap();
    let cf2 = CacheFile::open(&tmp_cache).unwrap();
    assert_eq!(cf2.get_selected("proxy-group").as_deref(), Some("hel1"));
    assert_eq!(cf2.get_fakeip("198.18.0.1").as_deref(), Some("example.com"));
    let _ = std::fs::remove_file(&tmp_cache);

    assert_eq!(build_sntp_request()[0], 0x23);
    let mut fake_sntp = [0_u8; 48];
    fake_sntp[0] = (4 << 3) | 4;
    fake_sntp[1] = 2;
    fake_sntp[40..44].copy_from_slice(&3_900_000_000_u32.to_be_bytes());
    assert!(parse_sntp_transmit_unix_secs(&fake_sntp).unwrap() > 1_600_000_000);
    let ntp = NtpService::new("pool.ntp.org", 123);
    assert_eq!(ntp.offset_secs(), 0);
    let res_cfg = ResolvedServiceConfig {
        interface: "zurvan0".to_owned(),
        dns_servers: vec!["172.19.0.2".to_owned()],
        domains: vec!["~.".to_owned()],
    };
    assert_eq!(res_cfg.build_resolvectl_args().len(), 2);
}
