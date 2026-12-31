#![forbid(unsafe_code)]

pub mod cache_file;
pub mod clash;
pub mod management;
pub mod metrics;
pub mod runtime;
pub mod services;
pub mod v2ray_grpc;

pub use cache_file::{CacheFile, CacheFileData};
pub use clash::ApiServer;
pub use management::{ControlPlane, DynamicUser, HealthInfo, TrafficStat};
pub use metrics::{MetricsRegistry, probe_process_resources};
pub use runtime::RuntimeServices;
pub use services::{
    NtpService, ResolvedServiceConfig, build_sntp_request, parse_sntp_transmit_unix_secs,
};
pub use v2ray_grpc::{
    SsmApiHandler, SsmApiServer, V2RayApiDispatcher, V2RayGrpcServer, V2RayServiceKind,
    decode_grpc_frame, encode_grpc_frame,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_util::sync::CancellationToken;
    use zurvan_common::{ConnectionTracker, TrackerConfig};

    use super::*;

    async fn http_request(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn control_plane_manages_users_billing_metrics_and_ws_feed() {
        let tracker = ConnectionTracker::new(TrackerConfig::default());
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.observe_handshake(Duration::from_millis(12));
        metrics
            .splice_offloads
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);

        let cp = ControlPlane::new(
            Arc::clone(&tracker),
            Arc::clone(&metrics),
            None,
            Some("secret-token".to_owned()),
        );

        let server = ApiServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&cp))
            .await
            .unwrap();
        let addr = server.local_addr();
        let cancel = CancellationToken::new();
        let srv_task = tokio::spawn(server.serve(cancel.clone()));

        let unauth =
            http_request(addr, "GET /connections HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        let add_body = r#"{"id":"alice","inbound_tag":"vless-in","credential":"uuid-1"}"#;
        let add_req = format!(
            "POST /api/v1/users HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\n\r\n{add_body}",
            add_body.len()
        );
        let add_resp = http_request(addr, &add_req).await;
        assert!(add_resp.starts_with("HTTP/1.1 200 OK"));
        let users_resp = http_request(
            addr,
            "GET /api/v1/users HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\n\r\n",
        )
        .await;
        assert!(users_resp.contains("\"alice\""));
        assert!(!users_resp.contains("uuid-1"));
        assert!(!cp.authorize(Some("short")));
        assert!(!cp.authorize(Some("secret-token-extra")));
        assert!(cp.authorize(Some("secret-token")));
        cp.record_user_traffic("alice", 1024, 4096);

        let stats_resp = http_request(
            addr,
            "GET /api/v1/stats/users?reset=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\n\r\n",
        )
        .await;
        assert!(stats_resp.contains("1024"));
        assert!(stats_resp.contains("4096"));

        let stats_after = cp.query_user_stats(false);
        assert_eq!(stats_after[0].bytes_up, 0);
        assert_eq!(stats_after[0].bytes_down, 0);

        let prom = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\n\r\n",
        )
        .await;
        assert!(prom.contains("zurvan_offload_splice_total 7"));
        assert!(prom.contains("zurvan_handshake_duration_ms_bucket{le=\"25\"} 1"));

        let ws_url = format!("ws://{addr}/ws/traffic");
        assert!(tokio_tungstenite::connect_async(&ws_url).await.is_err());

        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req
            .headers_mut()
            .insert("Authorization", "Bearer secret-token".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
        let frame = ws.next().await.unwrap().unwrap();
        assert!(frame.to_text().unwrap().contains("\"up\""));

        cancel.cancel();
        srv_task.await.unwrap();
    }
}
