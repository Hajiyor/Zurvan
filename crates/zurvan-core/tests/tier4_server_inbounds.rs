use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zurvan_common::{Address, ConnectionTracker, Network, Outbound, SessionMeta, TrackerConfig};
use zurvan_config::{ConfigFormat, load_from_str};
use zurvan_core::ZurvanEngine;
use zurvan_proto::{ShadowsocksOutbound, ShadowsocksOutboundConfig};
use zurvan_tls::generate_self_signed_pem;

#[allow(clippy::unwrap_used)]
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn live_shadowsocks_classic_and_2022_client_to_server_e2e() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let ss_classic_port = free_port();
    let ss_2022_port = free_port();
    let psk256 = STANDARD.encode([0x42_u8; 32]);

    let cfg_toml = format!(
        r#"
[[inbounds]]
tag = "ss-classic-in"
type = "shadowsocks"
listen = "127.0.0.1"
listen_port = {ss_classic_port}
method = "aes-256-gcm"
password = "my-classic-ss-password"

[[inbounds]]
tag = "ss-2022-in"
type = "shadowsocks"
listen = "127.0.0.1"
listen_port = {ss_2022_port}
method = "2022-blake3-aes-256-gcm"
password = "{psk256}"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );

    let cfg = load_from_str(&cfg_toml, Some(ConfigFormat::Toml)).unwrap();
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Address::from_socket_addr(echo_addr),
        "test",
    );

    let ob_classic = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
        tag: "ss-classic".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: ss_classic_port,
        method: "aes-256-gcm".to_owned(),
        password: "my-classic-ss-password".to_owned(),
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let mut s1 = ob_classic.dial_tcp(&meta).await.unwrap();
    s1.write_all(b"hello-ss-classic").await.unwrap();
    let mut r1 = [0_u8; 16];
    s1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"hello-ss-classic");

    let ob_2022 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
        tag: "ss-2022".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: ss_2022_port,
        method: "2022-blake3-aes-256-gcm".to_owned(),
        password: psk256,
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    let mut s2 = ob_2022.dial_tcp(&meta).await.unwrap();
    s2.write_all(b"hello-ss-2022!!").await.unwrap();
    let mut r2 = [0_u8; 15];
    s2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"hello-ss-2022!!");

    let _ = engine.shutdown(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn server_inbounds_load_pem_certs_and_bind_vless_trojan_anytls_hy2_tuic() {
    let tmp = tempfile::tempdir().unwrap();
    let (cert_pem, key_pem) =
        generate_self_signed_pem(vec!["srv.zurvan.local".to_owned()]).unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let p_vless = free_port();
    let p_trojan = free_port();
    let p_anytls = free_port();
    let p_hy2 = free_port();
    let p_tuic = free_port();

    let cfg_toml = format!(
        r#"
[[inbounds]]
tag = "vless-tls-in"
type = "vless"
listen = "127.0.0.1"
listen_port = {p_vless}
users = [{{ name = "u1", uuid = "005eb207-839f-4e13-95ea-274ccb863d24" }}]
[inbounds.tls]
enabled = true
server_name = "srv.zurvan.local"
certificate_path = "{cert}"
key_path = "{key}"

[[inbounds]]
tag = "trojan-tls-in"
type = "trojan"
listen = "127.0.0.1"
listen_port = {p_trojan}
users = [{{ name = "t1", password = "trojan-secret" }}]
[inbounds.tls]
enabled = true
server_name = "srv.zurvan.local"
certificate_path = "{cert}"
key_path = "{key}"

[[inbounds]]
tag = "anytls-in"
type = "any-tls"
listen = "127.0.0.1"
listen_port = {p_anytls}
users = [{{ name = "a1", password = "anytls-secret" }}]
[inbounds.tls]
enabled = true
server_name = "srv.zurvan.local"
certificate_path = "{cert}"
key_path = "{key}"

[[inbounds]]
tag = "hy2-in"
type = "hysteria2"
listen = "127.0.0.1"
listen_port = {p_hy2}
up_mbps = 100
users = [{{ name = "h1", password = "hy2-secret" }}]
[inbounds.tls]
enabled = true
server_name = "srv.zurvan.local"
certificate_path = "{cert}"
key_path = "{key}"

[[inbounds]]
tag = "tuic-in"
type = "tuic"
listen = "127.0.0.1"
listen_port = {p_tuic}
users = [{{ name = "tu1", uuid = "005eb207-839f-4e13-95ea-274ccb863d24", password = "tuic-secret" }}]
[inbounds.tls]
enabled = true
server_name = "srv.zurvan.local"
certificate_path = "{cert}"
key_path = "{key}"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#,
        cert = cert_path.display().to_string().replace('\\', "/"),
        key = key_path.display().to_string().replace('\\', "/")
    );

    let cfg = load_from_str(&cfg_toml, Some(ConfigFormat::Toml)).unwrap();
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, true).await.unwrap();
    assert_eq!(engine.snapshot().listeners.len(), 5);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let remaining = engine.shutdown(Duration::from_millis(150)).await;
    assert_eq!(remaining, 0);
}
