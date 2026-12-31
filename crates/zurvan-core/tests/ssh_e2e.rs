#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::Channel;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, ssh_key};
use russh::server::{
    Auth, ChannelOpenHandle, Handler as ServerHandler, Msg as ServerMsg, Session as ServerSession,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zurvan_common::{ConnectionTracker, TrackerConfig};
use zurvan_config::{
    Config, InboundConfig, InboundSettings, OutboundConfig, OutboundSettings, RouteConfig,
    SecretString,
};
use zurvan_core::ZurvanEngine;

struct TestRng;

impl ssh_key::rand_core::TryRng for TestRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        Ok(rand::RngCore::next_u32(&mut rand::rngs::OsRng))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        Ok(rand::RngCore::next_u64(&mut rand::rngs::OsRng))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, dst);
        Ok(())
    }
}

impl ssh_key::rand_core::TryCryptoRng for TestRng {}

struct E2eSshServerHandler {
    expected_user: String,
    expected_password: String,
}

impl ServerHandler for E2eSshServerHandler {
    type Error = russh::Error;

    fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> impl std::future::Future<Output = std::result::Result<Auth, Self::Error>> + Send {
        let ok = user == self.expected_user && password == self.expected_password;
        async move {
            if ok {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }
    }

    fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<ServerMsg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> impl std::future::Future<Output = std::result::Result<(), Self::Error>> + Send {
        let target = format!("{host_to_connect}:{port_to_connect}");
        async move {
            if let Ok(mut upstream) = TcpStream::connect(&target).await {
                reply.accept().await;
                let mut stream = channel.into_stream();
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Ok(())
        }
    }
}

async fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_inprocess_ssh_server(user: &str, password: &str) -> (SocketAddr, PublicKey) {
    let mut rng = TestRng;
    let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let host_pub = host_key.public_key().clone();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        ..russh::server::Config::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_user = user.to_owned();
    let expected_password = password.to_owned();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let cfg = Arc::clone(&cfg);
            let handler = E2eSshServerHandler {
                expected_user: expected_user.clone(),
                expected_password: expected_password.clone(),
            };
            tokio::spawn(async move {
                let _ = russh::server::run_stream(cfg, sock, handler).await;
            });
        }
    });
    (addr, host_pub)
}

async fn socks5_connect_and_echo(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let mut sock = TcpStream::connect(socks_addr).await.unwrap();
    sock.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting_reply = [0u8; 2];
    sock.read_exact(&mut greeting_reply).await.unwrap();
    assert_eq!(greeting_reply, [0x05, 0x00]);

    let ipv4 = match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => unreachable!(),
    };
    let port_be = target.port().to_be_bytes();
    let req = [
        0x05, 0x01, 0x00, 0x01, ipv4[0], ipv4[1], ipv4[2], ipv4[3], port_be[0], port_be[1],
    ];
    sock.write_all(&req).await.unwrap();

    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x05);
    assert_eq!(hdr[1], 0x00);
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            sock.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            sock.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            sock.read_exact(&mut rest).await.unwrap();
        }
        other => {
            assert_eq!(other, 0x01, "unexpected SOCKS5 ATYP: {other}");
        }
    }

    sock.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    sock.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn zurvan_core_socks5_to_ssh_outbound_e2e() {
    let echo_addr = spawn_echo_server().await;
    let (ssh_addr, host_pub) = spawn_inprocess_ssh_server("zurvan", "tunnel-pass").await;
    let socks_port = pick_free_port().await;

    let cfg = Config {
        inbounds: vec![InboundConfig {
            tag: "socks-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: socks_port,
            sniff: false,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Socks { users: Vec::new() },
        }],
        outbounds: vec![OutboundConfig {
            tag: "ssh-out".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Ssh {
                server: ssh_addr.ip().to_string(),
                server_port: ssh_addr.port(),
                user: "zurvan".to_owned(),
                password: Some(SecretString::new("tunnel-pass")),
                private_key: None,
                private_key_path: None,
                private_key_passphrase: None,
                host_key: vec![host_pub.fingerprint(HashAlg::Sha256).to_string()],
                host_key_algorithms: Vec::new(),
                client_version: Some("SSH-2.0-Zurvan_E2E".to_owned()),
                keepalive_interval_secs: Some(15),
                keepalive_max: Some(3),
            },
        }],
        route: RouteConfig {
            final_outbound: Some("ssh-out".to_owned()),
            ..RouteConfig::default()
        },
        ..Config::default()
    };

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, true).await.unwrap();

    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    tokio::time::sleep(Duration::from_millis(50)).await;

    socks5_connect_and_echo(socks_addr, echo_addr, b"zurvan-ssh-e2e-stream-1").await;
    socks5_connect_and_echo(socks_addr, echo_addr, b"zurvan-ssh-e2e-stream-2").await;

    engine.shutdown(Duration::from_secs(2)).await;
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn zurvan_core_openssh_sshd_real_interop_e2e() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Stdio;

    let sshd_bin = Path::new("/usr/bin/sshd");
    let keygen_bin = Path::new("/usr/bin/ssh-keygen");
    if !sshd_bin.exists() || !keygen_bin.exists() {
        return;
    }

    let current_user = match std::env::var("USER") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => return,
    };

    let tmp = tempfile::tempdir().unwrap();
    let host_key_path = tmp.path().join("ssh_host_ed25519_key");
    let client_key_path = tmp.path().join("id_ed25519");
    let auth_keys_path = tmp.path().join("authorized_keys");
    let pid_file = tmp.path().join("sshd.pid");
    let sshd_config_path = tmp.path().join("sshd_config");

    let st1 = std::process::Command::new(keygen_bin)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&host_key_path)
        .status()
        .unwrap();
    assert!(st1.success());

    let st2 = std::process::Command::new(keygen_bin)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&client_key_path)
        .status()
        .unwrap();
    assert!(st2.success());

    let client_pub = std::fs::read_to_string(client_key_path.with_extension("pub")).unwrap();
    std::fs::write(&auth_keys_path, &client_pub).unwrap();
    std::fs::set_permissions(&auth_keys_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let host_pub_line = std::fs::read_to_string(host_key_path.with_extension("pub")).unwrap();

    let sshd_port = pick_free_port().await;
    let sshd_cfg = format!(
        "Port {sshd_port}\n\
         ListenAddress 127.0.0.1\n\
         HostKey {}\n\
         AuthorizedKeysFile {}\n\
         PidFile {}\n\
         PubkeyAuthentication yes\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         UsePAM no\n\
         StrictModes no\n\
         AllowTcpForwarding yes\n\
         PermitOpen any\n",
        host_key_path.display(),
        auth_keys_path.display(),
        pid_file.display(),
    );
    std::fs::write(&sshd_config_path, sshd_cfg).unwrap();

    let mut sshd_child = tokio::process::Command::new(sshd_bin)
        .args(["-D", "-e", "-f"])
        .arg(&sshd_config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let sshd_addr = SocketAddr::from(([127, 0, 0, 1], sshd_port));
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(sshd_addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "OpenSSH sshd failed to bind on {sshd_addr}");

    let echo_addr = spawn_echo_server().await;
    let socks_port = pick_free_port().await;

    let cfg = Config {
        inbounds: vec![InboundConfig {
            tag: "socks-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: socks_port,
            sniff: false,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Socks { users: Vec::new() },
        }],
        outbounds: vec![OutboundConfig {
            tag: "openssh-out".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Ssh {
                server: "127.0.0.1".to_owned(),
                server_port: sshd_port,
                user: current_user,
                password: None,
                private_key: None,
                private_key_path: Some(client_key_path.to_string_lossy().into_owned()),
                private_key_passphrase: None,
                host_key: vec![host_pub_line.trim().to_owned()],
                host_key_algorithms: Vec::new(),
                client_version: None,
                keepalive_interval_secs: Some(15),
                keepalive_max: Some(3),
            },
        }],
        route: RouteConfig {
            final_outbound: Some("openssh-out".to_owned()),
            ..RouteConfig::default()
        },
        ..Config::default()
    };

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, true).await.unwrap();

    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    tokio::time::sleep(Duration::from_millis(50)).await;

    socks5_connect_and_echo(socks_addr, echo_addr, b"hello-real-openssh-sshd-tunnel!").await;

    engine.shutdown(Duration::from_secs(2)).await;
    let _ = sshd_child.kill().await;
}
