use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Inbound, Network, Outbound, Result,
    SessionMeta, ZurvanError,
};
use zurvan_tls::{SniCertResolver, load_certified_key_from_pem};
use zurvan_transport::{
    QuicBiStream, QuicCongestionControl, QuicOptions, bind_quic_client, bind_quic_server,
};

use crate::inbound::SessionHandler;

#[derive(Debug, Clone)]
pub struct Hysteria1XPlusObfuscator {
    key: [u8; 32],
}

impl Hysteria1XPlusObfuscator {
    pub fn new(password: &str) -> Self {
        let mut h = Sha256::new();
        h.update(password.as_bytes());
        let mut key = [0_u8; 32];
        key.copy_from_slice(&h.finalize());
        Self { key }
    }

    pub fn obfuscate(&self, salt: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(salt);
        let mask = h.finalize();
        let mut out = Vec::with_capacity(16 + data.len());
        out.extend_from_slice(salt);
        for (i, b) in data.iter().enumerate() {
            out.push(b ^ mask[i % mask.len()]);
        }
        out
    }

    pub fn deobfuscate(&self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < 16 {
            return Err(ZurvanError::Protocol(
                "Hysteria1 xplus packet too short".into(),
            ));
        }
        let salt = &packet[..16];
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(salt);
        let mask = h.finalize();
        let mut out = Vec::with_capacity(packet.len() - 16);
        for (i, b) in packet[16..].iter().enumerate() {
            out.push(b ^ mask[i % mask.len()]);
        }
        Ok(out)
    }
}

pub fn encode_hy1_client_hello(auth: &str, up_mbps: u64, down_mbps: u64) -> Result<Vec<u8>> {
    let payload = serde_json::json!({
        "rate": { "send_bps": up_mbps * 125_000, "recv_bps": down_mbps * 125_000 },
        "auth": auth,
    });
    let json = serde_json::to_vec(&payload)
        .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 hello encode: {e}")))?;
    let mut out = Vec::with_capacity(2 + json.len());
    out.extend_from_slice(&(json.len() as u16).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Hysteria1OutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub sni: String,
    pub auth_str: String,
    pub obfs: Option<String>,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub insecure: bool,
    pub connect_timeout: Duration,
}

struct Hy1Session {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
}

impl std::fmt::Debug for Hy1Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy1Session")
            .field("remote", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Hysteria1Outbound {
    config: Hysteria1OutboundConfig,
    connection: Mutex<Option<Hy1Session>>,
}

impl Hysteria1Outbound {
    pub fn new(config: Hysteria1OutboundConfig) -> Self {
        Self {
            config,
            connection: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<quinn::Connection> {
        let mut guard = self.connection.lock().await;
        if let Some(ref sess) = *guard {
            if sess.conn.close_reason().is_none() {
                return Ok(sess.conn.clone());
            }
            sess.endpoint.close(0_u32.into(), b"reconnect");
            *guard = None;
        }
        if self.config.insecure {
            warn!(
                tag = %self.config.tag,
                "Hysteria1 insecure TLS mode requested; bind_quic_client does not yet expose skip-verify"
            );
        }
        if self.config.obfs.as_deref().is_some_and(|s| !s.is_empty()) {
            warn!(
                tag = %self.config.tag,
                "Hysteria1 xplus obfs configured; bind_quic_client uses Salamander transform only"
            );
        }
        let addrs = zurvan_net::resolve_host_cached(
            &self.config.server,
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let remote = addrs[0];
        let bind_addr = if remote.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let opts = QuicOptions {
            alpn: vec![b"hysteria".to_vec()],
            congestion: QuicCongestionControl::Brutal {
                target_bps: self.config.up_mbps.max(10) * 125_000,
            },
            ..QuicOptions::default()
        };
        let endpoint = bind_quic_client(bind_addr, None, &opts)?;
        let conn = tokio::time::timeout(
            self.config.connect_timeout,
            endpoint
                .connect(remote, &self.config.sni)
                .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 connect: {e}")))?,
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "hysteria1_connect",
            duration: self.config.connect_timeout,
        })?
        .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 handshake: {e}")))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 auth stream: {e}")))?;
        let hello = encode_hy1_client_hello(
            &self.config.auth_str,
            self.config.up_mbps,
            self.config.down_mbps,
        )?;
        send.write_all(&hello)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 hello write: {e}")))?;
        let mut ok_flag = [0_u8; 1];
        recv.read_exact(&mut ok_flag)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 hello resp: {e}")))?;
        if ok_flag[0] != 1 {
            return Err(ZurvanError::Protocol("Hysteria1 auth rejected".into()));
        }
        *guard = Some(Hy1Session {
            endpoint,
            conn: conn.clone(),
        });
        drop(guard);
        Ok(conn)
    }
}

impl Outbound for Hysteria1Outbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let conn = self.get_or_connect().await?;
            let (mut send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 open_bi: {e}")))?;
            let host = meta.destination.host.to_string();
            let mut hdr = Vec::with_capacity(5 + host.len());
            hdr.push(0);
            hdr.extend_from_slice(&(host.len() as u16).to_be_bytes());
            hdr.extend_from_slice(host.as_bytes());
            hdr.extend_from_slice(&meta.destination.port.to_be_bytes());
            send.write_all(&hdr)
                .await
                .map_err(|e| ZurvanError::Protocol(format!("Hysteria1 req write: {e}")))?;
            Ok(Box::new(QuicBiStream::new(send, recv)) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "Hysteria1 UDP requires datagram session framing".into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct Hysteria1InboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub auth_str: String,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

pub struct Hysteria1Inbound {
    config: Hysteria1InboundConfig,
    users: Arc<dashmap::DashMap<String, String>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for Hysteria1Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria1Inbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl Hysteria1Inbound {
    pub fn new(config: Hysteria1InboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        let map = Arc::new(dashmap::DashMap::new());
        if !config.auth_str.is_empty() {
            map.insert("default".to_owned(), config.auth_str.clone());
        }
        Self {
            config,
            users: map,
            handler,
        }
    }

    pub fn users_handle(&self) -> Arc<dashmap::DashMap<String, String>> {
        Arc::clone(&self.users)
    }
}

impl Inbound for Hysteria1Inbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let ck = load_certified_key_from_pem(&self.config.cert_pem, &self.config.key_pem)?;
            let resolver = SniCertResolver::new(Some(ck), std::collections::HashMap::new());
            let opts = QuicOptions {
                alpn: vec![b"hysteria".to_vec()],
                congestion: QuicCongestionControl::Brutal {
                    target_bps: self.config.down_mbps.max(10) * 125_000,
                },
                ..QuicOptions::default()
            };
            let endpoint = bind_quic_server(self.config.bind_addr, resolver, &opts)?;
            info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                "Hysteria v1 inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    incoming = endpoint.accept() => {
                        let Some(inc) = incoming else { break };
                        let users = Arc::clone(&self.users);
                        let handler = Arc::clone(&self.handler);
                        let tag = self.config.tag.clone();
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = inc.await else { return };
                            let peer = conn.remote_address();
                            let Ok((mut auth_s, mut auth_r)) = conn.accept_bi().await else { return };
                            let mut len_b = [0_u8; 2];
                            if auth_r.read_exact(&mut len_b).await.is_err() {
                                return;
                            }
                            let mut body = vec![0_u8; usize::from(u16::from_be_bytes(len_b))];
                            if auth_r.read_exact(&mut body).await.is_err() {
                                return;
                            }
                            let auth_ok = serde_json::from_slice::<serde_json::Value>(&body)
                                .ok()
                                .and_then(|v| v.get("auth").and_then(|a| a.as_str()).map(str::to_owned))
                                .is_some_and(|a| {
                                    users.is_empty() || users.iter().any(|e| e.value() == &a)
                                });
                            let _ = auth_s.write_all(&[u8::from(auth_ok)]).await;
                            if !auth_ok {
                                return;
                            }
                            while let Ok((send, mut recv)) = conn.accept_bi().await {
                                let h = Arc::clone(&handler);
                                let t = tag.clone();
                                let c = conn_cancel.clone();
                                tokio::spawn(async move {
                                    let mut hdr = [0_u8; 3];
                                    if recv.read_exact(&mut hdr).await.is_err() {
                                        return;
                                    }
                                    if hdr[0] != 0x00 {
                                        debug!(tag = %t, %peer, cmd = hdr[0], "Hysteria1 unsupported command");
                                        return;
                                    }
                                    let host_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
                                    let mut host_b = vec![0_u8; host_len];
                                    let mut port_b = [0_u8; 2];
                                    if recv.read_exact(&mut host_b).await.is_err()
                                        || recv.read_exact(&mut port_b).await.is_err()
                                    {
                                        return;
                                    }
                                    let host = String::from_utf8_lossy(&host_b).into_owned();
                                    let port = u16::from_be_bytes(port_b);
                                    let dest = if let Ok(ip) = host.parse::<IpAddr>() {
                                        Address::from_ip(ip, port)
                                    } else {
                                        Address::from_domain(host, port)
                                    };
                                    let meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                    if let Err(err) = h.handle_tcp(meta, Box::new(QuicBiStream::new(send, recv)), c).await {
                                        debug!(tag = %t, %peer, error = %err, "Hysteria1 session ended");
                                    }
                                });
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
