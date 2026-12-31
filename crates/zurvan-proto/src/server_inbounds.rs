use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedStream, Inbound, Network, Result, SessionMeta, ZurvanError,
};
use zurvan_tls::{SniCertResolver, TlsServer};
use zurvan_transport::{QuicBiStream, QuicCongestionControl, QuicOptions, bind_quic_server};

use crate::anytls::{AnyTlsCommand, AnyTlsPaddingScheme, AnyTlsStream, read_anytls_frame};
use crate::hysteria2::{
    Hy2UdpReassembler, decode_hy2_udp_fragment, encode_h3_settings_stream,
    encode_hy2_h3_auth_response, extract_hy2_auth_password, fragment_hy2_udp, read_hy2_tcp_request,
    write_hy2_tcp_response,
};
use crate::inbound::SessionHandler;
use crate::server_transport::{ServerTransport, accept_server_transport_with_xhttp_registry};
use crate::ss_outbound::{ShadowsocksMethod, ShadowsocksTcpStream, evp_bytes_to_key};
use crate::ss2022::decode_psk;
use crate::tuic::{
    TUIC_V5_VERSION, TuicPacket, TuicUdpAssocTable, TuicUdpReassembler, decode_tuic_connect,
    decode_tuic_packet, derive_tuic_exporter_token, encode_tuic_packet, verify_tuic_auth,
};
use crate::wireguard::{
    AmneziaWgConfig, AmneziaWgObfuscator, WG_TYPE_HANDSHAKE_INIT, WG_TYPE_TRANSPORT_DATA,
    WgHandshakeResponder, WgTransportSession,
};

pub type ShadowsocksUserList = Arc<std::sync::RwLock<Vec<(String, Vec<u8>)>>>;

pub fn derive_shadowsocks_master_key(method: ShadowsocksMethod, password: &str) -> Result<Vec<u8>> {
    if let Some(c2022) = method.as_ss2022() {
        decode_psk(c2022, password)
    } else {
        Ok(evp_bytes_to_key(password.as_bytes(), method.key_len()))
    }
}

pub struct ShadowsocksInbound {
    tag: String,
    bind_addr: SocketAddr,
    method: ShadowsocksMethod,
    users: ShadowsocksUserList,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for ShadowsocksInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.users.read().map_or(0, |g| g.len());
        f.debug_struct("ShadowsocksInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("method", &self.method)
            .field("users", &count)
            .finish_non_exhaustive()
    }
}

impl ShadowsocksInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        method_name: &str,
        password: &str,
        handler: Arc<dyn SessionHandler>,
    ) -> Result<Self> {
        Self::new_multi(tag, bind_addr, method_name, password, &[], handler)
    }

    pub fn new_multi(
        tag: String,
        bind_addr: SocketAddr,
        method_name: &str,
        password: &str,
        extra_users: &[(String, String)],
        handler: Arc<dyn SessionHandler>,
    ) -> Result<Self> {
        let method = ShadowsocksMethod::parse(method_name)?;
        let mut list = Vec::new();
        if !password.is_empty() {
            list.push((
                "default".to_owned(),
                derive_shadowsocks_master_key(method, password)?,
            ));
        }
        for (name, pw) in extra_users {
            list.push((name.clone(), derive_shadowsocks_master_key(method, pw)?));
        }
        Ok(Self {
            tag,
            bind_addr,
            method,
            users: Arc::new(std::sync::RwLock::new(list)),
            handler,
        })
    }

    pub fn users_handle(&self) -> (ShadowsocksMethod, ShadowsocksUserList) {
        (self.method, Arc::clone(&self.users))
    }
}

impl Inbound for ShadowsocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                method = ?self.method,
                "Shadowsocks inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "Shadowsocks accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let method = self.method;
                        let users_ref = Arc::clone(&self.users);
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let snapshot: Vec<(String, Vec<u8>)> =
                                users_ref.read().map_or_else(|_| Vec::new(), |g| g.clone());
                            match ShadowsocksTcpStream::accept_multi(tcp, method, &snapshot).await {
                                Ok((user_name, dest, ss_stream)) => {
                                    let mut meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                                    meta.user_id = Some(user_name.into());
                                    if let Err(err) = handler.handle_tcp(meta, Box::new(ss_stream), conn_cancel).await {
                                        debug!(tag = %tag, error = %err, "Shadowsocks session ended");
                                    }
                                }
                                Err(err) => {
                                    debug!(tag = %tag, %peer, error = %err, "Shadowsocks handshake rejected");
                                }
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

pub type NamedSecretMap = Arc<dashmap::DashMap<String, String>>;
pub type TuicUserList = Arc<std::sync::RwLock<Vec<(String, [u8; 16], String)>>>;
pub type WireGuardPeerList = Arc<std::sync::RwLock<Vec<(String, [u8; 32])>>>;

pub struct AnyTlsInbound {
    tag: String,
    bind_addr: SocketAddr,
    users: NamedSecretMap,
    tls: Option<Arc<TlsServer>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for AnyTlsInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("users", &self.users.len())
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl AnyTlsInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        passwords: &[String],
        tls: Option<Arc<TlsServer>>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let map = Arc::new(dashmap::DashMap::new());
        for (i, pw) in passwords.iter().enumerate() {
            map.insert(format!("anytls-user-{i}"), pw.clone());
        }
        Self {
            tag,
            bind_addr,
            users: map,
            tls,
            handler,
        }
    }

    #[must_use]
    pub fn with_named_users(self, named: &[(String, String)]) -> Self {
        self.users.clear();
        for (n, p) in named {
            self.users.insert(n.clone(), p.clone());
        }
        self
    }

    pub fn users_handle(&self) -> NamedSecretMap {
        Arc::clone(&self.users)
    }
}

impl Inbound for AnyTlsInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                tls = self.tls.is_some(),
                "AnyTLS inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "AnyTLS accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let users_ref = Arc::clone(&self.users);
                        let tls = self.tls.clone();
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let mut io: BoxedStream = if let Some(tls_srv) = tls {
                                match tls_srv.accept(tcp).await {
                                    Ok(s) => Box::new(s),
                                    Err(err) => {
                                        debug!(tag = %tag, %peer, error = %err, "AnyTLS TLS accept failed");
                                        return;
                                    }
                                }
                            } else {
                                Box::new(tcp)
                            };
                            let snapshot: Vec<(String, String)> = users_ref
                                .iter()
                                .map(|e| (e.key().clone(), e.value().clone()))
                                .collect();
                            let matched_user = match crate::anytls::anytls_server_auth_multi(
                                &mut io, &snapshot,
                            )
                            .await
                            {
                                Ok(u) => u,
                                Err(err) => {
                                    debug!(tag = %tag, %peer, error = %err, "AnyTLS auth failed");
                                    return;
                                }
                            };
                            let Ok(frame) = read_anytls_frame(&mut io).await else {
                                return;
                            };
                            if frame.command != AnyTlsCommand::Syn {
                                return;
                            }
                            let dest = if let Ok((d, _)) = crate::ss_outbound::decode_ss_address(&frame.data) {
                                d
                            } else if let Ok(s) = std::str::from_utf8(&frame.data)
                                && let Ok(d) = s.parse::<Address>()
                            {
                                d
                            } else {
                                return;
                            };
                            let framed: BoxedStream = Box::new(AnyTlsStream::new(
                                io,
                                frame.stream_id,
                                AnyTlsPaddingScheme::default(),
                            ));
                            let meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str())
                                .with_user(matched_user);
                            if let Err(err) = handler.handle_tcp(meta, framed, conn_cancel).await {
                                debug!(tag = %tag, error = %err, "AnyTLS session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

struct Hy2InboundUdpConn {
    conn: quinn::Connection,
    session_id: u32,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, Address)>>,
    next_pkt_id: std::sync::atomic::AtomicU16,
    local_addr: SocketAddr,
}

impl std::fmt::Debug for Hy2InboundUdpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2InboundUdpConn")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl zurvan_common::PacketConn for Hy2InboundUdpConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (payload, addr) = rx
                .recv()
                .await
                .ok_or(ZurvanError::Closed("Hysteria2 inbound UDP closed"))?;
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let pkt_id = self
                .next_pkt_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let frags =
                fragment_hy2_udp(self.session_id, pkt_id, &target.to_string(), buf, max_dgram)?;
            for frag in frags {
                self.conn.send_datagram(frag).map_err(|e| {
                    ZurvanError::Protocol(format!("Hysteria2 inbound UDP send: {e}"))
                })?;
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct Hysteria2Inbound {
    tag: String,
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    up_mbps: Option<u64>,
    obfs_password: Option<String>,
    users: NamedSecretMap,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for Hysteria2Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Inbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl Hysteria2Inbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        cert_resolver: Arc<SniCertResolver>,
        up_mbps: Option<u64>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            cert_resolver,
            up_mbps,
            obfs_password: None,
            users: Arc::new(dashmap::DashMap::new()),
            handler,
        }
    }

    #[must_use]
    pub fn with_obfs_password(mut self, password: Option<String>) -> Self {
        self.obfs_password = password.filter(|s| !s.is_empty());
        self
    }

    #[must_use]
    pub fn with_passwords(self, passwords: Vec<String>) -> Self {
        for (i, p) in passwords.into_iter().enumerate() {
            self.users.insert(format!("hy2-user-{i}"), p);
        }
        self
    }

    #[must_use]
    pub fn with_named_users(self, named: &[(String, String)]) -> Self {
        self.users.clear();
        for (n, p) in named {
            self.users.insert(n.clone(), p.clone());
        }
        self
    }

    pub fn users_handle(&self) -> NamedSecretMap {
        Arc::clone(&self.users)
    }
}

impl Inbound for Hysteria2Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let cc = self.up_mbps.map_or(QuicCongestionControl::Bbr, |mbps| {
                QuicCongestionControl::Brutal {
                    target_bps: (mbps.saturating_mul(1_000_000)) / 8,
                }
            });
            let opts = QuicOptions {
                congestion: cc,
                alpn: vec![b"h3".to_vec()],
                salamander_password: self.obfs_password.clone(),
                ..QuicOptions::default()
            };
            let endpoint =
                bind_quic_server(self.bind_addr, Arc::clone(&self.cert_resolver), &opts)?;
            info!(tag = %self.tag, addr = %self.bind_addr, "Hysteria 2 QUIC inbound listening");

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else { break };
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let users_ref = Arc::clone(&self.users);
                        let up_mbps = self.up_mbps;
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let peer = conn.remote_address();

                            let authed_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let authed_notify = Arc::new(tokio::sync::Notify::new());
                            let authed_user: Arc<std::sync::Mutex<Option<String>>> =
                                Arc::new(std::sync::Mutex::new(None));

                            let settings_conn = conn.clone();
                            let settings_cancel = conn_cancel.clone();
                            tokio::spawn(async move {
                                if let Ok(mut ctrl) = settings_conn.open_uni().await {
                                    let _ = ctrl.write_all(&encode_h3_settings_stream()).await;
                                    settings_cancel.cancelled().await;
                                }
                            });

                            let udp_conn = conn.clone();
                            let udp_handler = Arc::clone(&handler);
                            let udp_tag = tag.clone();
                            let udp_cancel = conn_cancel.child_token();
                            let udp_authed = Arc::clone(&authed_flag);
                            let udp_user = Arc::clone(&authed_user);
                            tokio::spawn(async move {
                                let reassembler = Hy2UdpReassembler::new(256);
                                let sessions: Arc<dashmap::DashMap<u32, tokio::sync::mpsc::Sender<(Vec<u8>, Address)>>> =
                                    Arc::new(dashmap::DashMap::new());
                                loop {
                                    tokio::select! {
                                        () = udp_cancel.cancelled() => break,
                                        d = udp_conn.read_datagram() => {
                                            let Ok(raw) = d else { break };
                                            if !udp_authed.load(std::sync::atomic::Ordering::Acquire) {
                                                continue;
                                            }
                                            let Ok(frag) = decode_hy2_udp_fragment(&raw) else { continue };
                                            let sid = frag.session_id;
                                            if let Some((addr_str, payload)) = reassembler.push(frag) {
                                                let dest = addr_str.parse::<Address>().unwrap_or_else(|_| {
                                                    Address::from_domain(addr_str, 53)
                                                });
                                                let tx = if let Some(existing) = sessions.get(&sid) {
                                                    existing.clone()
                                                } else {
                                                    const MAX_HY2_UDP_SESSIONS: usize = 256;
                                                    if sessions.len() >= MAX_HY2_UDP_SESSIONS {
                                                        continue;
                                                    }
                                                    let (tx, rx) = tokio::sync::mpsc::channel(64);
                                                    sessions.insert(sid, tx.clone());
                                                    let pkt_conn = Box::new(Hy2InboundUdpConn {
                                                        conn: udp_conn.clone(),
                                                        session_id: sid,
                                                        rx: tokio::sync::Mutex::new(rx),
                                                        next_pkt_id: std::sync::atomic::AtomicU16::new(1),
                                                        local_addr: peer,
                                                    });
                                                    let h = Arc::clone(&udp_handler);
                                                    let mut meta = SessionMeta::new(Network::Udp, peer, dest.clone(), udp_tag.as_str());
                                                    if let Ok(g) = udp_user.lock()
                                                        && let Some(ref u) = *g
                                                    {
                                                        meta = meta.with_user(u.clone());
                                                    }
                                                    let sc = udp_cancel.child_token();
                                                    let sess_map = Arc::clone(&sessions);
                                                    let utag = udp_tag.clone();
                                                    tokio::spawn(async move {
                                                        if let Err(err) = h.handle_udp(meta, pkt_conn, sc).await {
                                                            debug!(tag = %utag, %peer, error = %err, "Hysteria2 UDP session ended");
                                                        }
                                                        sess_map.remove(&sid);
                                                    });
                                                    tx
                                                };
                                                let _ = tx.try_send((payload.to_vec(), dest));
                                            }
                                        }
                                    }
                                }
                            });

                            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                let h = Arc::clone(&handler);
                                let t = tag.clone();
                                let pws = Arc::clone(&users_ref);
                                let sc = conn_cancel.child_token();
                                let bi_authed = Arc::clone(&authed_flag);
                                let bi_notify = Arc::clone(&authed_notify);
                                let bi_user = Arc::clone(&authed_user);
                                let bi_conn = conn.clone();
                                tokio::spawn(async move {
                                    let mut first = [0_u8; 1];
                                    if recv.read_exact(&mut first).await.is_err() {
                                        return;
                                    }
                                    if first[0] == 0x01 {
                                        let mut rest = recv.read_to_end(8192).await.unwrap_or_default();
                                        let mut full = Vec::with_capacity(1 + rest.len());
                                        full.push(first[0]);
                                        full.append(&mut rest);
                                        let extracted_auth = extract_hy2_auth_password(&full);
                                        let matched_user: Option<String> = if pws.is_empty() {
                                            Some("anonymous".to_owned())
                                        } else if let Some(ref offered) = extracted_auth {
                                            let mut found = None;
                                            for entry in pws.iter() {
                                                let p = entry.value();
                                                if !p.is_empty()
                                                    && zurvan_crypto::constant_time_eq(
                                                        offered.as_bytes(),
                                                        p.as_bytes(),
                                                    )
                                                {
                                                    found = Some(entry.key().clone());
                                                }
                                            }
                                            found
                                        } else {
                                            None
                                        };
                                        let authed = matched_user.is_some();
                                        let rx_bps = up_mbps.unwrap_or(0).saturating_mul(125_000);
                                        let reply_frame = if let Some(user_name) = matched_user {
                                            if let Ok(mut g) = bi_user.lock() {
                                                *g = Some(user_name);
                                            }
                                            bi_authed.store(true, std::sync::atomic::Ordering::Release);
                                            bi_notify.notify_waiters();
                                            encode_hy2_h3_auth_response(233, true, rx_bps)
                                        } else {
                                            encode_hy2_h3_auth_response(404, false, 0)
                                        };
                                        let _ = send.write_all(&reply_frame).await;
                                        let _ = send.finish();
                                        if !authed {
                                            bi_conn.close(1_u32.into(), b"hy2 auth failed");
                                        }
                                        return;
                                    }
                                    if !bi_authed.load(std::sync::atomic::Ordering::Acquire) {
                                        let notified = bi_notify.notified();
                                        tokio::pin!(notified);
                                        if !bi_authed.load(std::sync::atomic::Ordering::Acquire) {
                                            let waited = tokio::time::timeout(
                                                std::time::Duration::from_secs(3),
                                                &mut notified,
                                            )
                                            .await;
                                            if waited.is_err()
                                                || !bi_authed.load(std::sync::atomic::Ordering::Acquire)
                                            {
                                                debug!(tag = %t, %peer, "Hysteria2 TCP stream rejected before auth");
                                                return;
                                            }
                                        }
                                    }
                                    let bi = QuicBiStream::new(send, recv);
                                    let mut prefixed = crate::inbound::PrefixedStream::new(first.to_vec(), bi);
                                    match read_hy2_tcp_request(&mut prefixed).await {
                                        Ok(addr_str) => {
                                            let dest = addr_str.parse::<Address>().unwrap_or_else(|_| {
                                                Address::from_domain(addr_str, 443)
                                            });
                                            if write_hy2_tcp_response(&mut prefixed, true, "").await.is_ok() {
                                                let mut meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                                if let Ok(g) = bi_user.lock()
                                                    && let Some(ref u) = *g
                                                {
                                                    meta = meta.with_user(u.clone());
                                                }
                                                if let Err(err) = h.handle_tcp(meta, Box::new(prefixed), sc).await {
                                                    debug!(tag = %t, %peer, error = %err, "Hysteria2 TCP session ended");
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            debug!(tag = %t, error = %err, "Hysteria2 stream request invalid");
                                        }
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

struct TuicInboundUdpConn {
    conn: quinn::Connection,
    assoc_id: u16,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, Address)>>,
    next_pkt_id: std::sync::atomic::AtomicU16,
    local_addr: SocketAddr,
}

impl std::fmt::Debug for TuicInboundUdpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicInboundUdpConn")
            .field("assoc_id", &self.assoc_id)
            .finish_non_exhaustive()
    }
}

impl zurvan_common::PacketConn for TuicInboundUdpConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (payload, addr) = rx
                .recv()
                .await
                .ok_or(ZurvanError::Closed("TUIC inbound UDP closed"))?;
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let pkt_id = self
                .next_pkt_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let max_chunk = max_dgram.saturating_sub(64).max(128);
            let chunks: Vec<&[u8]> = if buf.is_empty() {
                vec![&[]]
            } else {
                buf.chunks(max_chunk).collect()
            };
            let frag_total = u8::try_from(chunks.len()).map_err(|_| {
                ZurvanError::Protocol("TUIC inbound UDP payload requires >255 fragments".to_owned())
            })?;
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let pkt = TuicPacket {
                    assoc_id: self.assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id: idx as u8,
                    address: target.clone(),
                    payload: bytes::Bytes::copy_from_slice(chunk),
                };
                let wire = encode_tuic_packet(&pkt)?;
                self.conn
                    .send_datagram(wire)
                    .map_err(|e| ZurvanError::Protocol(format!("TUIC inbound UDP send: {e}")))?;
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct TuicInbound {
    tag: String,
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    users: TuicUserList,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TuicInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.users.read().map_or(0, |g| g.len());
        f.debug_struct("TuicInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("users", &count)
            .finish_non_exhaustive()
    }
}

impl TuicInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        cert_resolver: Arc<SniCertResolver>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            cert_resolver,
            users: Arc::new(std::sync::RwLock::new(Vec::new())),
            handler,
        }
    }

    #[must_use]
    pub fn with_users(self, users: Vec<([u8; 16], String)>) -> Self {
        if let Ok(mut g) = self.users.write() {
            *g = users
                .into_iter()
                .enumerate()
                .map(|(i, (u, p))| (format!("tuic-user-{i}"), u, p))
                .collect();
        }
        self
    }

    #[must_use]
    pub fn with_named_users(self, users: Vec<(String, [u8; 16], String)>) -> Self {
        if let Ok(mut g) = self.users.write() {
            *g = users;
        }
        self
    }

    pub fn users_handle(&self) -> TuicUserList {
        Arc::clone(&self.users)
    }
}

impl Inbound for TuicInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let opts = QuicOptions {
                alpn: vec![b"h3".to_vec()],
                ..QuicOptions::default()
            };
            let endpoint =
                bind_quic_server(self.bind_addr, Arc::clone(&self.cert_resolver), &opts)?;
            info!(tag = %self.tag, addr = %self.bind_addr, "TUIC v5 QUIC inbound listening");

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else { break };
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let users = Arc::clone(&self.users);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let peer = conn.remote_address();
                            let assoc_table = Arc::new(TuicUdpAssocTable::new(
                                1024,
                                std::time::Duration::from_secs(60),
                            ));

                            let authed_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let authed_notify = Arc::new(tokio::sync::Notify::new());
                            let authed_user: Arc<std::sync::Mutex<Option<String>>> =
                                Arc::new(std::sync::Mutex::new(None));

                            let auth_conn = conn.clone();
                            let auth_users = Arc::clone(&users);
                            let auth_table = Arc::clone(&assoc_table);
                            let auth_cancel = conn_cancel.child_token();
                            let uni_authed = Arc::clone(&authed_flag);
                            let uni_notify = Arc::clone(&authed_notify);
                            let uni_user = Arc::clone(&authed_user);
                            tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        () = auth_cancel.cancelled() => break,
                                        uni = auth_conn.accept_uni() => {
                                            let Ok(mut recv) = uni else { break };
                                            let Ok(buf) = recv.read_to_end(128).await else { continue };
                                            if buf.len() < 2 || buf[0] != TUIC_V5_VERSION {
                                                auth_conn.close(1u32.into(), b"tuic invalid version");
                                                break;
                                            }
                                            let snapshot: Vec<(String, [u8; 16], String)> = auth_users
                                                .read()
                                                .map_or_else(|_| Vec::new(), |g| g.clone());
                                            match buf[1] {
                                                0x00 => {
                                                    if buf.len() < 50 {
                                                        auth_conn.close(1u32.into(), b"tuic malformed auth");
                                                        break;
                                                    }
                                                    let matched = if snapshot.is_empty() {
                                                        Some("anonymous".to_owned())
                                                    } else {
                                                        snapshot.iter().find_map(|(name, uuid, pw)| {
                                                            derive_tuic_exporter_token(&auth_conn, uuid, pw.as_bytes())
                                                                .is_ok_and(|tok| verify_tuic_auth(&buf, uuid, &tok).is_ok())
                                                                .then(|| name.clone())
                                                        })
                                                    };
                                                    if let Some(uname) = matched {
                                                        if let Ok(mut g) = uni_user.lock() {
                                                            *g = Some(uname);
                                                        }
                                                        uni_authed.store(true, std::sync::atomic::Ordering::Release);
                                                        uni_notify.notify_waiters();
                                                    } else {
                                                        auth_conn.close(1u32.into(), b"tuic auth failed");
                                                        break;
                                                    }
                                                }
                                                0x03 => {
                                                    if buf.len() >= 4 {
                                                        let aid = u16::from_be_bytes([buf[2], buf[3]]);
                                                        auth_table.dissociate(aid);
                                                    }
                                                }
                                                0x04 => {}
                                                _ => {
                                                    auth_conn.close(1u32.into(), b"tuic unknown command");
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            });

                            let udp_conn = conn.clone();
                            let udp_handler = Arc::clone(&handler);
                            let udp_tag = tag.clone();
                            let udp_table = Arc::clone(&assoc_table);
                            let udp_cancel = conn_cancel.child_token();
                            let udp_authed = Arc::clone(&authed_flag);
                            let udp_user = Arc::clone(&authed_user);
                            tokio::spawn(async move {
                                let reassembler = TuicUdpReassembler::new(256);
                                let sessions: Arc<dashmap::DashMap<u16, tokio::sync::mpsc::Sender<(Vec<u8>, Address)>>> =
                                    Arc::new(dashmap::DashMap::new());
                                loop {
                                    tokio::select! {
                                        () = udp_cancel.cancelled() => break,
                                        d = udp_conn.read_datagram() => {
                                            let Ok(raw) = d else { break };
                                            if !udp_authed.load(std::sync::atomic::Ordering::Acquire) {
                                                continue;
                                            }
                                            let Ok(pkt) = decode_tuic_packet(&raw) else { continue };
                                            let Some((aid, addr, payload)) = reassembler.push(pkt) else {
                                                continue;
                                            };
                                            if udp_table.touch(aid).is_err() {
                                                continue;
                                            }
                                            let tx = if let Some(existing) = sessions.get(&aid) {
                                                existing.clone()
                                            } else {
                                                let (tx, rx) = tokio::sync::mpsc::channel(64);
                                                sessions.insert(aid, tx.clone());
                                                let pkt_conn = Box::new(TuicInboundUdpConn {
                                                    conn: udp_conn.clone(),
                                                    assoc_id: aid,
                                                    rx: tokio::sync::Mutex::new(rx),
                                                    next_pkt_id: std::sync::atomic::AtomicU16::new(1),
                                                    local_addr: peer,
                                                });
                                                let h = Arc::clone(&udp_handler);
                                                let mut meta = SessionMeta::new(Network::Udp, peer, addr.clone(), udp_tag.as_str());
                                                if let Ok(g) = udp_user.lock()
                                                    && let Some(ref u) = *g
                                                {
                                                    meta = meta.with_user(u.clone());
                                                }
                                                let sc = udp_cancel.child_token();
                                                let sess_map = Arc::clone(&sessions);
                                                let utag = udp_tag.clone();
                                                tokio::spawn(async move {
                                                    if let Err(err) = h.handle_udp(meta, pkt_conn, sc).await {
                                                        debug!(tag = %utag, %peer, error = %err, "TUIC UDP session ended");
                                                    }
                                                    sess_map.remove(&aid);
                                                });
                                                tx
                                            };
                                            let _ = tx.try_send((payload.to_vec(), addr));
                                        }
                                    }
                                }
                            });

                            while let Ok((send, mut recv)) = conn.accept_bi().await {
                                let h = Arc::clone(&handler);
                                let t = tag.clone();
                                let sc = conn_cancel.child_token();
                                let bi_authed = Arc::clone(&authed_flag);
                                let bi_notify = Arc::clone(&authed_notify);
                                let bi_user = Arc::clone(&authed_user);
                                tokio::spawn(async move {
                                    if !bi_authed.load(std::sync::atomic::Ordering::Acquire) {
                                        let notified = bi_notify.notified();
                                        tokio::pin!(notified);
                                        if !bi_authed.load(std::sync::atomic::Ordering::Acquire) {
                                            let waited = tokio::time::timeout(
                                                std::time::Duration::from_secs(3),
                                                &mut notified,
                                            )
                                            .await;
                                            if waited.is_err()
                                                || !bi_authed.load(std::sync::atomic::Ordering::Acquire)
                                            {
                                                debug!(tag = %t, %peer, "TUIC TCP stream rejected before auth");
                                                return;
                                            }
                                        }
                                    }
                                    let mut hdr = vec![0_u8; 512];
                                    let Ok(Some(n)) = recv.read(&mut hdr).await else { return };
                                    if let Ok((dest, consumed)) = decode_tuic_connect(&hdr[..n]) {
                                        let bi = QuicBiStream::new(send, recv);
                                        let stream: BoxedStream = if consumed < n {
                                            Box::new(crate::inbound::PrefixedStream::new(
                                                hdr[consumed..n].to_vec(),
                                                bi,
                                            ))
                                        } else {
                                            Box::new(bi)
                                        };
                                        let mut meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                        if let Ok(g) = bi_user.lock()
                                            && let Some(ref u) = *g
                                        {
                                            meta = meta.with_user(u.clone());
                                        }
                                        if let Err(err) = h.handle_tcp(meta, stream, sc).await {
                                            debug!(tag = %t, %peer, error = %err, "TUIC TCP session ended");
                                        }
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

pub type VmessUserList = Arc<std::sync::RwLock<Vec<(String, [u8; 16])>>>;

pub struct VmessInbound {
    tag: String,
    bind_addr: SocketAddr,
    users: VmessUserList,
    tls: Option<Arc<TlsServer>>,
    transport: ServerTransport,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for VmessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.users.read().map_or(0, |g| g.len());
        f.debug_struct("VmessInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("users", &count)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl VmessInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        user_uuids: Vec<[u8; 16]>,
        tls: Option<Arc<TlsServer>>,
        transport: ServerTransport,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let list = user_uuids
            .into_iter()
            .enumerate()
            .map(|(i, u)| (format!("vmess-user-{i}"), u))
            .collect();
        Self {
            tag,
            bind_addr,
            users: Arc::new(std::sync::RwLock::new(list)),
            tls,
            transport,
            handler,
        }
    }

    pub fn users_handle(&self) -> VmessUserList {
        Arc::clone(&self.users)
    }
}

impl Inbound for VmessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            let initial_users = self.users.read().map_or(0, |g| g.len());
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                users = initial_users,
                transport = ?self.transport,
                "VMess AEAD inbound listening"
            );
            let xhttp_registry = zurvan_transport::XhttpSessionRegistry::new(
                zurvan_transport::XhttpConfig::default(),
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "VMess accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let tls = self.tls.clone();
                        let transport = self.transport.clone();
                        let users_ref = Arc::clone(&self.users);
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let xhttp_reg = Arc::clone(&xhttp_registry);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let stream: BoxedStream = if let Some(tls_srv) = tls {
                                match tls_srv.accept(tcp).await {
                                    Ok(s) => Box::new(s),
                                    Err(err) => {
                                        debug!(tag = %tag, %peer, error = %err, "VMess TLS handshake failed");
                                        return;
                                    }
                                }
                            } else {
                                Box::new(tcp)
                            };
                            let Ok(stream) = accept_server_transport_with_xhttp_registry(
                                stream,
                                &transport,
                                Some(xhttp_reg),
                            )
                            .await
                            else {
                                return;
                            };
                            let snapshot: Vec<(String, [u8; 16])> =
                                users_ref.read().map_or_else(|_| Vec::new(), |g| g.clone());
                            let uuids: Vec<[u8; 16]> = snapshot.iter().map(|(_, u)| *u).collect();
                            match crate::vmess::accept_vmess_aead(stream, &uuids).await {
                                Ok(accepted) => {
                                    let uname = snapshot
                                        .get(accepted.user_idx)
                                        .map_or_else(
                                            || format!("vmess-user-{}", accepted.user_idx),
                                            |(n, _)| n.clone(),
                                        );
                                    if accepted.is_udp {
                                        let dest = accepted.destination;
                                        let meta = SessionMeta::new(
                                            Network::Udp,
                                            peer,
                                            dest.clone(),
                                            tag.as_str(),
                                        )
                                        .with_user(uname);
                                        let pkt_conn = Box::new(crate::vmess::VmessPacketConn::new(
                                            Box::new(accepted.stream),
                                            dest,
                                        ));
                                        if let Err(err) = handler
                                            .handle_udp(meta, pkt_conn, conn_cancel)
                                            .await
                                        {
                                            debug!(tag = %tag, %peer, error = %err, "VMess UDP session ended");
                                        }
                                    } else {
                                        let meta = SessionMeta::new(
                                            Network::Tcp,
                                            peer,
                                            accepted.destination,
                                            tag.as_str(),
                                        )
                                        .with_user(uname);
                                        if let Err(err) = handler
                                            .handle_tcp(meta, Box::new(accepted.stream), conn_cancel)
                                            .await
                                        {
                                            debug!(tag = %tag, %peer, error = %err, "VMess TCP session ended");
                                        }
                                    }
                                }
                                Err(err) => {
                                    debug!(tag = %tag, %peer, error = %err, "VMess AEAD accept failed");
                                }
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

type UdpFlowTx = tokio::sync::mpsc::Sender<(Vec<u8>, Address)>;

struct WgInboundUdpConn {
    sock: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    session: Arc<WgTransportSession>,
    client_ip: std::net::Ipv4Addr,
    client_port: u16,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, Address)>>,
}

impl std::fmt::Debug for WgInboundUdpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgInboundUdpConn")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl zurvan_common::PacketConn for WgInboundUdpConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (payload, addr) = rx
                .recv()
                .await
                .ok_or(ZurvanError::Closed("WireGuard inbound UDP closed"))?;
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let src_ip = match target.host {
                zurvan_common::Host::Ip(std::net::IpAddr::V4(v4)) => v4,
                zurvan_common::Host::Ip(std::net::IpAddr::V6(_)) => {
                    return Err(ZurvanError::Protocol(
                        "WireGuard inbound UDP IPv6 reply over IPv4 flow is unsupported".into(),
                    ));
                }
                zurvan_common::Host::Domain(_) => {
                    return Err(ZurvanError::InvalidAddress(
                        "WireGuard inbound UDP reply requires IP source address".into(),
                    ));
                }
            };
            let ip_pkt = crate::wireguard::build_ipv4_udp_packet_pub(
                src_ip,
                target.port,
                self.client_ip,
                self.client_port,
                buf,
            );
            let wire = self.session.encrypt_transport_packet(&ip_pkt)?;
            self.sock
                .send_to(&wire, self.peer)
                .await
                .map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.peer)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct WireGuardInbound {
    tag: String,
    bind_addr: SocketAddr,
    peers: WireGuardPeerList,
    private_key: Option<[u8; 32]>,
    preshared_key: Option<[u8; 32]>,
    amnezia: Option<AmneziaWgConfig>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for WireGuardInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.peers.read().map_or(0, |g| g.len());
        f.debug_struct("WireGuardInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("peers", &count)
            .finish_non_exhaustive()
    }
}

impl WireGuardInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        peer_public_keys: Vec<[u8; 32]>,
        amnezia: Option<AmneziaWgConfig>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let list = peer_public_keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| (format!("wg-peer-{i}"), k))
            .collect();
        Self {
            tag,
            bind_addr,
            peers: Arc::new(std::sync::RwLock::new(list)),
            private_key: None,
            preshared_key: None,
            amnezia,
            handler,
        }
    }

    pub fn peers_handle(&self) -> WireGuardPeerList {
        Arc::clone(&self.peers)
    }

    #[must_use]
    pub const fn with_private_key(
        mut self,
        private_key: [u8; 32],
        preshared_key: Option<[u8; 32]>,
    ) -> Self {
        self.private_key = Some(private_key);
        self.preshared_key = preshared_key;
        self
    }
}

impl Inbound for WireGuardInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let sock = Arc::new(
                tokio::net::UdpSocket::bind(self.bind_addr)
                    .await
                    .map_err(ZurvanError::Io)?,
            );
            let peer_count = self.peers.read().map_or(0, |g| g.len());
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                peers = peer_count,
                amnezia = self.amnezia.is_some(),
                "WireGuard server inbound listening"
            );
            let responder = self.private_key.and_then(|pk| {
                WgHandshakeResponder::new(pk, self.preshared_key, [0, 0, 0], self.amnezia).ok()
            });
            let obfs = self
                .amnezia
                .and_then(|awg| AmneziaWgObfuscator::new(awg).ok());
            let sessions: dashmap::DashMap<u32, (Option<String>, Arc<WgTransportSession>)> =
                dashmap::DashMap::new();
            let udp_flows: Arc<dashmap::DashMap<(SocketAddr, u16), UdpFlowTx>> =
                Arc::new(dashmap::DashMap::new());
            let next_idx = std::sync::atomic::AtomicU32::new(1);
            let mut buf = vec![0_u8; 65_535];
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let pkt = &buf[..n];
                        let deobf = if let Some(o) = obfs {
                            o.deobfuscate_inbound(pkt)
                        } else {
                            Some(pkt.to_vec())
                        };
                        let Some(raw) = deobf else { continue };
                        if raw.len() < 4 {
                            continue;
                        }
                        let pkt_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                        if pkt_type == WG_TYPE_HANDSHAKE_INIT
                            && let Some(ref resp_handler) = responder
                        {
                            let peer_snapshot: Vec<(String, [u8; 32])> =
                                self.peers.read().map_or_else(|_| Vec::new(), |g| g.clone());
                            let allow_keys: Vec<[u8; 32]> =
                                peer_snapshot.iter().map(|(_, k)| *k).collect();
                            let allow_ref = (!allow_keys.is_empty()).then_some(allow_keys.as_slice());
                            let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Ok((resp_raw, sess, peer_pub)) =
                                resp_handler.handle_initiation_with_peer(&raw, idx, allow_ref)
                            {
                                let peer_name = peer_snapshot
                                    .iter()
                                    .find(|(_, k)| zurvan_crypto::constant_time_eq(k, &peer_pub))
                                    .map(|(n, _)| n.clone());
                                let wire = if let Some(o) = obfs {
                                    o.obfuscate_outbound(&resp_raw).unwrap_or_else(|_| resp_raw.to_vec())
                                } else {
                                    resp_raw.to_vec()
                                };
                                let _ = sock.send_to(&wire, peer).await;
                                sessions.insert(idx, (peer_name, Arc::new(sess)));
                            }
                        } else if pkt_type == WG_TYPE_TRANSPORT_DATA && raw.len() >= 8 {
                            let recv_idx = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                            if let Some(sess_ref) = sessions.get(&recv_idx) {
                                let (peer_name, sess) = (sess_ref.value().0.clone(), Arc::clone(&sess_ref.value().1));
                                if let Ok(plain) = sess.decrypt_transport_packet(pkt)
                                    && let Some((src_ip, src_port, dst_ip, dst_port, payload)) =
                                        crate::wireguard::parse_ipv4_udp_packet_pub(&plain)
                                {
                                    let dest = Address::from_ip(std::net::IpAddr::V4(dst_ip), dst_port);
                                    let key = (peer, src_port);
                                    let tx = if let Some(existing) = udp_flows.get(&key) {
                                        existing.clone()
                                    } else {
                                        let (tx, rx) = tokio::sync::mpsc::channel(64);
                                        udp_flows.insert(key, tx.clone());
                                        let pkt_conn = Box::new(WgInboundUdpConn {
                                            sock: Arc::clone(&sock),
                                            peer,
                                            session: sess,
                                            client_ip: src_ip,
                                            client_port: src_port,
                                            rx: tokio::sync::Mutex::new(rx),
                                        });
                                        let h = Arc::clone(&self.handler);
                                        let mut meta = SessionMeta::new(Network::Udp, peer, dest.clone(), self.tag.as_str());
                                        if let Some(uname) = peer_name {
                                            meta = meta.with_user(uname);
                                        }
                                        let sc = cancel.child_token();
                                        let flows_map = Arc::clone(&udp_flows);
                                        let wtag = self.tag.clone();
                                        tokio::spawn(async move {
                                            if let Err(err) = h.handle_udp(meta, pkt_conn, sc).await {
                                                debug!(tag = %wtag, %peer, error = %err, "WireGuard UDP session ended");
                                            }
                                            flows_map.remove(&key);
                                        });
                                        tx
                                    };
                                    let _ = tx.try_send((payload.to_vec(), dest));
                                }
                            } else {
                                debug!(tag = %self.tag, %peer, bytes = raw.len(), "received WireGuard transport frame");
                            }
                        }
                    }
                }
            }
            Ok(())
        })
    }
}
