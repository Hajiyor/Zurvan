use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Inbound, Network, Outbound, Result,
    SessionMeta, ZurvanError,
};
use zurvan_crypto::decode_hex_key;
use zurvan_transport::dns_tunnel::{
    DnsRecordType, DnsResolverEndpoint, DnsttClient, DnsttClientConfig, DnsttServer,
    DnsttServerConfig, IodineConfig, IodineStream, MasterDnsConfig, MasterDnsEncryption,
    MasterDnsServer, MasterDnsStream, NoizDnsConfig, ResolverPool, ResolverSchedule,
    SLIPSTREAM_DEFAULT_ALPN, SlipstreamClient, SlipstreamClientConfig, SlipstreamServer,
    SlipstreamServerConfig, VayDnsConfig,
};

use crate::inbound::SessionHandler;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTunnelKind {
    Dnstt,
    Vaydns,
    Noizdns,
    Slipstream,
    Masterdns,
    Iodine,
}

pub const DNS_TUNNEL_AUTH_MAGIC: [u8; 4] = *b"ZDTU";

pub type DnsTunnelUserMap = Arc<dashmap::DashMap<String, String>>;

pub async fn write_dns_tunnel_auth_preamble<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    token: &str,
) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let len = u16::try_from(token.len())
        .map_err(|_| ZurvanError::Protocol("DNS tunnel auth token too long".into()))?;
    let mut hdr = Vec::with_capacity(6 + token.len());
    hdr.extend_from_slice(&DNS_TUNNEL_AUTH_MAGIC);
    hdr.extend_from_slice(&len.to_be_bytes());
    hdr.extend_from_slice(token.as_bytes());
    stream.write_all(&hdr).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn verify_dns_tunnel_auth<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    users: &DnsTunnelUserMap,
) -> Result<String> {
    use tokio::io::AsyncReadExt as _;
    let mut hdr = [0_u8; 6];
    stream.read_exact(&mut hdr).await?;
    if hdr[..4] != DNS_TUNNEL_AUTH_MAGIC {
        return Err(ZurvanError::Protocol("DNS tunnel missing auth preamble".into()));
    }
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if len == 0 || len > 512 {
        return Err(ZurvanError::Protocol("DNS tunnel invalid auth token length".into()));
    }
    let mut tok_bytes = vec![0_u8; len];
    stream.read_exact(&mut tok_bytes).await?;
    let token = String::from_utf8(tok_bytes)
        .map_err(|_| ZurvanError::Protocol("DNS tunnel auth token not utf8".into()))?;
    users
        .get(&token)
        .map(|e| e.value().clone())
        .ok_or_else(|| ZurvanError::Protocol("DNS tunnel auth rejected".into()))
}

#[derive(Debug, Clone)]
pub struct DnsTunnelOutboundConfig {
    pub tag: String,
    pub kind: DnsTunnelKind,
    pub domain: String,
    pub resolvers: Vec<String>,
    pub pubkey_hex: Option<String>,
    pub record_type: DnsRecordType,
    pub clientid_size: usize,
    pub max_qname_len: usize,
    pub dnstt_compat: bool,
    pub cert_pem: Option<String>,
    pub alpn: Option<String>,
    pub sni: Option<String>,
    pub mkey: Option<String>,
    pub encryption: MasterDnsEncryption,
    pub schedule: ResolverSchedule,
    pub timeout: Duration,
    pub auth_token: Option<String>,
}

enum ActiveClient {
    Dnstt(DnsttClient),
    Slipstream(SlipstreamClient),
}

pub struct DnsTunnelOutbound {
    cfg: DnsTunnelOutboundConfig,
    resolvers: Arc<ResolverPool>,
    active: Mutex<Option<ActiveClient>>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for DnsTunnelOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsTunnelOutbound")
            .field("tag", &self.cfg.tag)
            .field("kind", &self.cfg.kind)
            .field("domain", &self.cfg.domain)
            .finish_non_exhaustive()
    }
}

impl DnsTunnelOutbound {
    pub fn new(cfg: DnsTunnelOutboundConfig) -> Result<Self> {
        let raw_resolvers = if cfg.resolvers.is_empty() {
            vec!["1.1.1.1:53".to_owned(), "8.8.8.8:53".to_owned()]
        } else {
            cfg.resolvers.clone()
        };
        let mut endpoints = Vec::with_capacity(raw_resolvers.len());
        for r in &raw_resolvers {
            endpoints.push(DnsResolverEndpoint::parse(r)?);
        }
        let resolvers = Arc::new(ResolverPool::new(endpoints, cfg.schedule, cfg.timeout)?);
        Ok(Self {
            cfg,
            resolvers,
            active: Mutex::new(None),
            cancel: CancellationToken::new(),
        })
    }

    pub fn with_resolver_pool(cfg: DnsTunnelOutboundConfig, resolvers: Arc<ResolverPool>) -> Self {
        Self {
            cfg,
            resolvers,
            active: Mutex::new(None),
            cancel: CancellationToken::new(),
        }
    }

    async fn connect_client(&self) -> Result<ActiveClient> {
        match self.cfg.kind {
            DnsTunnelKind::Dnstt => {
                let pubkey = decode_hex_key(
                    self.cfg
                        .pubkey_hex
                        .as_deref()
                        .ok_or_else(|| ZurvanError::Other("dnstt missing pubkey".into()))?,
                )?;
                let mut c = DnsttClientConfig::new(self.cfg.domain.clone(), pubkey);
                c.poll_interval = Duration::from_millis(20);
                let cli =
                    DnsttClient::connect(c, Arc::clone(&self.resolvers), &self.cancel).await?;
                Ok(ActiveClient::Dnstt(cli))
            }
            DnsTunnelKind::Vaydns => {
                let pubkey = decode_hex_key(
                    self.cfg
                        .pubkey_hex
                        .as_deref()
                        .ok_or_else(|| ZurvanError::Other("vaydns missing pubkey".into()))?,
                )?;
                let mut v = VayDnsConfig::new(self.cfg.domain.clone(), pubkey);
                v.record_type = self.cfg.record_type;
                v.client_id_size = self.cfg.clientid_size;
                v.max_qname_len = self.cfg.max_qname_len;
                v.dnstt_compat = self.cfg.dnstt_compat;
                let cli = DnsttClient::connect(
                    v.into_client_config(),
                    Arc::clone(&self.resolvers),
                    &self.cancel,
                )
                .await?;
                Ok(ActiveClient::Dnstt(cli))
            }
            DnsTunnelKind::Noizdns => {
                let pubkey = decode_hex_key(
                    self.cfg
                        .pubkey_hex
                        .as_deref()
                        .ok_or_else(|| ZurvanError::Other("noizdns missing pubkey".into()))?,
                )?;
                let n = NoizDnsConfig::new(self.cfg.domain.clone(), pubkey);
                let cli = DnsttClient::connect(
                    n.into_client_config(),
                    Arc::clone(&self.resolvers),
                    &self.cancel,
                )
                .await?;
                Ok(ActiveClient::Dnstt(cli))
            }
            DnsTunnelKind::Slipstream => {
                let mut s = SlipstreamClientConfig::new(self.cfg.domain.clone());
                if let Some(sni) = &self.cfg.sni {
                    s.sni.clone_from(sni);
                }
                s.alpn = self
                    .cfg
                    .alpn
                    .clone()
                    .unwrap_or_else(|| SLIPSTREAM_DEFAULT_ALPN.to_owned());
                s.cert_pem.clone_from(&self.cfg.cert_pem);
                s.max_qname_len = self.cfg.max_qname_len;
                let cli =
                    SlipstreamClient::connect(s, Arc::clone(&self.resolvers), &self.cancel).await?;
                Ok(ActiveClient::Slipstream(cli))
            }
            DnsTunnelKind::Masterdns => Err(ZurvanError::Other(
                "masterdns uses per-stream MasterDnsStream".into(),
            )),
            DnsTunnelKind::Iodine => Err(ZurvanError::Other(
                "iodine uses per-stream IodineStream".into(),
            )),
        }
    }
}

impl Drop for DnsTunnelOutbound {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Outbound for DnsTunnelOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            if self.cfg.kind == DnsTunnelKind::Iodine {
                let password = self.cfg.mkey.clone().unwrap_or_default();
                let mut icfg = IodineConfig::new(self.cfg.domain.clone(), password);
                icfg.record_type = self.cfg.record_type;
                let stream = IodineStream::connect(icfg, Arc::clone(&self.resolvers), &self.cancel);
                let mut s: BoxedStream = Box::new(stream);
                if let Some(tok) = &self.cfg.auth_token {
                    write_dns_tunnel_auth_preamble(&mut s, tok).await?;
                }
                return Ok(s);
            }
            if self.cfg.kind == DnsTunnelKind::Masterdns {
                let mkey = self
                    .cfg
                    .mkey
                    .clone()
                    .ok_or_else(|| ZurvanError::Other("masterdns missing mkey".into()))?;
                let mut m = MasterDnsConfig::new(self.cfg.domain.clone(), mkey);
                m.encryption = self.cfg.encryption;
                m.max_qname_len = self.cfg.max_qname_len;
                let stream = MasterDnsStream::connect(m, Arc::clone(&self.resolvers), &self.cancel);
                let mut s: BoxedStream = Box::new(stream);
                if let Some(tok) = &self.cfg.auth_token {
                    write_dns_tunnel_auth_preamble(&mut s, tok).await?;
                }
                return Ok(s);
            }

            let mut guard = self.active.lock().await;
            if guard.is_none() {
                *guard = Some(self.connect_client().await?);
            }
            let open_res: Result<BoxedStream> = match guard.as_ref() {
                Some(ActiveClient::Dnstt(c)) => {
                    c.open_stream().await.map(|s| Box::new(s) as BoxedStream)
                }
                Some(ActiveClient::Slipstream(c)) => {
                    c.open_stream().await.map(|s| Box::new(s) as BoxedStream)
                }
                None => Err(ZurvanError::Closed("dns tunnel client not connected")),
            };
            let mut stream = if let Ok(s) = open_res {
                s
            } else {
                *guard = Some(self.connect_client().await?);
                match guard.as_ref() {
                    Some(ActiveClient::Dnstt(c)) => {
                        c.open_stream().await.map(|s| Box::new(s) as BoxedStream)?
                    }
                    Some(ActiveClient::Slipstream(c)) => {
                        c.open_stream().await.map(|s| Box::new(s) as BoxedStream)?
                    }
                    None => return Err(ZurvanError::Closed("dns tunnel reconnect failed")),
                }
            };
            if let Some(tok) = &self.cfg.auth_token {
                write_dns_tunnel_auth_preamble(&mut stream, tok).await?;
            }
            Ok(stream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            Err(ZurvanError::Protocol(
                "DNS tunnel outbound carries TCP streams; wrap a UDP-capable proxy (SOCKS5/SS/VLESS) via detour".into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct DnsTunnelInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub kind: DnsTunnelKind,
    pub domain: String,
    pub privkey_hex: Option<String>,
    pub record_type: DnsRecordType,
    pub clientid_size: usize,
    pub max_qname_len: usize,
    pub dnstt_compat: bool,
    pub mkey: Option<String>,
    pub encryption: MasterDnsEncryption,
    pub alpn: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub users: Vec<(String, String)>,
    pub target_addr: Option<SocketAddr>,
}

pub struct DnsTunnelInbound {
    cfg: DnsTunnelInboundConfig,
    users: DnsTunnelUserMap,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for DnsTunnelInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsTunnelInbound")
            .field("tag", &self.cfg.tag)
            .field("bind_addr", &self.cfg.bind_addr)
            .field("kind", &self.cfg.kind)
            .field("domain", &self.cfg.domain)
            .finish_non_exhaustive()
    }
}

impl DnsTunnelInbound {
    pub fn new(cfg: DnsTunnelInboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        let map = Arc::new(dashmap::DashMap::new());
        for (name, token) in &cfg.users {
            map.insert(token.clone(), name.clone());
        }
        Self {
            cfg,
            users: map,
            handler,
        }
    }

    pub fn users_handle(&self) -> DnsTunnelUserMap {
        Arc::clone(&self.users)
    }

    fn make_meta(&self) -> SessionMeta {
        let dest = self.cfg.target_addr.map_or_else(
            || Address::from_domain(self.cfg.domain.clone(), 443),
            Address::from_socket_addr,
        );
        let mut meta = SessionMeta::new(
            Network::Tcp,
            self.cfg.bind_addr,
            dest,
            self.cfg.tag.clone(),
        );
        meta.sniffed_protocol = Some("dns-tunnel".to_owned());
        meta
    }
}

impl Inbound for DnsTunnelInbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            match self.cfg.kind {
                DnsTunnelKind::Dnstt | DnsTunnelKind::Vaydns | DnsTunnelKind::Noizdns => {
                    let privkey =
                        decode_hex_key(self.cfg.privkey_hex.as_deref().ok_or_else(|| {
                            ZurvanError::Other("dns tunnel inbound missing private_key".into())
                        })?)?;
                    let srv_cfg = match self.cfg.kind {
                        DnsTunnelKind::Dnstt => {
                            DnsttServerConfig::new(self.cfg.domain.clone(), privkey)
                        }
                        DnsTunnelKind::Vaydns => {
                            let mut v = VayDnsConfig::new(self.cfg.domain.clone(), privkey);
                            v.record_type = self.cfg.record_type;
                            v.client_id_size = self.cfg.clientid_size;
                            v.max_qname_len = self.cfg.max_qname_len;
                            v.dnstt_compat = self.cfg.dnstt_compat;
                            v.into_server_config()
                        }
                        DnsTunnelKind::Noizdns => {
                            NoizDnsConfig::new(self.cfg.domain.clone(), privkey)
                                .into_server_config()
                        }
                        DnsTunnelKind::Slipstream
                        | DnsTunnelKind::Masterdns
                        | DnsTunnelKind::Iodine => unreachable!(),
                    };
                    let srv = DnsttServer::new(srv_cfg, &cancel);
                    let accept_srv = Arc::clone(&srv);
                    let handler = Arc::clone(&self.handler);
                    let users = Arc::clone(&self.users);
                    let meta = self.make_meta();
                    let acc_cancel = cancel.clone();
                    tokio::spawn(async move {
                        while let Ok(stream) = accept_srv.accept_stream().await {
                            let sess_handler = Arc::clone(&handler);
                            let sess_users = Arc::clone(&users);
                            let mut sess_meta = meta.clone();
                            let sess_cancel = acc_cancel.child_token();
                            tokio::spawn(async move {
                                let mut sess_stream: BoxedStream = Box::new(stream);
                                if !sess_users.is_empty() {
                                    match verify_dns_tunnel_auth(&mut sess_stream, &sess_users)
                                        .await
                                    {
                                        Ok(uid) => sess_meta.user_id = Some(uid.into()),
                                        Err(_) => return,
                                    }
                                }
                                if let Err(err) = sess_handler
                                    .handle_tcp(sess_meta, sess_stream, sess_cancel)
                                    .await
                                {
                                    tracing::debug!(error = %err, "DNS tunnel session ended");
                                }
                            });
                        }
                    });
                    srv.serve_udp(self.cfg.bind_addr).await
                }
                DnsTunnelKind::Slipstream => {
                    let (cert_pem, key_pem) = if let (Some(c), Some(k)) =
                        (&self.cfg.cert_pem, &self.cfg.key_pem)
                    {
                        (c.clone(), k.clone())
                    } else {
                        let (c_bytes, k_bytes) =
                            zurvan_tls::generate_self_signed_pem(vec![self.cfg.domain.clone()])?;
                        (
                            String::from_utf8_lossy(&c_bytes).into_owned(),
                            String::from_utf8_lossy(&k_bytes).into_owned(),
                        )
                    };
                    let mut scfg =
                        SlipstreamServerConfig::new(self.cfg.domain.clone(), cert_pem, key_pem);
                    if let Some(a) = &self.cfg.alpn {
                        scfg.alpn.clone_from(a);
                    }
                    let srv = SlipstreamServer::new(scfg, &cancel)?;
                    let accept_srv = Arc::clone(&srv);
                    let handler = Arc::clone(&self.handler);
                    let users = Arc::clone(&self.users);
                    let meta = self.make_meta();
                    let acc_cancel = cancel.clone();
                    tokio::spawn(async move {
                        while let Ok(stream) = accept_srv.accept_stream().await {
                            let sess_handler = Arc::clone(&handler);
                            let sess_users = Arc::clone(&users);
                            let mut sess_meta = meta.clone();
                            let sess_cancel = acc_cancel.child_token();
                            tokio::spawn(async move {
                                let mut sess_stream: BoxedStream = Box::new(stream);
                                if !sess_users.is_empty() {
                                    match verify_dns_tunnel_auth(&mut sess_stream, &sess_users)
                                        .await
                                    {
                                        Ok(uid) => sess_meta.user_id = Some(uid.into()),
                                        Err(_) => return,
                                    }
                                }
                                if let Err(err) = sess_handler
                                    .handle_tcp(sess_meta, sess_stream, sess_cancel)
                                    .await
                                {
                                    tracing::debug!(error = %err, "DNS tunnel session ended");
                                }
                            });
                        }
                    });
                    srv.serve_udp(self.cfg.bind_addr).await
                }
                DnsTunnelKind::Masterdns => {
                    let mkey = self.cfg.mkey.clone().ok_or_else(|| {
                        ZurvanError::Other("masterdns inbound missing mkey".into())
                    })?;
                    let mut mcfg = MasterDnsConfig::new(self.cfg.domain.clone(), mkey);
                    mcfg.encryption = self.cfg.encryption;
                    let srv = MasterDnsServer::new(mcfg, &cancel);
                    let accept_srv = Arc::clone(&srv);
                    let handler = Arc::clone(&self.handler);
                    let users = Arc::clone(&self.users);
                    let meta = self.make_meta();
                    let acc_cancel = cancel.clone();
                    tokio::spawn(async move {
                        while let Ok(stream) = accept_srv.accept_stream().await {
                            let sess_handler = Arc::clone(&handler);
                            let sess_users = Arc::clone(&users);
                            let mut sess_meta = meta.clone();
                            let sess_cancel = acc_cancel.child_token();
                            tokio::spawn(async move {
                                let mut sess_stream: BoxedStream = Box::new(stream);
                                if !sess_users.is_empty() {
                                    match verify_dns_tunnel_auth(&mut sess_stream, &sess_users)
                                        .await
                                    {
                                        Ok(uid) => sess_meta.user_id = Some(uid.into()),
                                        Err(_) => return,
                                    }
                                }
                                if let Err(err) = sess_handler
                                    .handle_tcp(sess_meta, sess_stream, sess_cancel)
                                    .await
                                {
                                    tracing::debug!(error = %err, "DNS tunnel session ended");
                                }
                            });
                        }
                    });
                    srv.serve_udp(self.cfg.bind_addr).await
                }
                DnsTunnelKind::Iodine => {
                    use std::collections::{HashMap, VecDeque};
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

                    struct IodineSess {
                        write_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
                        down_buf: Arc<tokio::sync::Mutex<VecDeque<u8>>>,
                        down_notify: Arc<tokio::sync::Notify>,
                        authenticated: bool,
                        stream_started: bool,
                        user_id: Option<String>,
                        peer_ip: std::net::IpAddr,
                        last_activity: std::time::Instant,
                        sess_cancel: CancellationToken,
                    }

                    let sock = tokio::net::UdpSocket::bind(self.cfg.bind_addr)
                        .await
                        .map_err(ZurvanError::Io)?;
                    let mut reassembler =
                        zurvan_transport::dns_tunnel::IodineReassembler::default();
                    let mut sessions: HashMap<u8, IodineSess> = HashMap::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        tokio::select! {
                            () = cancel.cancelled() => return Ok(()),
                            res = sock.recv_from(&mut buf) => {
                                let (n, peer) = res.map_err(ZurvanError::Io)?;
                                let Ok(parsed) = zurvan_transport::dns_tunnel::parse_dns_query(&buf[..n]) else {
                                    continue;
                                };
                                let Ok(frag) = zurvan_transport::dns_tunnel::IodineFragment::decode_qname(
                                    &parsed.qname,
                                    &self.cfg.domain,
                                    zurvan_transport::dns_tunnel::IodineEncoding::Base32,
                                ) else {
                                    continue;
                                };
                                let uid_byte = frag.user_id;
                                let is_login = frag.seq_id == 0 && frag.frag_id == 0 && frag.is_last && frag.payload.len() == 20;

                                // Evict idle sessions (>60s)
                                sessions.retain(|_, s| {
                                    let keep = s.last_activity.elapsed() < Duration::from_secs(60);
                                    if !keep {
                                        s.sess_cancel.cancel();
                                    }
                                    keep
                                });

                                if is_login {
                                    if let Some(existing) = sessions.get(&uid_byte)
                                        && existing.authenticated
                                        && existing.peer_ip != peer.ip()
                                        && !self.users.is_empty()
                                    {
                                        continue;
                                    }
                                    if let Some(old) = sessions.remove(&uid_byte) {
                                        old.sess_cancel.cancel();
                                    }
                                    let (write_tx, _dummy_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
                                    sessions.insert(uid_byte, IodineSess {
                                        write_tx,
                                        down_buf: Arc::new(tokio::sync::Mutex::new(VecDeque::with_capacity(4096))),
                                        down_notify: Arc::new(tokio::sync::Notify::new()),
                                        authenticated: self.users.is_empty(),
                                        stream_started: false,
                                        user_id: None,
                                        peer_ip: peer.ip(),
                                        last_activity: std::time::Instant::now(),
                                        sess_cancel: cancel.child_token(),
                                    });
                                    if let Ok(ack) = zurvan_transport::dns_tunnel::build_dns_response(
                                        &parsed,
                                        self.cfg.record_type,
                                        &self.cfg.domain,
                                        &[],
                                    ) {
                                        let _ = sock.send_to(&ack, peer).await;
                                    }
                                    continue;
                                }

                                let Some(assembled) = reassembler.push(frag) else {
                                    if let Ok(ack) = zurvan_transport::dns_tunnel::build_dns_response(
                                        &parsed,
                                        self.cfg.record_type,
                                        &self.cfg.domain,
                                        &[],
                                    ) {
                                        let _ = sock.send_to(&ack, peer).await;
                                    }
                                    continue;
                                };

                                let sess = sessions.entry(uid_byte).or_insert_with(|| {
                                    let (write_tx, _dummy_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
                                    IodineSess {
                                        write_tx,
                                        down_buf: Arc::new(tokio::sync::Mutex::new(VecDeque::with_capacity(4096))),
                                        down_notify: Arc::new(tokio::sync::Notify::new()),
                                        authenticated: self.users.is_empty(),
                                        stream_started: false,
                                        user_id: None,
                                        peer_ip: peer.ip(),
                                        last_activity: std::time::Instant::now(),
                                        sess_cancel: cancel.child_token(),
                                    }
                                });
                                if sess.authenticated && sess.peer_ip != peer.ip() {
                                    continue;
                                }
                                sess.last_activity = std::time::Instant::now();

                                let mut data_to_write = assembled;

                                if !data_to_write.is_empty() && !sess.authenticated {
                                    if data_to_write.len() >= 6 && data_to_write[..4] == DNS_TUNNEL_AUTH_MAGIC {
                                        let tlen = usize::from(u16::from_be_bytes([data_to_write[4], data_to_write[5]]));
                                        if data_to_write.len() >= 6 + tlen
                                            && let Ok(tok) = std::str::from_utf8(&data_to_write[6..6 + tlen])
                                            && let Some(uid) = self.users.get(tok).map(|e| e.value().clone())
                                        {
                                            sess.authenticated = true;
                                            sess.user_id = Some(uid);
                                            sess.peer_ip = peer.ip();
                                            data_to_write = data_to_write[6 + tlen..].to_vec();
                                        } else {
                                            continue;
                                        }
                                    } else {
                                        continue;
                                    }
                                }

                                if sess.authenticated && !sess.stream_started && !data_to_write.is_empty() {
                                    let (bridge_io, handler_io) = tokio::io::duplex(64 * 1024);
                                    let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_io);
                                    let (write_tx, mut write_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
                                    sess.write_tx = write_tx;
                                    sess.stream_started = true;

                                    let mut meta = self.make_meta();
                                    meta.source = peer;
                                    if let Some(uid) = sess.user_id.clone() {
                                        meta.user_id = Some(uid.into());
                                    }
                                    let h = Arc::clone(&self.handler);
                                    let sc = sess.sess_cancel.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) = h.handle_tcp(meta, Box::new(handler_io), sc).await {
                                            tracing::debug!(error = %err, "Iodine DNS tunnel session ended");
                                        }
                                    });
                                    let sc_w = sess.sess_cancel.clone();
                                    tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                () = sc_w.cancelled() => break,
                                                chunk = write_rx.recv() => {
                                                    let Some(bytes) = chunk else { break; };
                                                    if bridge_w.write_all(&bytes).await.is_err() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    });
                                    let down_buf_ref = Arc::clone(&sess.down_buf);
                                    let down_notify_ref = Arc::clone(&sess.down_notify);
                                    let sc_r = sess.sess_cancel.clone();
                                    tokio::spawn(async move {
                                        let mut rbuf = [0_u8; 4096];
                                        loop {
                                            tokio::select! {
                                                () = sc_r.cancelled() => break,
                                                nres = bridge_r.read(&mut rbuf) => {
                                                    match nres {
                                                        Ok(0) | Err(_) => {
                                                            sc_r.cancel();
                                                            break;
                                                        }
                                                        Ok(nr) => {
                                                            let mut dq = down_buf_ref.lock().await;
                                                            if dq.len() + nr <= 65536 {
                                                                dq.extend(&rbuf[..nr]);
                                                            }
                                                            drop(dq);
                                                            down_notify_ref.notify_waiters();
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    });
                                }

                                let had_data = !data_to_write.is_empty();
                                if had_data && sess.stream_started {
                                    let _ = sess.write_tx.try_send(data_to_write);
                                }

                                // Wait briefly for Shadowsocks/upstream reply bytes to piggyback
                                if sess.stream_started && sess.down_buf.lock().await.is_empty() {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(if had_data { 30 } else { 10 }),
                                        sess.down_notify.notified(),
                                    )
                                    .await;
                                }

                                let reply_payload: Vec<u8> = {
                                    let mut dq = sess.down_buf.lock().await;
                                    let take_n = dq.len().min(900);
                                    dq.drain(..take_n).collect()
                                };
                                if let Ok(resp) = zurvan_transport::dns_tunnel::build_dns_response(
                                    &parsed,
                                    self.cfg.record_type,
                                    &self.cfg.domain,
                                    &reply_payload,
                                ) {
                                    let _ = sock.send_to(&resp, peer).await;
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}
