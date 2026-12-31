use std::borrow::Cow;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use russh::keys::{
    Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
    decode_secret_key, load_secret_key,
};
use russh::{ChannelStream, Preferred, SshId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Outbound, ProxyStream, Result,
    SessionMeta, ZurvanError,
};
use zurvan_net::connect_tcp_host;

pub const SSH_MSG_CHANNEL_OPEN: u8 = 90;

#[derive(Debug, Clone)]
pub struct SshOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub user: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub private_key_path: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub host_key: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub insecure_ignore_host_key: bool,
    pub client_version: String,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub connect_timeout: Duration,
}

impl Default for SshOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "ssh".to_owned(),
            server: "127.0.0.1".to_owned(),
            server_port: 22,
            user: "root".to_owned(),
            password: None,
            private_key: None,
            private_key_path: None,
            private_key_passphrase: None,
            host_key: Vec::new(),
            host_key_algorithms: Vec::new(),
            insecure_ignore_host_key: false,
            client_version: "SSH-2.0-Zurvan_0.1.1".to_owned(),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

pub fn encode_ssh_direct_tcpip_open(
    sender_channel: u32,
    initial_window: u32,
    max_packet_size: u32,
    dest: &Address,
    originator_ip: &str,
    originator_port: u16,
) -> Vec<u8> {
    let channel_type = b"direct-tcpip";
    let dest_host = dest.host.to_string();
    let mut buf = BytesMut::with_capacity(64 + dest_host.len() + originator_ip.len());
    buf.put_u8(SSH_MSG_CHANNEL_OPEN);
    put_ssh_string(&mut buf, channel_type);
    buf.put_u32(sender_channel);
    buf.put_u32(initial_window);
    buf.put_u32(max_packet_size);
    put_ssh_string(&mut buf, dest_host.as_bytes());
    buf.put_u32(u32::from(dest.port));
    put_ssh_string(&mut buf, originator_ip.as_bytes());
    buf.put_u32(u32::from(originator_port));
    buf.to_vec()
}

pub fn decode_ssh_direct_tcpip_open(payload: &[u8]) -> Result<(u32, Address)> {
    if payload.first().copied() != Some(SSH_MSG_CHANNEL_OPEN) {
        return Err(ZurvanError::Protocol(
            "expected SSH_MSG_CHANNEL_OPEN (90)".into(),
        ));
    }
    let mut pos = 1;
    let chan_type = read_ssh_string(payload, &mut pos)?;
    if chan_type != b"direct-tcpip" {
        return Err(ZurvanError::Protocol(format!(
            "unexpected SSH channel type '{}'",
            String::from_utf8_lossy(chan_type)
        )));
    }
    if pos + 12 > payload.len() {
        return Err(ZurvanError::Protocol("truncated SSH channel header".into()));
    }
    let sender_channel = u32::from_be_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    pos += 12;
    let host_bytes = read_ssh_string(payload, &mut pos)?;
    if pos + 4 > payload.len() {
        return Err(ZurvanError::Protocol("truncated SSH dest port".into()));
    }
    let port_u32 = u32::from_be_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    let port = u16::try_from(port_u32)
        .map_err(|_| ZurvanError::Protocol("invalid SSH dest port".into()))?;
    let host_str = String::from_utf8_lossy(host_bytes);
    let addr = if let Ok(ip) = host_str.parse::<std::net::IpAddr>() {
        Address::from_socket_addr(std::net::SocketAddr::new(ip, port))
    } else {
        Address::from_domain(host_str.into_owned(), port)
    };
    Ok((sender_channel, addr))
}

fn put_ssh_string(buf: &mut BytesMut, s: &[u8]) {
    buf.put_u32(s.len() as u32);
    buf.put_slice(s);
}

fn read_ssh_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > data.len() {
        return Err(ZurvanError::Protocol("truncated SSH string length".into()));
    }
    let len =
        u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]) as usize;
    *pos += 4;
    if *pos + len > data.len() {
        return Err(ZurvanError::Protocol("truncated SSH string body".into()));
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

pub fn verify_host_key(server_key: &PublicKey, allowed_keys: &[String]) -> bool {
    if allowed_keys.is_empty() {
        return false;
    }
    let server_fp_sha256 = server_key.fingerprint(HashAlg::Sha256).to_string();
    let server_openssh = server_key.to_openssh().ok();

    for allowed in allowed_keys {
        let trimmed = allowed.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case(&server_fp_sha256) {
            return true;
        }
        if let Some(stripped) = trimmed
            .strip_prefix("SHA256:")
            .or_else(|| trimmed.strip_prefix("sha256:"))
            && server_fp_sha256
                .strip_prefix("SHA256:")
                .is_some_and(|fp| fp == stripped.trim_end_matches('='))
        {
            return true;
        }
        if let Ok(parsed) = PublicKey::from_openssh(trimmed)
            && parsed.key_data() == server_key.key_data()
        {
            return true;
        }
        if let Some(ref actual) = server_openssh
            && actual.split_whitespace().take(2).collect::<Vec<_>>()
                == trimmed.split_whitespace().take(2).collect::<Vec<_>>()
        {
            return true;
        }
    }
    false
}

struct SshClientHandler {
    allowed_host_keys: Vec<String>,
    insecure_ignore_host_key: bool,
}

impl russh::client::Handler for SshClientHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl std::future::Future<Output = std::result::Result<bool, Self::Error>> + Send {
        let key = server_public_key.public_key();
        let ok = self.insecure_ignore_host_key || verify_host_key(&key, &self.allowed_host_keys);
        async move { Ok(ok) }
    }
}

pub struct SshChannelStream {
    inner: ChannelStream<russh::client::Msg>,
}

impl std::fmt::Debug for SshChannelStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshChannelStream").finish_non_exhaustive()
    }
}

impl SshChannelStream {
    fn new(inner: ChannelStream<russh::client::Msg>) -> Self {
        Self { inner }
    }
}

impl AsyncRead for SshChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for SshChannelStream {}

type SshHandle = Arc<russh::client::Handle<SshClientHandler>>;

pub struct SshOutbound {
    config: SshOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
    session: Arc<Mutex<Option<SshHandle>>>,
}

impl std::fmt::Debug for SshOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .field("server_port", &self.config.server_port)
            .field("user", &self.config.user)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl SshOutbound {
    pub fn new(config: SshOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
            session: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_dialer(config: SshOutboundConfig, dialer: Arc<dyn Dialer>) -> Self {
        Self {
            config,
            dialer: Some(dialer),
            session: Arc::new(Mutex::new(None)),
        }
    }

    fn build_client_config(&self) -> russh::client::Config {
        let mut preferred = Preferred::default();
        if !self.config.host_key_algorithms.is_empty() {
            let parsed: Vec<Algorithm> = self
                .config
                .host_key_algorithms
                .iter()
                .filter_map(|alg| Algorithm::from_str(alg.trim()).ok())
                .collect();
            if !parsed.is_empty() {
                preferred.key = Cow::Owned(parsed);
            }
        }
        let client_id = if self.config.client_version.starts_with("SSH-2.0-") {
            SshId::Standard(Cow::Owned(self.config.client_version.clone()))
        } else {
            SshId::Standard(Cow::Owned(format!(
                "SSH-2.0-{}",
                self.config.client_version
            )))
        };
        russh::client::Config {
            client_id,
            preferred,
            keepalive_interval: self.config.keepalive_interval,
            keepalive_max: self.config.keepalive_max.max(1),
            nodelay: true,
            ..russh::client::Config::default()
        }
    }

    async fn dial_transport(&self) -> Result<BoxedStream> {
        if let Some(ref dialer) = self.dialer {
            let addr = if let Ok(ip) = self.config.server.parse::<std::net::IpAddr>() {
                Address::from_socket_addr(std::net::SocketAddr::new(ip, self.config.server_port))
            } else {
                Address::from_domain(self.config.server.clone(), self.config.server_port)
            };
            tokio::time::timeout(self.config.connect_timeout, dialer.dial_tcp(&addr))
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "ssh_detour_dial",
                    duration: self.config.connect_timeout,
                })?
        } else {
            let tcp = connect_tcp_host(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            Ok(Box::new(tcp) as BoxedStream)
        }
    }

    fn load_private_key(&self) -> Result<Option<russh::keys::PrivateKey>> {
        let passphrase = self.config.private_key_passphrase.as_deref();
        if let Some(ref key_pem) = self.config.private_key {
            let key = decode_secret_key(key_pem, passphrase).map_err(|e| {
                ZurvanError::Protocol(format!("failed to decode SSH private key: {e}"))
            })?;
            return Ok(Some(key));
        }
        if let Some(ref path) = self.config.private_key_path {
            let key = load_secret_key(path, passphrase).map_err(|e| {
                ZurvanError::Protocol(format!("failed to load SSH private key '{path}': {e}"))
            })?;
            return Ok(Some(key));
        }
        Ok(None)
    }

    async fn authenticate_session(
        &self,
        handle: &mut russh::client::Handle<SshClientHandler>,
    ) -> Result<()> {
        let mut attempted = false;

        if let Some(key) = self.load_private_key()? {
            attempted = true;
            let hash_alg = if key.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| ZurvanError::Protocol(format!("SSH rsa hash query failed: {e}")))?
                    .flatten()
            } else {
                None
            };
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            let res = handle
                .authenticate_publickey(&self.config.user, key_with_alg)
                .await
                .map_err(|e| ZurvanError::Protocol(format!("SSH publickey auth error: {e}")))?;
            if res.success() {
                return Ok(());
            }
        }

        if let Some(ref password) = self.config.password {
            attempted = true;
            let res = handle
                .authenticate_password(&self.config.user, password)
                .await
                .map_err(|e| ZurvanError::Protocol(format!("SSH password auth error: {e}")))?;
            if res.success() {
                return Ok(());
            }

            let mut ki_res = handle
                .authenticate_keyboard_interactive_start(&self.config.user, None::<String>)
                .await
                .map_err(|e| {
                    ZurvanError::Protocol(format!("SSH keyboard-interactive auth error: {e}"))
                })?;
            loop {
                match ki_res {
                    russh::client::KeyboardInteractiveAuthResponse::Success => return Ok(()),
                    russh::client::KeyboardInteractiveAuthResponse::Failure { .. } => break,
                    russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                        prompts, ..
                    } => {
                        let responses = if prompts.len() == 1 && !prompts[0].echo {
                            vec![password.clone()]
                        } else {
                            break;
                        };
                        ki_res = handle
                            .authenticate_keyboard_interactive_respond(responses)
                            .await
                            .map_err(|e| {
                                ZurvanError::Protocol(format!(
                                    "SSH keyboard-interactive respond error: {e}"
                                ))
                            })?;
                    }
                }
            }
        }

        if !attempted {
            let res = handle
                .authenticate_none(&self.config.user)
                .await
                .map_err(|e| ZurvanError::Protocol(format!("SSH none auth error: {e}")))?;
            if res.success() {
                return Ok(());
            }
        }

        Err(ZurvanError::Protocol(format!(
            "SSH authentication failed for user '{}'",
            self.config.user
        )))
    }

    async fn connect_fresh_session(&self) -> Result<SshHandle> {
        let stream = self.dial_transport().await?;
        let client_cfg = Arc::new(self.build_client_config());
        let handler = SshClientHandler {
            allowed_host_keys: self.config.host_key.clone(),
            insecure_ignore_host_key: self.config.insecure_ignore_host_key,
        };
        let mut handle = tokio::time::timeout(
            self.config.connect_timeout,
            russh::client::connect_stream(client_cfg, stream, handler),
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "ssh_handshake",
            duration: self.config.connect_timeout,
        })?
        .map_err(|e| ZurvanError::Protocol(format!("SSH handshake failed: {e}")))?;

        tokio::time::timeout(
            self.config.connect_timeout,
            self.authenticate_session(&mut handle),
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "ssh_authentication",
            duration: self.config.connect_timeout,
        })??;

        Ok(Arc::new(handle))
    }

    async fn get_or_connect_session(&self) -> Result<(SshHandle, bool)> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard
            && !existing.is_closed()
        {
            return Ok((Arc::clone(existing), true));
        }
        let fresh = self.connect_fresh_session().await?;
        *guard = Some(Arc::clone(&fresh));
        drop(guard);
        Ok((fresh, false))
    }

    async fn invalidate_session(&self, failed: &SshHandle) {
        let mut guard = self.session.lock().await;
        if guard
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, failed) || cur.is_closed())
        {
            *guard = None;
        }
    }

    async fn open_direct_tcpip(
        &self,
        handle: &SshHandle,
        meta: &SessionMeta,
    ) -> Result<BoxedStream> {
        let dest_host = meta.destination.host.to_string();
        let dest_port = u32::from(meta.destination.port);
        let orig_ip = meta.source.ip().to_string();
        let orig_port = u32::from(meta.source.port());

        let channel = tokio::time::timeout(
            self.config.connect_timeout,
            handle.channel_open_direct_tcpip(dest_host, dest_port, orig_ip, orig_port),
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "ssh_direct_tcpip_open",
            duration: self.config.connect_timeout,
        })?
        .map_err(|e| ZurvanError::Protocol(format!("SSH direct-tcpip open failed: {e}")))?;

        Ok(Box::new(SshChannelStream::new(channel.into_stream())) as BoxedStream)
    }
}

impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let (handle, reused) = self.get_or_connect_session().await?;
            match self.open_direct_tcpip(&handle, meta).await {
                Ok(stream) => Ok(stream),
                Err(first_err) if reused => {
                    self.invalidate_session(&handle).await;
                    let (fresh, _) = self.get_or_connect_session().await?;
                    self.open_direct_tcpip(&fresh, meta)
                        .await
                        .map_err(|_| first_err)
                }
                Err(err) => {
                    self.invalidate_session(&handle).await;
                    Err(err)
                }
            }
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "SSH outbound supports TCP (`direct-tcpip`) only".into(),
            ))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use russh::Channel;
    use russh::keys::{PrivateKey, ssh_key};
    use russh::server::{
        Auth, ChannelOpenHandle, Handler as ServerHandler, Msg as ServerMsg,
        Session as ServerSession,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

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

    struct TestSshServerHandler {
        expected_user: String,
        expected_password: Option<String>,
        allowed_pubkey: Option<PublicKey>,
    }

    impl ServerHandler for TestSshServerHandler {
        type Error = russh::Error;

        fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> impl std::future::Future<Output = std::result::Result<Auth, Self::Error>> + Send
        {
            let ok = user == self.expected_user
                && self
                    .expected_password
                    .as_deref()
                    .is_some_and(|p| p == password);
            async move {
                if ok {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }

        fn auth_publickey(
            &mut self,
            user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> impl std::future::Future<Output = std::result::Result<Auth, Self::Error>> + Send
        {
            let ok = user == self.expected_user
                && self
                    .allowed_pubkey
                    .as_ref()
                    .is_some_and(|allowed| allowed.key_data() == key.public_key.key_data());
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
        ) -> impl std::future::Future<Output = std::result::Result<(), Self::Error>> + Send
        {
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

    async fn spawn_test_ssh_server(
        expected_user: &str,
        expected_password: Option<&str>,
        allowed_pubkey: Option<PublicKey>,
    ) -> (SocketAddr, PublicKey, Arc<AtomicUsize>) {
        let mut rng = TestRng;
        let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let host_pub = host_key.public_key().clone();
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..russh::server::Config::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let conn_count_clone = Arc::clone(&conn_count);
        let user = expected_user.to_owned();
        let pass = expected_password.map(ToOwned::to_owned);
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                conn_count_clone.fetch_add(1, Ordering::SeqCst);
                let cfg = Arc::clone(&cfg);
                let handler = TestSshServerHandler {
                    expected_user: user.clone(),
                    expected_password: pass.clone(),
                    allowed_pubkey: allowed_pubkey.clone(),
                };
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(cfg, sock, handler).await;
                });
            }
        });
        (addr, host_pub, conn_count)
    }

    fn make_meta(dest: SocketAddr) -> SessionMeta {
        SessionMeta::new(
            zurvan_common::Network::Tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            Address::from_socket_addr(dest),
            "test-in",
        )
    }

    #[test]
    fn ssh_direct_tcpip_channel_open_roundtrip() {
        let dest = Address::from_domain("example.com", 443);
        let encoded = encode_ssh_direct_tcpip_open(7, 2_097_152, 32_768, &dest, "127.0.0.1", 54321);
        let (chan, decoded) = decode_ssh_direct_tcpip_open(&encoded).unwrap();
        assert_eq!(chan, 7);
        assert_eq!(decoded, dest);
    }

    #[test]
    fn ssh_verify_host_key_matches_openssh_and_sha256_and_rejects_mismatch() {
        let mut rng = TestRng;
        let k1 = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let k2 = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let pub1 = k1.public_key();
        let pub2 = k2.public_key();

        assert!(!verify_host_key(pub1, &[]));
        assert!(verify_host_key(pub1, &[pub1.to_openssh().unwrap()]));
        assert!(verify_host_key(
            pub1,
            &[pub1.fingerprint(HashAlg::Sha256).to_string()]
        ));
        assert!(!verify_host_key(pub1, &[pub2.to_openssh().unwrap()]));
        assert!(!verify_host_key(
            pub1,
            &[pub2.fingerprint(HashAlg::Sha256).to_string()]
        ));
    }

    #[tokio::test]
    async fn ssh_outbound_password_auth_and_multiplexed_direct_tcpip() {
        let echo_addr = spawn_echo_server().await;
        let (ssh_addr, host_pub, conn_count) =
            spawn_test_ssh_server("alice", Some("s3cr3t"), None).await;

        let outbound = SshOutbound::new(SshOutboundConfig {
            tag: "ssh-pw".to_owned(),
            server: ssh_addr.ip().to_string(),
            server_port: ssh_addr.port(),
            user: "alice".to_owned(),
            password: Some("s3cr3t".to_owned()),
            host_key: vec![host_pub.fingerprint(HashAlg::Sha256).to_string()],
            ..SshOutboundConfig::default()
        });

        let meta = make_meta(echo_addr);
        let mut s1 = outbound.dial_tcp(&meta).await.unwrap();
        let mut s2 = outbound.dial_tcp(&meta).await.unwrap();

        s1.write_all(b"hello-channel-1").await.unwrap();
        s2.write_all(b"hello-channel-2").await.unwrap();

        let mut b1 = [0u8; 15];
        let mut b2 = [0u8; 15];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();

        assert_eq!(&b1, b"hello-channel-1");
        assert_eq!(&b2, b"hello-channel-2");
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ssh_outbound_publickey_auth_and_host_key_pinning() {
        let echo_addr = spawn_echo_server().await;
        let mut rng = TestRng;
        let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let client_pem = client_key
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();

        let (ssh_addr, host_pub, _) =
            spawn_test_ssh_server("bob", None, Some(client_key.public_key().clone())).await;

        let ok_outbound = SshOutbound::new(SshOutboundConfig {
            tag: "ssh-key".to_owned(),
            server: ssh_addr.ip().to_string(),
            server_port: ssh_addr.port(),
            user: "bob".to_owned(),
            private_key: Some(client_pem.clone()),
            host_key: vec![host_pub.to_openssh().unwrap()],
            ..SshOutboundConfig::default()
        });

        let mut stream = ok_outbound.dial_tcp(&make_meta(echo_addr)).await.unwrap();
        stream.write_all(b"pubkey-ok").await.unwrap();
        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pubkey-ok");

        let wrong_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let bad_pin_outbound = SshOutbound::new(SshOutboundConfig {
            tag: "ssh-bad-pin".to_owned(),
            server: ssh_addr.ip().to_string(),
            server_port: ssh_addr.port(),
            user: "bob".to_owned(),
            private_key: Some(client_pem),
            host_key: vec![wrong_key.public_key().to_openssh().unwrap()],
            ..SshOutboundConfig::default()
        });
        assert!(
            bad_pin_outbound
                .dial_tcp(&make_meta(echo_addr))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn ssh_outbound_encrypted_private_key_with_passphrase() {
        let echo_addr = spawn_echo_server().await;
        let mut rng = TestRng;
        let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let encrypted_key = client_key.encrypt(&mut rng, "my-passphrase").unwrap();
        let encrypted_pem = encrypted_key
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();

        let (ssh_addr, _, _) =
            spawn_test_ssh_server("carol", None, Some(client_key.public_key().clone())).await;

        let outbound = SshOutbound::new(SshOutboundConfig {
            tag: "ssh-enc-key".to_owned(),
            server: ssh_addr.ip().to_string(),
            server_port: ssh_addr.port(),
            user: "carol".to_owned(),
            private_key: Some(encrypted_pem),
            private_key_passphrase: Some("my-passphrase".to_owned()),
            insecure_ignore_host_key: true,
            ..SshOutboundConfig::default()
        });

        let mut stream = outbound.dial_tcp(&make_meta(echo_addr)).await.unwrap();
        stream.write_all(b"encrypted-key-ok").await.unwrap();
        let mut buf = [0u8; 16];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"encrypted-key-ok");
    }

    #[tokio::test]
    async fn ssh_outbound_detour_dialer_and_bad_credentials() {
        struct DirectTestDialer {
            calls: Arc<AtomicUsize>,
        }

        impl Dialer for DirectTestDialer {
            fn dial_tcp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedStream>> {
                Box::pin(async move {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    let tcp = TcpStream::connect(addr.to_string())
                        .await
                        .map_err(ZurvanError::Io)?;
                    Ok(Box::new(tcp) as BoxedStream)
                })
            }

            fn dial_udp<'a>(
                &'a self,
                _addr: &'a Address,
            ) -> BoxFuture<'a, Result<BoxedPacketConn>> {
                Box::pin(async { Err(ZurvanError::Other("no udp".into())) })
            }
        }

        let echo_addr = spawn_echo_server().await;
        let (ssh_addr, _, _) = spawn_test_ssh_server("dave", Some("goodpw"), None).await;
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dialer = Arc::new(DirectTestDialer {
            calls: Arc::clone(&dial_calls),
        });

        let outbound = SshOutbound::with_dialer(
            SshOutboundConfig {
                tag: "ssh-detour".to_owned(),
                server: ssh_addr.ip().to_string(),
                server_port: ssh_addr.port(),
                user: "dave".to_owned(),
                password: Some("goodpw".to_owned()),
                insecure_ignore_host_key: true,
                ..SshOutboundConfig::default()
            },
            dialer,
        );

        let mut stream = outbound.dial_tcp(&make_meta(echo_addr)).await.unwrap();
        stream.write_all(b"via-detour").await.unwrap();
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"via-detour");
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        let bad_outbound = SshOutbound::new(SshOutboundConfig {
            tag: "ssh-bad-pw".to_owned(),
            server: ssh_addr.ip().to_string(),
            server_port: ssh_addr.port(),
            user: "dave".to_owned(),
            password: Some("wrongpw".to_owned()),
            insecure_ignore_host_key: true,
            ..SshOutboundConfig::default()
        });
        assert!(bad_outbound.dial_tcp(&make_meta(echo_addr)).await.is_err());
    }
}
