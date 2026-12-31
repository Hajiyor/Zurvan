use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    BoxedStream, ProxyStream, RelayConfig, Result, TrafficCounters, ZurvanError,
    copy_bidirectional_pooled,
};
use zurvan_crypto::{
    AeadAlgorithm, AeadCipher, ReplayFilter, SecretKey, X25519Keypair, constant_time_eq,
    hkdf_sha256, hmac_sha512,
};
use zurvan_route::sniff::tls::sniff_tls_single_record;

use crate::core::{SniCertResolver, TlsClient, TlsClientOptions, TlsServer, TlsServerOptions};
use crate::fingerprint::BrowserProfile;
use crate::utls::{TlsDirectBypass, UtlsClient, UtlsClientOptions};

pub const REALITY_PROTO_VERSION: [u8; 3] = [1, 8, 24];

const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealityAuthPayload {
    pub version: [u8; 3],
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

pub fn derive_reality_auth_key(
    shared_secret: &SecretKey<32>,
    client_random: &[u8; 32],
) -> Result<SecretKey<32>> {
    let mut key = [0_u8; 32];
    hkdf_sha256(
        &client_random[..20],
        shared_secret.as_bytes(),
        b"REALITY",
        &mut key,
    )?;
    Ok(SecretKey::new(key))
}

pub fn seal_session_id(
    auth_key: &SecretKey<32>,
    client_random: &[u8; 32],
    payload: &RealityAuthPayload,
    aad: &[u8],
) -> Result<[u8; 32]> {
    let mut buf = Vec::with_capacity(32);
    buf.extend_from_slice(&payload.version);
    buf.push(0x00);
    buf.extend_from_slice(&payload.timestamp.to_be_bytes());
    buf.extend_from_slice(&payload.short_id);

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, auth_key.as_bytes())?;
    cipher.encrypt_in_place(&nonce, aad, &mut buf)?;

    let mut out = [0_u8; 32];
    out.copy_from_slice(&buf);
    Ok(out)
}

pub fn open_session_id(
    auth_key: &SecretKey<32>,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    aad: &[u8],
) -> Result<RealityAuthPayload> {
    let mut buf = session_id.to_vec();
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, auth_key.as_bytes())?;
    cipher.decrypt_in_place(&nonce, aad, &mut buf)?;
    if buf.len() != 16 {
        return Err(ZurvanError::Protocol(
            "unexpected REALITY auth payload length".to_owned(),
        ));
    }

    let version = [buf[0], buf[1], buf[2]];
    let timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut short_id = [0_u8; 8];
    short_id.copy_from_slice(&buf[8..16]);

    Ok(RealityAuthPayload {
        version,
        timestamp,
        short_id,
    })
}

pub fn parse_short_id_hex(hex: &str) -> Result<[u8; 8]> {
    let clean = hex.trim();
    if clean.len() > 16 || !clean.len().is_multiple_of(2) {
        return Err(ZurvanError::Protocol(format!(
            "invalid REALITY short_id hex '{hex}' (must be even length <= 16 hex chars)"
        )));
    }
    let mut out = [0_u8; 8];
    for i in 0..(clean.len() / 2) {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|_| {
            ZurvanError::Protocol(format!("invalid hex digit in REALITY short_id '{hex}'"))
        })?;
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct RealityServerConfig {
    pub dest: SocketAddr,

    pub server_names: Vec<String>,

    pub private_key: SecretKey<32>,

    pub short_ids: Vec<[u8; 8]>,

    pub max_time_diff_secs: u64,

    pub handshake_timeout: Duration,
}

pub enum RealityAcceptOutcome {
    Authorized(BoxedStream),

    FallbackCompleted { bytes_up: u64, bytes_down: u64 },
}

impl std::fmt::Debug for RealityAcceptOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authorized(_) => f.write_str("RealityAcceptOutcome::Authorized(<stream>)"),
            Self::FallbackCompleted {
                bytes_up,
                bytes_down,
            } => f
                .debug_struct("RealityAcceptOutcome::FallbackCompleted")
                .field("bytes_up", bytes_up)
                .field("bytes_down", bytes_down)
                .finish(),
        }
    }
}

#[derive(Debug)]
pub struct RealityServer {
    config: RealityServerConfig,
    keypair: X25519Keypair,
    replay_filter: ReplayFilter,
}

impl RealityServer {
    pub fn new(config: RealityServerConfig) -> Self {
        let keypair = X25519Keypair::from_secret_bytes(*config.private_key.as_bytes());
        let window = Duration::from_secs(config.max_time_diff_secs.max(60) * 2);
        Self {
            config,
            keypair,
            replay_filter: ReplayFilter::new(window, 65_536),
        }
    }

    pub fn public_key(&self) -> &[u8; 32] {
        self.keypair.public_bytes()
    }

    pub async fn handle_connection(
        &self,
        mut stream: BoxedStream,
        cancel: CancellationToken,
    ) -> Result<RealityAcceptOutcome> {
        let mut peek_buf = vec![0_u8; MAX_CLIENT_HELLO_BYTES];
        let mut total_read =
            match tokio::time::timeout(self.config.handshake_timeout, stream.read(&mut peek_buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => return Err(ZurvanError::Closed("EOF before REALITY ClientHello")),
                Ok(Err(err)) => return Err(ZurvanError::Io(err)),
                Err(_) => {
                    return Err(ZurvanError::Timeout {
                        operation: "REALITY pre-auth read",
                        duration: self.config.handshake_timeout,
                    });
                }
            };
        if total_read >= 5 && peek_buf[0] == 0x16 {
            let expected_total = 5 + usize::from(u16::from_be_bytes([peek_buf[3], peek_buf[4]]));
            if expected_total <= MAX_CLIENT_HELLO_BYTES && expected_total > total_read {
                let rem = &mut peek_buf[total_read..expected_total];
                if let Ok(Ok(_)) =
                    tokio::time::timeout(self.config.handshake_timeout, stream.read_exact(rem))
                        .await
                {
                    total_read = expected_total;
                }
            }
        }
        peek_buf.truncate(total_read);

        if let Some((auth_key, sni)) = self.try_authenticate_client_hello(&peek_buf) {
            let cert_key = build_reality_ed25519_certified_key(&sni, auth_key.as_bytes())?;
            let resolver = SniCertResolver::new(Some(cert_key), HashMap::new());
            let tls_server = TlsServer::new(
                resolver,
                TlsServerOptions {
                    alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    ..TlsServerOptions::default()
                },
            )?;
            let prefixed = PrefixedRealityStream {
                prefix: peek_buf,
                pos: 0,
                inner: stream,
            };
            let tls_stream = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ZurvanError::Cancelled),
                res = tokio::time::timeout(
                    self.config.handshake_timeout,
                    tls_server.accept(prefixed),
                ) => res.map_err(|_| ZurvanError::Timeout {
                    operation: "REALITY TLS server accept",
                    duration: self.config.handshake_timeout,
                })??,
            };
            return Ok(RealityAcceptOutcome::Authorized(Box::new(tls_stream)));
        }

        let mut dest_stream = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ZurvanError::Cancelled),
            res = tokio::time::timeout(self.config.handshake_timeout, async {
                let mut s = TcpStream::connect(self.config.dest).await?;
                s.write_all(&peek_buf).await?;
                Ok::<TcpStream, std::io::Error>(s)
            }) => res.map_err(|_| ZurvanError::Timeout {
                operation: "REALITY fallback connect",
                duration: self.config.handshake_timeout,
            })??,
        };
        let counters = TrafficCounters::new();
        let stats = copy_bidirectional_pooled(
            &mut stream,
            &mut dest_stream,
            &counters,
            &cancel,
            RelayConfig::default(),
        )
        .await?;

        Ok(RealityAcceptOutcome::FallbackCompleted {
            bytes_up: stats.a_to_b + peek_buf.len() as u64,
            bytes_down: stats.b_to_a,
        })
    }

    fn try_authenticate_client_hello(&self, record: &[u8]) -> Option<(SecretKey<32>, String)> {
        let sniffed = sniff_tls_single_record(record)?;
        let sni = sniffed.sni?;
        if !self
            .config
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sni))
        {
            return None;
        }

        let fields = extract_reality_client_hello_fields(record)?;

        let shared = self.keypair.diffie_hellman_checked(&fields.x25519_pub)?;
        let auth_key = derive_reality_auth_key(&shared, &fields.random).ok()?;

        let rec_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        if 5 + rec_len > record.len() || rec_len < 71 {
            return None;
        }
        let mut aad = record[5..5 + rec_len].to_vec();
        aad[39..71].fill(0);

        let payload = open_session_id(&auth_key, &fields.random, &fields.session_id, &aad).ok()?;

        // Real-world Xray/v2ray/sing-box clients encode their own client core version
        // in `payload.version` (e.g. [24, 12, 31], [25, 1, 30], [1, 8, 24]). Rejecting
        // anything other than [1, 8, 24] silently sends legitimate users to the fallback
        // target. Authentication is already enforced by AEAD decryption, timestamp window,
        // constant-time short_id matching, and replay filtering.
        let _ = payload.version;

        let now = unix_now_secs();
        let diff = now.abs_diff(u64::from(payload.timestamp));
        if diff > self.config.max_time_diff_secs {
            return None;
        }

        let short_id_ok = self
            .config
            .short_ids
            .iter()
            .any(|allowed| constant_time_eq(allowed, &payload.short_id));
        if !short_id_ok {
            return None;
        }

        if !self.replay_filter.check_and_insert(&fields.session_id) {
            return None;
        }

        Some((auth_key, sni.to_owned()))
    }
}

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fingerprint: BrowserProfile,
    pub handshake_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct RealityClient {
    config: RealityClientConfig,
}

impl RealityClient {
    pub const fn new(config: RealityClientConfig) -> Self {
        Self { config }
    }

    pub async fn connect<S: ProxyStream>(&self, stream: S) -> Result<BoxedStream> {
        let (tls_stream, _) = self.connect_with_bypass(stream).await?;
        Ok(tls_stream)
    }

    pub async fn connect_with_bypass<S: ProxyStream>(
        &self,
        stream: S,
    ) -> Result<(BoxedStream, TlsDirectBypass)> {
        let utls =
            UtlsClient::new(UtlsClientOptions::default()).with_fingerprint(self.config.fingerprint);
        let fut = utls.connect_reality(
            stream,
            &self.config.server_name,
            self.config.public_key,
            self.config.short_id,
        );
        let tls_stream = tokio::time::timeout(self.config.handshake_timeout, fut)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "REALITY client handshake",
                duration: self.config.handshake_timeout,
            })??;
        let bypass = tls_stream.direct_bypass();
        Ok((Box::new(tls_stream) as BoxedStream, bypass))
    }
}

struct PrefixedRealityStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedRealityStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedRealityStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for PrefixedRealityStream {}

#[derive(Debug)]
struct RealityEd25519SigningKey(Arc<dyn rustls::sign::SigningKey>);

impl rustls::sign::SigningKey for RealityEd25519SigningKey {
    fn choose_scheme(
        &self,
        _offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        // REALITY clients mimicking Chrome/Safari/Edge uTLS fingerprints do not
        // advertise ED25519 in ClientHello signature_algorithms, yet REALITY always
        // authenticates the server via an Ed25519 HMAC-signed temporary certificate.
        self.0.choose_scheme(&[rustls::SignatureScheme::ED25519])
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}

fn build_reality_ed25519_certified_key(
    sni: &str,
    auth_key: &[u8; 32],
) -> Result<Arc<CertifiedKey>> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| ZurvanError::Protocol(format!("Ed25519 keygen failed: {e}")))?;
    let params = rcgen::CertificateParams::new(vec![sni.to_owned()])
        .map_err(|e| ZurvanError::Protocol(format!("REALITY cert params failed: {e}")))?;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| ZurvanError::Protocol(format!("REALITY cert sign failed: {e}")))?;
    let mut cert_der = cert.der().to_vec();
    if cert_der.len() < 67
        || cert_der[cert_der.len() - 67..cert_der.len() - 64] != [0x03, 0x41, 0x00]
    {
        return Err(ZurvanError::Protocol(
            "unexpected Ed25519 X.509 DER signature layout".to_owned(),
        ));
    }
    let hmac_sig = hmac_sha512(auth_key, kp.public_key_raw())?;
    let sig_off = cert_der.len() - 64;
    cert_der[sig_off..].copy_from_slice(&hmac_sig);
    let key_der = PrivateKeyDer::Pkcs8(kp.serialize_der().into());
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| ZurvanError::Protocol(format!("Ed25519 signing key load failed: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert_der)],
        Arc::new(RealityEd25519SigningKey(signing_key)),
    )))
}

#[derive(Debug, Clone)]
pub struct RealityCheckReport {
    pub target: String,
    pub tls13_supported: bool,
    pub h2_supported: bool,
    pub kx_group: String,
    pub leaf_cert_bytes: usize,
    pub suitable: bool,
}

pub async fn check_reality_target(host: &str, port: u16) -> Result<RealityCheckReport> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "reality-check connect",
            duration: Duration::from_secs(10),
        })??;

    let client = TlsClient::new(TlsClientOptions {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..TlsClientOptions::default()
    })?;
    let tls = client.connect(tcp, host).await?;
    let conn = tls.0.get_ref().1;

    let tls13_supported = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let h2_supported = conn.alpn_protocol() == Some(b"h2".as_slice());
    let kx_group = conn
        .negotiated_key_exchange_group()
        .map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
    let leaf_cert_bytes = conn
        .peer_certificates()
        .and_then(|certs: &[CertificateDer<'_>]| certs.first())
        .map_or(0, |c| c.as_ref().len());

    let suitable = tls13_supported && h2_supported;
    Ok(RealityCheckReport {
        target: format!("{host}:{port}"),
        tls13_supported,
        h2_supported,
        kx_group,
        leaf_cert_bytes,
        suitable,
    })
}

struct RealityClientHelloFields {
    random: [u8; 32],
    session_id: [u8; 32],
    x25519_pub: [u8; 32],
}

fn extract_reality_client_hello_fields(record: &[u8]) -> Option<RealityClientHelloFields> {
    if record.len() < 9 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let body = &record[9..];

    if body.len() < 67 || body[34] != 32 {
        return None;
    }
    let mut random = [0_u8; 32];
    random.copy_from_slice(&body[2..34]);
    let mut session_id = [0_u8; 32];
    session_id.copy_from_slice(&body[35..67]);

    let mut pos = 67_usize;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    let mut x25519_pub: Option<[u8; 32]> = None;
    while pos + 4 <= ext_end {
        let ext_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_id == 0x0033 && data.len() >= 2 {
            let mut kp = 2_usize;
            while kp + 4 <= data.len() {
                let group = u16::from_be_bytes([data[kp], data[kp + 1]]);
                let klen = usize::from(u16::from_be_bytes([data[kp + 2], data[kp + 3]]));
                kp += 4;
                if kp + klen > data.len() {
                    break;
                }
                if group == 0x001D && klen == 32 {
                    let mut arr = [0_u8; 32];
                    arr.copy_from_slice(&data[kp..kp + 32]);
                    x25519_pub = Some(arr);
                    break;
                }
                kp += klen;
            }
        }
    }

    Some(RealityClientHelloFields {
        random,
        session_id,
        x25519_pub: x25519_pub?,
    })
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod reality_version_compat_tests {
    use super::*;

    #[test]
    fn accepts_modern_xray_client_version_in_session_id() {
        let server_priv = [0x07_u8; 32];
        let server_kp = X25519Keypair::from_secret_bytes(server_priv);
        let client_kp = X25519Keypair::generate();
        let short_id = [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0];
        let cfg = RealityServerConfig {
            dest: SocketAddr::from(([127, 0, 0, 1], 443)),
            server_names: vec!["www.cloudflare.com".to_owned()],
            private_key: SecretKey::new(server_priv),
            short_ids: vec![short_id],
            max_time_diff_secs: 60,
            handshake_timeout: Duration::from_secs(5),
        };
        let server = RealityServer::new(cfg);

        // Build minimal TLS 1.3 ClientHello record containing SNI + x25519 key_share + encrypted session_id
        let random = [0x42_u8; 32];
        let sni = b"www.cloudflare.com";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni.len()) as u16;
        sni_ext.extend_from_slice(&0x0000_u16.to_be_bytes());
        sni_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut ks_ext = Vec::new();
        let pub_bytes = client_kp.public_bytes();
        let ks_entry_len = (2 + 2 + 32) as u16;
        ks_ext.extend_from_slice(&0x0033_u16.to_be_bytes());
        ks_ext.extend_from_slice(&(ks_entry_len + 2).to_be_bytes());
        ks_ext.extend_from_slice(&ks_entry_len.to_be_bytes());
        ks_ext.extend_from_slice(&0x001D_u16.to_be_bytes());
        ks_ext.extend_from_slice(&32_u16.to_be_bytes());
        ks_ext.extend_from_slice(pub_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&sni_ext);
        exts.extend_from_slice(&ks_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&random);
        body.push(32); // session_id len
        body.extend_from_slice(&[0_u8; 32]); // placeholder for AAD
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.extend_from_slice(&[
            ((hs_len >> 16) & 0xFF) as u8,
            ((hs_len >> 8) & 0xFF) as u8,
            (hs_len & 0xFF) as u8,
        ]);
        hs.extend_from_slice(&body);

        let shared = client_kp.diffie_hellman(server_kp.public_bytes());
        let auth_key = derive_reality_auth_key(&shared, &random).expect("auth key");
        let payload = RealityAuthPayload {
            version: [25, 1, 30], // modern Xray client version (not 1.8.24)
            timestamp: unix_now_secs() as u32,
            short_id,
        };
        let sid = seal_session_id(&auth_key, &random, &payload, &hs).expect("seal");
        hs[39..71].copy_from_slice(&sid);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert!(
            server.try_authenticate_client_hello(&rec).is_some(),
            "REALITY server must accept valid AEAD session_id from modern client versions"
        );
    }
}
