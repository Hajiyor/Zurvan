use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::seq::SliceRandom;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_crypto::{AeadAlgorithm, AeadCipher, MlKem768Keypair, X25519Keypair, constant_time_eq};

use crate::core::pq_crypto_provider;
use crate::fingerprint::BrowserProfile;
use crate::reality::REALITY_PROTO_VERSION;

const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_RECORD_ALERT: u8 = 0x15;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APP_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_NEW_SESSION_TICKET: u8 = 0x04;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
const HS_FINISHED: u8 = 0x14;
const HS_KEY_UPDATE: u8 = 0x18;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;

const MAX_TLS_PLAINTEXT: usize = 16_384;

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[derive(Debug, Clone, Default)]
pub struct TlsDirectBypass {
    rx_direct: Arc<AtomicBool>,
    tx_direct: Arc<AtomicBool>,
}

impl TlsDirectBypass {
    pub fn enable_rx_direct(&self) {
        self.rx_direct.store(true, Ordering::Release);
    }

    pub fn enable_tx_direct(&self) {
        self.tx_direct.store(true, Ordering::Release);
    }

    pub fn is_rx_direct(&self) -> bool {
        self.rx_direct.load(Ordering::Acquire)
    }

    pub fn is_tx_direct(&self) -> bool {
        self.tx_direct.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone)]
pub struct UtlsClientOptions {
    pub alpn: Vec<Vec<u8>>,
}

impl Default for UtlsClientOptions {
    fn default() -> Self {
        Self {
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    }
}

#[derive(Debug, Clone)]
struct CachedTlsTicket {
    suite: Tls13Suite,
    ticket: Vec<u8>,
    psk: Vec<u8>,
    age_add: u32,
    received_at: Instant,
    lifetime: Duration,
}

type TicketCache = Arc<RwLock<HashMap<String, CachedTlsTicket>>>;

#[derive(Debug, Clone)]
pub struct UtlsClient {
    options: UtlsClientOptions,
    tickets: TicketCache,
    insecure: bool,
    fingerprint: BrowserProfile,
    custom_ca_pem: Option<Vec<u8>>,
}

impl UtlsClient {
    pub fn new(options: UtlsClientOptions) -> Self {
        Self {
            options,
            tickets: Arc::new(RwLock::new(HashMap::new())),
            insecure: false,
            fingerprint: BrowserProfile::ChromeLatest,
            custom_ca_pem: None,
        }
    }

    #[must_use]
    pub const fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    #[must_use]
    pub const fn with_fingerprint(mut self, fingerprint: BrowserProfile) -> Self {
        self.fingerprint = fingerprint;
        self
    }

    #[must_use]
    pub fn with_custom_ca_pem(mut self, ca_pem: Vec<u8>) -> Self {
        self.custom_ca_pem = Some(ca_pem);
        self
    }

    pub async fn connect_reality<S: ProxyStream>(
        &self,
        stream: S,
        server_name: &str,
        public_key: [u8; 32],
        short_id: [u8; 8],
    ) -> Result<UtlsClientStream<S>> {
        self.connect_inner(stream, server_name, Some((public_key, short_id)))
            .await
    }

    pub async fn connect<S: ProxyStream>(
        &self,
        stream: S,
        server_name: &str,
    ) -> Result<UtlsClientStream<S>> {
        self.connect_inner(stream, server_name, None).await
    }

    #[allow(clippy::too_many_lines)]
    async fn connect_inner<S: ProxyStream>(
        &self,
        mut stream: S,
        server_name: &str,
        reality: Option<([u8; 32], [u8; 8])>,
    ) -> Result<UtlsClientStream<S>> {
        let cached_ticket = if reality.is_some() {
            None
        } else {
            self.tickets
                .read()
                .ok()
                .and_then(|map| map.get(server_name).cloned())
                .filter(|t| t.received_at.elapsed() < t.lifetime)
        };

        let mlkem_kp = MlKem768Keypair::generate();
        let x25519_kp = X25519Keypair::generate();
        let mlkem_ek = mlkem_kp.encapsulation_key_bytes();
        let mut ch_hs = build_client_hello(
            self.fingerprint,
            server_name,
            &self.options.alpn,
            &mlkem_ek,
            x25519_kp.public_bytes(),
            cached_ticket.as_ref(),
        )?;

        let reality_auth_key: Option<[u8; 32]> = if let Some((pbk, sid)) = reality {
            if ch_hs.len() < 71 || ch_hs[38] != 32 {
                return Err(ZurvanError::Protocol(
                    "invalid ClientHello layout for REALITY".to_owned(),
                ));
            }
            ch_hs[39..71].fill(0);
            let shared = x25519_kp.diffie_hellman(&pbk);
            let hk = Hkdf::<Sha256>::new(Some(&ch_hs[6..26]), shared.as_bytes());
            let mut auth_key = [0_u8; 32];
            hk.expand(b"REALITY", &mut auth_key)
                .map_err(|_| ZurvanError::Protocol("REALITY HKDF expand failed".to_owned()))?;
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()) as u32;
            let mut sealed = Vec::with_capacity(32);
            sealed.extend_from_slice(&[
                REALITY_PROTO_VERSION[0],
                REALITY_PROTO_VERSION[1],
                REALITY_PROTO_VERSION[2],
                0x00,
            ]);
            sealed.extend_from_slice(&now_secs.to_be_bytes());
            sealed.extend_from_slice(&sid);
            let mut nonce = [0_u8; 12];
            nonce.copy_from_slice(&ch_hs[26..38]);
            let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &auth_key)?;
            cipher.encrypt_in_place(&nonce, &ch_hs, &mut sealed)?;
            if sealed.len() != 32 {
                return Err(ZurvanError::Protocol(
                    "unexpected REALITY SessionId ciphertext length".to_owned(),
                ));
            }
            ch_hs[39..71].copy_from_slice(&sealed);
            Some(auth_key)
        } else {
            None
        };

        let ch_len = u16::try_from(ch_hs.len())
            .map_err(|_| ZurvanError::Protocol("uTLS ClientHello exceeds 64 KiB".to_owned()))?;
        let mut ch_rec = Vec::with_capacity(5 + ch_hs.len());
        ch_rec.push(TLS_RECORD_HANDSHAKE);
        ch_rec.push(0x03);
        ch_rec.push(0x01);
        ch_rec.extend_from_slice(&ch_len.to_be_bytes());
        ch_rec.extend_from_slice(&ch_hs);

        stream.write_all(&ch_rec).await?;
        stream.flush().await?;
        tracing::debug!(
            len = ch_rec.len(),
            reality = reality.is_some(),
            "uTLS ClientHello sent"
        );

        let sh_hs = read_plain_handshake_msg(&mut stream, HS_SERVER_HELLO).await?;
        let sh = parse_server_hello(&sh_hs)?;
        tracing::debug!(
            suite = format_args!("{:#06x}", sh.cipher_suite),
            group = format_args!("{:#06x}", sh.key_share_group),
            "uTLS ServerHello received"
        );

        let suite = Tls13Suite::from_id(sh.cipher_suite)?;
        let shared_secret = match sh.key_share_group {
            GROUP_X25519_MLKEM768 => {
                if sh.key_share_data.len() != 1088 + 32 {
                    return Err(ZurvanError::Protocol(format!(
                        "invalid X25519MLKEM768 server key_share length: {}",
                        sh.key_share_data.len()
                    )));
                }
                let pq_ss = mlkem_kp.decapsulate(&sh.key_share_data[..1088])?;
                let mut peer_x = [0_u8; 32];
                peer_x.copy_from_slice(&sh.key_share_data[1088..1120]);
                let x_ss = x25519_kp.diffie_hellman(&peer_x);
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(pq_ss.as_bytes());
                combined.extend_from_slice(x_ss.as_bytes());
                combined
            }
            GROUP_X25519 => {
                if sh.key_share_data.len() != 32 {
                    return Err(ZurvanError::Protocol(format!(
                        "invalid X25519 server key_share length: {}",
                        sh.key_share_data.len()
                    )));
                }
                let mut peer_x = [0_u8; 32];
                peer_x.copy_from_slice(&sh.key_share_data);
                x25519_kp.diffie_hellman(&peer_x).as_bytes().to_vec()
            }
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported TLS 1.3 server key_share group: {other:#06x}"
                )));
            }
        };

        let mut transcript = TranscriptHash::new(suite);
        transcript.update(&ch_hs);
        transcript.update(&sh_hs);
        let ch_sh_hash = transcript.current_hash();

        let zeros = vec![0_u8; suite.hash_len()];
        let (early_secret, resumed) = match (sh.psk_selected, cached_ticket.as_ref()) {
            (Some(0), Some(t)) if t.suite == suite => (suite.hkdf_extract(&zeros, &t.psk), true),
            _ => (suite.hkdf_extract(&zeros, &zeros), false),
        };
        let derived_early = suite.derive_secret(&early_secret, b"derived", &suite.empty_hash())?;
        let handshake_secret = suite.hkdf_extract(&derived_early, &shared_secret);

        let client_hs_secret =
            suite.derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash)?;
        let server_hs_secret =
            suite.derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash)?;

        let mut srv_hs_rec = Tls13RecordCipher::from_traffic_secret(suite, &server_hs_secret)?;
        let mut cli_hs_rec = Tls13RecordCipher::from_traffic_secret(suite, &client_hs_secret)?;

        let mut hs_buf = BytesMut::new();
        let mut negotiated_alpn: Option<Vec<u8>> = None;
        let mut got_server_finished = false;
        let mut reality_cert_verified = reality_auth_key.is_none();
        let mut server_certs: Vec<CertificateDer<'static>> = Vec::new();
        let mut cert_verified = resumed;
        let mut cert_verify_ok = resumed;
        let provider = pq_crypto_provider();

        while !got_server_finished {
            const MAX_HS_BUF_BYTES: usize = 256 * 1024;
            while let Some((msg_type, raw_msg)) = pop_handshake_message(&mut hs_buf) {
                match msg_type {
                    HS_ENCRYPTED_EXTENSIONS => {
                        if let Some(alpn) = parse_encrypted_extensions_alpn(&raw_msg[4..]) {
                            negotiated_alpn = Some(alpn);
                        }
                        transcript.update(&raw_msg);
                    }
                    HS_CERTIFICATE => {
                        let body = &raw_msg[4..];
                        server_certs = parse_tls13_certificate_msg(body)?;
                        if let Some(auth_key) = &reality_auth_key {
                            reality_cert_verified = verify_reality_certificate_msg(body, auth_key);
                            cert_verified = true;
                        } else if self.insecure {
                            cert_verified = !server_certs.is_empty();
                        } else {
                            verify_server_cert_chain(
                                &server_certs,
                                server_name,
                                self.custom_ca_pem.as_deref(),
                                &provider,
                            )?;
                            cert_verified = true;
                        }
                        transcript.update(&raw_msg);
                    }
                    HS_CERTIFICATE_VERIFY => {
                        let leaf = server_certs.first().ok_or_else(|| {
                            ZurvanError::Protocol(
                                "TLS 1.3 CertificateVerify received before Certificate".to_owned(),
                            )
                        })?;
                        let hash_before_cv = transcript.current_hash();
                        verify_tls13_certificate_verify(
                            &raw_msg[4..],
                            leaf,
                            &hash_before_cv,
                            &provider,
                        )?;
                        cert_verify_ok = true;
                        transcript.update(&raw_msg);
                    }
                    HS_FINISHED => {
                        let verify_data = &raw_msg[4..];
                        let expected =
                            suite.finished_mac(&server_hs_secret, &transcript.current_hash())?;
                        if !constant_time_eq(verify_data, &expected) {
                            return Err(ZurvanError::Protocol(
                                "uTLS server Finished MAC verification failed".to_owned(),
                            ));
                        }
                        if !reality_cert_verified {
                            return Err(ZurvanError::Protocol(
                                "REALITY server certificate HMAC verification failed (server fell back or invalid pbk/sid)"
                                    .to_owned(),
                            ));
                        }
                        if !cert_verified {
                            return Err(ZurvanError::Protocol(
                                "uTLS server missing Certificate message".to_owned(),
                            ));
                        }
                        if !cert_verify_ok {
                            return Err(ZurvanError::Protocol(
                                "uTLS server missing CertificateVerify message".to_owned(),
                            ));
                        }
                        transcript.update(&raw_msg);
                        got_server_finished = true;
                        break;
                    }
                    _ => {
                        transcript.update(&raw_msg);
                    }
                }
            }
            if !got_server_finished {
                let (ctype, plain) = read_encrypted_record(&mut stream, &mut srv_hs_rec).await?;
                match ctype {
                    TLS_RECORD_HANDSHAKE => {
                        if hs_buf.len().saturating_add(plain.len()) > MAX_HS_BUF_BYTES {
                            return Err(ZurvanError::Protocol(
                                "TLS handshake buffer exceeds limit".into(),
                            ));
                        }
                        hs_buf.extend_from_slice(&plain);
                    }
                    TLS_RECORD_ALERT => {
                        let desc = plain.get(1).copied().unwrap_or(0);
                        return Err(ZurvanError::Protocol(format!(
                            "uTLS server sent alert during handshake (desc={desc})"
                        )));
                    }
                    _ => {}
                }
            }
        }

        let srv_fin_hash = transcript.current_hash();
        let derived_hs = suite.derive_secret(&handshake_secret, b"derived", &suite.empty_hash())?;
        let master_secret = suite.hkdf_extract(&derived_hs, &zeros);
        let client_app_secret =
            suite.derive_secret(&master_secret, b"c ap traffic", &srv_fin_hash)?;
        let server_app_secret =
            suite.derive_secret(&master_secret, b"s ap traffic", &srv_fin_hash)?;

        let cli_verify = suite.finished_mac(&client_hs_secret, &srv_fin_hash)?;
        let mut cli_fin_hs = Vec::with_capacity(4 + cli_verify.len());
        cli_fin_hs.push(HS_FINISHED);
        cli_fin_hs.push(0);
        cli_fin_hs.push((cli_verify.len() >> 8) as u8);
        cli_fin_hs.push(cli_verify.len() as u8);
        cli_fin_hs.extend_from_slice(&cli_verify);

        transcript.update(&cli_fin_hs);
        let cli_fin_hash = transcript.current_hash();
        let resumption_master_secret =
            suite.derive_secret(&master_secret, b"res master", &cli_fin_hash)?;

        let cli_fin_rec = cli_hs_rec.encrypt_record(TLS_RECORD_HANDSHAKE, &cli_fin_hs)?;
        let mut flight2 = Vec::with_capacity(6 + cli_fin_rec.len());
        flight2.extend_from_slice(&[TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight2.extend_from_slice(&cli_fin_rec);
        stream.write_all(&flight2).await?;
        stream.flush().await?;

        let read_cipher = Tls13RecordCipher::from_traffic_secret(suite, &server_app_secret)?;
        let write_cipher = Tls13RecordCipher::from_traffic_secret(suite, &client_app_secret)?;

        Ok(UtlsClientStream {
            inner: stream,
            read_cipher,
            write_cipher,
            server_app_secret,
            client_app_secret,
            suite,
            resumption_master_secret,
            server_name: server_name.to_owned(),
            tickets: Arc::clone(&self.tickets),
            negotiated_alpn,
            negotiated_group: sh.key_share_group,
            resumed,
            read_phase: RecordReadPhase::Header {
                hdr: [0_u8; 5],
                pos: 0,
            },
            post_hs_buf: BytesMut::new(),
            plain_read_buf: BytesMut::new(),
            control_write_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_plain: 0,
            direct_bypass: TlsDirectBypass::default(),
        })
    }
}

#[derive(Debug)]
enum RecordReadPhase {
    Header {
        hdr: [u8; 5],
        pos: usize,
    },
    Body {
        hdr: [u8; 5],
        buf: Vec<u8>,
        pos: usize,
    },
}

#[derive(Debug)]
pub struct UtlsClientStream<S> {
    inner: S,
    read_cipher: Tls13RecordCipher,
    write_cipher: Tls13RecordCipher,
    server_app_secret: Vec<u8>,
    client_app_secret: Vec<u8>,
    suite: Tls13Suite,
    resumption_master_secret: Vec<u8>,
    server_name: String,
    tickets: TicketCache,
    negotiated_alpn: Option<Vec<u8>>,
    negotiated_group: u16,
    resumed: bool,
    read_phase: RecordReadPhase,
    post_hs_buf: BytesMut,
    plain_read_buf: BytesMut,
    control_write_buf: BytesMut,
    wire_write_buf: BytesMut,
    pending_write_plain: usize,
    direct_bypass: TlsDirectBypass,
}

impl<S> UtlsClientStream<S> {
    pub fn direct_bypass(&self) -> TlsDirectBypass {
        self.direct_bypass.clone()
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub const fn negotiated_group(&self) -> u16 {
        self.negotiated_group
    }

    pub const fn is_resumed(&self) -> bool {
        self.resumed
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UtlsClientStream<S> {
    #[allow(clippy::too_many_lines)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain_read_buf.is_empty() {
                let take = this.plain_read_buf.len().min(buf.remaining());
                let chunk = this.plain_read_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.direct_bypass.is_rx_direct() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            match &mut this.read_phase {
                RecordReadPhase::Header { hdr, pos } => {
                    let mut tmp = ReadBuf::new(&mut hdr[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == 5 {
                                let h = *hdr;
                                let rec_len = usize::from(u16::from_be_bytes([h[3], h[4]]));
                                if rec_len == 0 || rec_len > MAX_TLS_PLAINTEXT + 256 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("invalid TLS 1.3 record length: {rec_len}"),
                                    )));
                                }
                                this.read_phase = RecordReadPhase::Body {
                                    hdr: h,
                                    buf: vec![0_u8; rec_len],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                RecordReadPhase::Body {
                    hdr,
                    buf: body_buf,
                    pos,
                } => {
                    let mut tmp = ReadBuf::new(&mut body_buf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated TLS 1.3 record body",
                                )));
                            }
                            *pos += n;
                            if *pos == body_buf.len() {
                                let h = *hdr;
                                let body = std::mem::take(body_buf);
                                this.read_phase = RecordReadPhase::Header {
                                    hdr: [0_u8; 5],
                                    pos: 0,
                                };
                                match h[0] {
                                    TLS_RECORD_CHANGE_CIPHER_SPEC => {}
                                    TLS_RECORD_ALERT => {
                                        if body.get(1).copied() == Some(0) {
                                            return Poll::Ready(Ok(()));
                                        }
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::ConnectionReset,
                                            format!("plain TLS alert: {body:?}"),
                                        )));
                                    }
                                    TLS_RECORD_APP_DATA => {
                                        let (ctype, plain) =
                                            match this.read_cipher.decrypt_record(h, &body) {
                                                Ok(v) => v,
                                                Err(e) => {
                                                    return Poll::Ready(Err(io::Error::new(
                                                        io::ErrorKind::InvalidData,
                                                        e.to_string(),
                                                    )));
                                                }
                                            };
                                        match ctype {
                                            TLS_RECORD_APP_DATA => {
                                                this.plain_read_buf.extend_from_slice(&plain);
                                            }
                                            TLS_RECORD_HANDSHAKE => {
                                                this.post_hs_buf.extend_from_slice(&plain);
                                                while let Some((mtype, raw)) =
                                                    pop_handshake_message(&mut this.post_hs_buf)
                                                {
                                                    match mtype {
                                                        HS_NEW_SESSION_TICKET => {
                                                            if let Some(cached) =
                                                                parse_new_session_ticket(
                                                                    &raw[4..],
                                                                    this.suite,
                                                                    &this.resumption_master_secret,
                                                                )
                                                                && let Ok(mut map) =
                                                                    this.tickets.write()
                                                            {
                                                                map.insert(
                                                                    this.server_name.clone(),
                                                                    cached,
                                                                );
                                                            }
                                                        }
                                                        HS_KEY_UPDATE => {
                                                            let body = &raw[4..];
                                                            if body.len() != 1
                                                                || (body[0] != 0 && body[0] != 1)
                                                            {
                                                                return Poll::Ready(Err(
                                                                    io::Error::new(
                                                                        io::ErrorKind::InvalidData,
                                                                        "invalid TLS 1.3 KeyUpdate payload",
                                                                    ),
                                                                ));
                                                            }
                                                            let update_requested = body[0] == 1;
                                                            let next_rx = match this
                                                                .suite
                                                                .derive_secret(
                                                                    &this.server_app_secret,
                                                                    b"traffic upd",
                                                                    &[],
                                                                )
                                                                .and_then(|s| {
                                                                    Tls13RecordCipher::from_traffic_secret(
                                                                        this.suite, &s,
                                                                    )
                                                                    .map(|c| (s, c))
                                                                }) {
                                                                Ok(pair) => pair,
                                                                Err(e) => {
                                                                    return Poll::Ready(Err(
                                                                        io::Error::other(
                                                                            e.to_string(),
                                                                        ),
                                                                    ));
                                                                }
                                                            };
                                                            this.server_app_secret = next_rx.0;
                                                            this.read_cipher = next_rx.1;
                                                            if update_requested {
                                                                let resp_msg =
                                                                    [HS_KEY_UPDATE, 0, 0, 1, 0];
                                                                let rec = match this
                                                                    .write_cipher
                                                                    .encrypt_record(
                                                                        TLS_RECORD_HANDSHAKE,
                                                                        &resp_msg,
                                                                    ) {
                                                                    Ok(r) => r,
                                                                    Err(e) => {
                                                                        return Poll::Ready(Err(
                                                                            io::Error::other(
                                                                                e.to_string(),
                                                                            ),
                                                                        ));
                                                                    }
                                                                };
                                                                this.control_write_buf
                                                                    .extend_from_slice(&rec);
                                                                let next_tx = match this
                                                                    .suite
                                                                    .derive_secret(
                                                                        &this.client_app_secret,
                                                                        b"traffic upd",
                                                                        &[],
                                                                    )
                                                                    .and_then(|s| {
                                                                        Tls13RecordCipher::from_traffic_secret(
                                                                            this.suite, &s,
                                                                        )
                                                                        .map(|c| (s, c))
                                                                    }) {
                                                                    Ok(pair) => pair,
                                                                    Err(e) => {
                                                                        return Poll::Ready(Err(
                                                                            io::Error::other(
                                                                                e.to_string(),
                                                                            ),
                                                                        ));
                                                                    }
                                                                };
                                                                this.client_app_secret = next_tx.0;
                                                                this.write_cipher = next_tx.1;
                                                            }
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            TLS_RECORD_ALERT => {
                                                if plain.get(1).copied() == Some(0) {
                                                    return Poll::Ready(Ok(()));
                                                }
                                                return Poll::Ready(Err(io::Error::new(
                                                    io::ErrorKind::ConnectionReset,
                                                    format!(
                                                        "TLS 1.3 alert (desc={:?})",
                                                        plain.get(1)
                                                    ),
                                                )));
                                            }
                                            _ => {}
                                        }
                                    }
                                    other => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!("unexpected TLS record type: {other:#x}"),
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UtlsClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wire_write_buf.is_empty() {
            while !this.control_write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.control_write_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero on UtlsClientStream control record",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        let _ = this.control_write_buf.split_to(n);
                    }
                }
            }
        }
        if this.wire_write_buf.is_empty() {
            if this.direct_bypass.is_tx_direct() {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(MAX_TLS_PLAINTEXT);
            let rec = match this
                .write_cipher
                .encrypt_record(TLS_RECORD_APP_DATA, &buf[..take])
            {
                Ok(r) => r,
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            };
            this.wire_write_buf.extend_from_slice(&rec);
            this.pending_write_plain = take;
        }

        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on UtlsClientStream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.wire_write_buf.split_to(n);
                }
            }
        }

        let written = this.pending_write_plain;
        this.pending_write_plain = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing UtlsClientStream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.wire_write_buf.split_to(n);
                }
            }
        }
        while !this.control_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.control_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing UtlsClientStream control record",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.control_write_buf.split_to(n);
                }
            }
        }
        this.pending_write_plain = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for UtlsClientStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.direct_bypass.is_rx_direct()
            && self.direct_bypass.is_tx_direct()
            && self.plain_read_buf.is_empty()
            && self.wire_write_buf.is_empty()
        {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_client_hello(
    fingerprint: BrowserProfile,
    server_name: &str,
    alpn: &[Vec<u8>],
    mlkem_ek: &[u8],
    x25519_pub: &[u8; 32],
    ticket: Option<&CachedTlsTicket>,
) -> Result<Vec<u8>> {
    let spec = fingerprint.spec();
    let mut rng = rand::rngs::OsRng;
    let mut rand_idx = [0_u8; 6];
    rng.fill_bytes(&mut rand_idx);

    let grease_cs = GREASE_TABLE[(rand_idx[0] & 0x0f) as usize];
    let grease_ext1 = GREASE_TABLE[(rand_idx[1] & 0x0f) as usize];
    let mut grease_ext2 = GREASE_TABLE[(rand_idx[2] & 0x0f) as usize];
    if grease_ext2 == grease_ext1 {
        grease_ext2 = GREASE_TABLE[((rand_idx[2] + 1) & 0x0f) as usize];
    }
    let grease_grp = GREASE_TABLE[(rand_idx[3] & 0x0f) as usize];
    let grease_ver = GREASE_TABLE[(rand_idx[4] & 0x0f) as usize];

    let mut client_random = [0_u8; 32];
    let mut session_id = [0_u8; 32];
    rng.fill_bytes(&mut client_random);
    rng.fill_bytes(&mut session_id);

    let mut body = Vec::with_capacity(2048);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&client_random);
    body.push(32);
    body.extend_from_slice(&session_id);

    let mut ciphers = Vec::with_capacity(spec.cipher_suites.len() + 1);
    if spec.grease {
        ciphers.push(grease_cs);
    }
    for &cs in &spec.cipher_suites {
        ciphers.push(cs);
    }
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);

    let mut middle_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(16);

    if !server_name.is_empty() {
        let name_bytes = server_name.as_bytes();
        let mut d = Vec::with_capacity(5 + name_bytes.len());
        d.extend_from_slice(&((name_bytes.len() + 3) as u16).to_be_bytes());
        d.push(0x00);
        d.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        d.extend_from_slice(name_bytes);
        middle_exts.push((0x0000, d));
    }

    middle_exts.push((0x0017, Vec::new()));

    middle_exts.push((0xff01, vec![0x00]));

    {
        let mut groups = Vec::with_capacity(spec.supported_groups.len() + 2);
        if spec.grease {
            groups.push(grease_grp);
        }
        if !mlkem_ek.is_empty() {
            groups.push(GROUP_X25519_MLKEM768);
        }
        if !spec.supported_groups.contains(&GROUP_X25519) {
            groups.push(GROUP_X25519);
        }
        for &g in &spec.supported_groups {
            if g != GROUP_X25519_MLKEM768 && !groups.contains(&g) {
                groups.push(g);
            }
        }
        let mut d = Vec::with_capacity(2 + groups.len() * 2);
        d.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            d.extend_from_slice(&g.to_be_bytes());
        }
        middle_exts.push((0x000a, d));
    }

    middle_exts.push((0x000b, vec![0x01, 0x00]));

    middle_exts.push((0x0023, Vec::new()));

    if !alpn.is_empty() {
        let mut list = Vec::new();
        for proto in alpn {
            if !proto.is_empty() && proto.len() <= 255 {
                list.push(proto.len() as u8);
                list.extend_from_slice(proto);
            }
        }
        if !list.is_empty() {
            let mut d = Vec::with_capacity(2 + list.len());
            d.extend_from_slice(&(list.len() as u16).to_be_bytes());
            d.extend_from_slice(&list);
            middle_exts.push((0x0010, d));
        }
    }

    middle_exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    {
        let mut sigs = spec.signature_algorithms.clone();
        if !sigs.contains(&0x0807) {
            sigs.push(0x0807);
        }
        let mut d = Vec::with_capacity(2 + sigs.len() * 2);
        d.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for s in sigs {
            d.extend_from_slice(&s.to_be_bytes());
        }
        middle_exts.push((0x000d, d));
    }

    middle_exts.push((0x0012, Vec::new()));

    {
        let mut ks = Vec::with_capacity(1280);
        if spec.grease {
            ks.extend_from_slice(&grease_grp.to_be_bytes());
            ks.extend_from_slice(&1_u16.to_be_bytes());
            ks.push(0x00);
        }

        if !mlkem_ek.is_empty() {
            ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
            ks.extend_from_slice(&((mlkem_ek.len() + 32) as u16).to_be_bytes());
            ks.extend_from_slice(mlkem_ek);
            ks.extend_from_slice(x25519_pub);
        }

        ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        ks.extend_from_slice(&32_u16.to_be_bytes());
        ks.extend_from_slice(x25519_pub);

        let mut d = Vec::with_capacity(2 + ks.len());
        d.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        d.extend_from_slice(&ks);
        middle_exts.push((0x0033, d));
    }

    middle_exts.push((0x002d, vec![0x01, 0x01]));

    {
        let mut d = Vec::with_capacity(7);
        if spec.grease {
            d.push(6);
            d.extend_from_slice(&grease_ver.to_be_bytes());
        } else {
            d.push(4);
        }
        d.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
        middle_exts.push((0x002b, d));
    }

    if !spec.cert_compression.is_empty() {
        let mut d = Vec::with_capacity(1 + spec.cert_compression.len() * 2);
        d.push((spec.cert_compression.len() * 2) as u8);
        for &alg in &spec.cert_compression {
            d.extend_from_slice(&alg.to_be_bytes());
        }
        middle_exts.push((0x001b, d));
    }

    if !mlkem_ek.is_empty() {
        let mut ech = vec![0_u8; 186];
        ech[0] = 0x00;
        ech[1] = 0x00;
        ech[2] = 0x01;
        ech[3] = 0x00;
        ech[4] = 0x01;
        ech[5] = rand_idx[5];
        ech[6] = 0x00;
        ech[7] = 0x20;
        rng.fill_bytes(&mut ech[8..40]);
        ech[40] = 0x00;
        ech[41] = 0x90;
        rng.fill_bytes(&mut ech[42..186]);
        middle_exts.push((0xfe0d, ech));
    }

    if let Some(alps_proto) = spec.alps_alpn {
        let mut d = Vec::with_capacity(3 + alps_proto.len());
        d.extend_from_slice(&((1 + alps_proto.len()) as u16).to_be_bytes());
        d.push(alps_proto.len() as u8);
        d.extend_from_slice(alps_proto.as_bytes());
        middle_exts.push((0x44cd, d));
    }

    if spec.permute_extensions {
        middle_exts.shuffle(&mut rng);
    }

    let mut exts_wire = Vec::with_capacity(1800);

    if spec.grease {
        write_ext(&mut exts_wire, grease_ext1, &[]);
    }
    for (et, ed) in &middle_exts {
        write_ext(&mut exts_wire, *et, ed);
    }

    if spec.grease {
        write_ext(&mut exts_wire, grease_ext2, &[0x00]);
    }

    let binder_info = if let Some(t) = ticket {
        let hlen = t.suite.hash_len();
        let elapsed_ms = u32::try_from(t.received_at.elapsed().as_millis()).unwrap_or(u32::MAX);
        let obf_age = elapsed_ms.wrapping_add(t.age_add);

        let mut psk_ext = Vec::with_capacity(2 + 2 + t.ticket.len() + 4 + 2 + 1 + hlen);
        let id_list_len = (2 + t.ticket.len() + 4) as u16;
        psk_ext.extend_from_slice(&id_list_len.to_be_bytes());
        psk_ext.extend_from_slice(&(t.ticket.len() as u16).to_be_bytes());
        psk_ext.extend_from_slice(&t.ticket);
        psk_ext.extend_from_slice(&obf_age.to_be_bytes());
        let binders_total = 2 + 1 + hlen;
        psk_ext.extend_from_slice(&((1 + hlen) as u16).to_be_bytes());
        psk_ext.push(hlen as u8);
        psk_ext.resize(psk_ext.len() + hlen, 0);
        write_ext(&mut exts_wire, 0x0029, &psk_ext);
        Some((t, binders_total, hlen))
    } else {
        None
    };

    body.extend_from_slice(&(exts_wire.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts_wire);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);

    if let Some((t, binders_total, hlen)) = binder_info {
        let zeros = vec![0_u8; hlen];
        let early_secret = t.suite.hkdf_extract(&zeros, &t.psk);
        let binder_key =
            t.suite
                .derive_secret(&early_secret, b"res binder", &t.suite.empty_hash())?;
        let mut tr = TranscriptHash::new(t.suite);
        tr.update(&hs[..hs.len() - binders_total]);
        let binder = t.suite.finished_mac(&binder_key, &tr.current_hash())?;
        let start = hs.len() - hlen;
        hs[start..].copy_from_slice(&binder);
    }

    Ok(hs)
}

fn write_ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

struct ParsedServerHello {
    cipher_suite: u16,
    key_share_group: u16,
    key_share_data: Vec<u8>,
    psk_selected: Option<u16>,
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn parse_server_hello(hs: &[u8]) -> Result<ParsedServerHello> {
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != HS_SERVER_HELLO {
        return Err(ZurvanError::Protocol(
            "invalid TLS 1.3 ServerHello header".to_owned(),
        ));
    }
    let mut pos = 4;
    pos += 2;
    let random = &hs[pos..pos + 32];
    pos += 32;
    if random == HRR_RANDOM {
        return Err(ZurvanError::Protocol(
            "server sent TLS 1.3 HelloRetryRequest (unsupported by uTLS client)".to_owned(),
        ));
    }
    let sid_len = usize::from(hs[pos]);
    pos += 1 + sid_len;
    if pos + 5 > hs.len() {
        return Err(ZurvanError::Protocol(
            "truncated TLS 1.3 ServerHello".to_owned(),
        ));
    }
    let cipher_suite = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    pos += 2;
    pos += 1;
    let ext_len = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_len).min(hs.len());

    let mut tls13 = false;
    let mut key_share_group = 0_u16;
    let mut key_share_data = Vec::new();
    let mut psk_selected = None;

    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let el = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
        pos += 4;
        if pos + el > ext_end {
            break;
        }
        let eb = &hs[pos..pos + el];
        pos += el;
        match et {
            0x002b if eb == [0x03, 0x04] => tls13 = true,
            0x0029 if eb.len() >= 2 => {
                psk_selected = Some(u16::from_be_bytes([eb[0], eb[1]]));
            }
            0x0033 if eb.len() >= 4 => {
                key_share_group = u16::from_be_bytes([eb[0], eb[1]]);
                let klen = usize::from(u16::from_be_bytes([eb[2], eb[3]]));
                if eb.len() >= 4 + klen {
                    key_share_data = eb[4..4 + klen].to_vec();
                }
            }
            _ => {}
        }
    }

    if !tls13 || key_share_data.is_empty() {
        return Err(ZurvanError::Protocol(
            "server did not negotiate TLS 1.3 with key_share".to_owned(),
        ));
    }

    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group,
        key_share_data,
        psk_selected,
    })
}

fn parse_new_session_ticket(
    body: &[u8],
    suite: Tls13Suite,
    resumption_master_secret: &[u8],
) -> Option<CachedTlsTicket> {
    if body.len() < 4 + 4 + 1 {
        return None;
    }
    let lifetime_secs = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let age_add = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let nonce_len = usize::from(body[8]);
    let mut pos = 9;
    if pos + nonce_len + 2 > body.len() || lifetime_secs == 0 {
        return None;
    }
    let ticket_nonce = &body[pos..pos + nonce_len];
    pos += nonce_len;
    let ticket_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if ticket_len == 0 || pos + ticket_len > body.len() {
        return None;
    }
    let ticket = body[pos..pos + ticket_len].to_vec();
    let psk = suite
        .hkdf_expand_label(
            resumption_master_secret,
            b"resumption",
            ticket_nonce,
            suite.hash_len(),
        )
        .ok()?;
    Some(CachedTlsTicket {
        suite,
        ticket,
        psk,
        age_add,
        received_at: Instant::now(),
        lifetime: Duration::from_secs(u64::from(lifetime_secs).min(604_800)),
    })
}

fn parse_encrypted_extensions_alpn(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 2 {
        return None;
    }
    let ext_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut pos = 2;
    let end = (pos + ext_len).min(body.len());
    while pos + 4 <= end {
        let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let el = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + el > end {
            break;
        }
        let eb = &body[pos..pos + el];
        pos += el;
        if et == 0x0010 && eb.len() >= 3 {
            let plen = usize::from(eb[2]);
            if eb.len() >= 3 + plen {
                return Some(eb[3..3 + plen].to_vec());
            }
        }
    }
    None
}

async fn read_plain_handshake_msg<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_type: u8,
) -> Result<Vec<u8>> {
    const MAX_HS_ACC: usize = 256 * 1024;
    const MAX_CCS: usize = 4;
    let mut acc = BytesMut::new();
    let mut ccs_count = 0_usize;
    loop {
        if let Some((mtype, msg)) = pop_handshake_message(&mut acc) {
            if mtype != expected_type {
                return Err(ZurvanError::Protocol(format!(
                    "expected TLS handshake type {expected_type:#x}, got {mtype:#x}"
                )));
            }
            return Ok(msg);
        }
        let mut hdr = [0_u8; 5];
        stream.read_exact(&mut hdr).await?;
        let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rlen > MAX_TLS_PLAINTEXT + 256 {
            return Err(ZurvanError::Protocol("oversized plain TLS record".into()));
        }
        let mut body = vec![0_u8; rlen];
        stream.read_exact(&mut body).await?;
        match hdr[0] {
            TLS_RECORD_HANDSHAKE => {
                if acc.len().saturating_add(body.len()) > MAX_HS_ACC {
                    return Err(ZurvanError::Protocol(
                        "TLS handshake message too large".into(),
                    ));
                }
                acc.extend_from_slice(&body);
            }
            TLS_RECORD_CHANGE_CIPHER_SPEC => {
                ccs_count += 1;
                if ccs_count > MAX_CCS {
                    return Err(ZurvanError::Protocol(
                        "too many ChangeCipherSpec records".into(),
                    ));
                }
            }
            TLS_RECORD_ALERT => {
                return Err(ZurvanError::Protocol(format!(
                    "TLS server alert before ServerHello: {body:?}"
                )));
            }
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unexpected plain TLS record type {other:#x}"
                )));
            }
        }
    }
}

async fn read_encrypted_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    cipher: &mut Tls13RecordCipher,
) -> Result<(u8, Vec<u8>)> {
    const MAX_CCS: usize = 4;
    let mut ccs_count = 0_usize;
    loop {
        let mut hdr = [0_u8; 5];
        stream.read_exact(&mut hdr).await?;
        let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rlen > MAX_TLS_PLAINTEXT + 256 {
            return Err(ZurvanError::Protocol(
                "oversized encrypted TLS record".into(),
            ));
        }
        let mut body = vec![0_u8; rlen];
        stream.read_exact(&mut body).await?;
        match hdr[0] {
            TLS_RECORD_CHANGE_CIPHER_SPEC => {
                ccs_count += 1;
                if ccs_count > MAX_CCS {
                    return Err(ZurvanError::Protocol(
                        "too many ChangeCipherSpec records".into(),
                    ));
                }
            }
            TLS_RECORD_APP_DATA => return cipher.decrypt_record(hdr, &body),
            TLS_RECORD_ALERT => return Ok((TLS_RECORD_ALERT, body)),
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unexpected TLS record type during encrypted handshake: {other:#x}"
                )));
            }
        }
    }
}

fn pop_handshake_message(buf: &mut BytesMut) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 4 {
        return None;
    }
    let mtype = buf[0];
    let mlen = ((usize::from(buf[1])) << 16) | ((usize::from(buf[2])) << 8) | usize::from(buf[3]);
    if buf.len() < 4 + mlen {
        return None;
    }
    let raw = buf.split_to(4 + mlen).to_vec();
    Some((mtype, raw))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_id(id: u16) -> Result<Self> {
        match id {
            CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported TLS 1.3 cipher suite: {other:#06x}"
            ))),
        }
    }

    const fn aead_alg(self) -> AeadAlgorithm {
        match self {
            Self::Aes128GcmSha256 => AeadAlgorithm::Aes128Gcm,
            Self::Aes256GcmSha384 => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    const fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => Sha384::digest([]).to_vec(),
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => Sha256::digest([]).to_vec(),
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }

    fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>> {
        let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut out = vec![0_u8; len];
        match self {
            Self::Aes256GcmSha384 => {
                let hk = Hkdf::<Sha384>::from_prk(secret)
                    .map_err(|_| ZurvanError::Protocol("invalid TLS 1.3 SHA-384 PRK".to_owned()))?;
                hk.expand(&info, &mut out)
                    .map_err(|_| ZurvanError::Protocol("TLS 1.3 SHA-384 HKDF expand".to_owned()))?;
            }
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let hk = Hkdf::<Sha256>::from_prk(secret)
                    .map_err(|_| ZurvanError::Protocol("invalid TLS 1.3 SHA-256 PRK".to_owned()))?;
                hk.expand(&info, &mut out)
                    .map_err(|_| ZurvanError::Protocol("TLS 1.3 SHA-256 HKDF expand".to_owned()))?;
            }
        }
        Ok(out)
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash_len())
    }

    fn finished_mac(self, base_key: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        let finished_key = self.hkdf_expand_label(base_key, b"finished", &[], self.hash_len())?;
        match self {
            Self::Aes256GcmSha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&finished_key)
                    .map_err(|_| ZurvanError::Protocol("invalid HMAC-SHA384 key".to_owned()))?;
                mac.update(transcript_hash);
                Ok(mac.finalize().into_bytes().to_vec())
            }
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&finished_key)
                    .map_err(|_| ZurvanError::Protocol("invalid HMAC-SHA256 key".to_owned()))?;
                mac.update(transcript_hash);
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }
}

enum TranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHash {
    fn new(suite: Tls13Suite) -> Self {
        match suite {
            Tls13Suite::Aes256GcmSha384 => Self::Sha384(Sha384::new()),
            Tls13Suite::Aes128GcmSha256 | Tls13Suite::ChaCha20Poly1305Sha256 => {
                Self::Sha256(Sha256::new())
            }
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

struct Tls13RecordCipher {
    cipher: AeadCipher,
    iv: [u8; 12],
    seq: u64,
}

impl std::fmt::Debug for Tls13RecordCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls13RecordCipher")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Tls13RecordCipher {
    fn from_traffic_secret(suite: Tls13Suite, secret: &[u8]) -> Result<Self> {
        let alg = suite.aead_alg();
        let key = suite.hkdf_expand_label(secret, b"key", &[], alg.key_len())?;
        let iv_vec = suite.hkdf_expand_label(secret, b"iv", &[], 12)?;
        let mut iv = [0_u8; 12];
        iv.copy_from_slice(&iv_vec);
        let cipher = AeadCipher::new(alg, &key)?;
        Ok(Self { cipher, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        let next_seq = self.seq.checked_add(1).ok_or_else(|| {
            ZurvanError::Protocol("TLS 1.3 record sequence number exhausted".to_owned())
        })?;
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = next_seq;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + 1 + 16);
        buf.extend_from_slice(plaintext);
        buf.push(inner_type);
        let ct_len = (buf.len() + 16) as u16;
        let hdr = [
            TLS_RECORD_APP_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        let nonce = self.next_nonce()?;
        self.cipher.encrypt_in_place(&nonce, &hdr, &mut buf)?;
        let mut out = Vec::with_capacity(5 + buf.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn decrypt_record(&mut self, hdr: [u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.next_nonce()?;
        let mut buf = ciphertext.to_vec();
        self.cipher.decrypt_in_place(&nonce, &hdr, &mut buf)?;

        while buf.last() == Some(&0) {
            buf.pop();
        }
        let inner_type = buf.pop().ok_or_else(|| {
            ZurvanError::Protocol("empty TLS 1.3 inner plaintext (missing content type)".to_owned())
        })?;
        Ok((inner_type, buf))
    }
}

fn parse_tls13_certificate_msg(body: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    if body.is_empty() {
        return Err(ZurvanError::Protocol(
            "empty TLS 1.3 Certificate message".to_owned(),
        ));
    }
    let ctx_len = usize::from(body[0]);
    let list_off = 1 + ctx_len;
    if list_off + 3 > body.len() {
        return Err(ZurvanError::Protocol(
            "truncated TLS 1.3 Certificate list header".to_owned(),
        ));
    }
    let list_len = (usize::from(body[list_off]) << 16)
        | (usize::from(body[list_off + 1]) << 8)
        | usize::from(body[list_off + 2]);
    let mut pos = list_off + 3;
    let end = pos + list_len;
    if end > body.len() {
        return Err(ZurvanError::Protocol(
            "truncated TLS 1.3 Certificate list".to_owned(),
        ));
    }
    let mut certs = Vec::new();
    while pos < end {
        if pos + 3 > end {
            return Err(ZurvanError::Protocol(
                "truncated TLS 1.3 Certificate entry header".to_owned(),
            ));
        }
        let cert_len = (usize::from(body[pos]) << 16)
            | (usize::from(body[pos + 1]) << 8)
            | usize::from(body[pos + 2]);
        pos += 3;
        if pos + cert_len + 2 > end {
            return Err(ZurvanError::Protocol(
                "truncated TLS 1.3 Certificate DER".to_owned(),
            ));
        }
        certs.push(CertificateDer::from(body[pos..pos + cert_len].to_vec()));
        pos += cert_len;
        let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos + ext_len > end {
            return Err(ZurvanError::Protocol(
                "truncated TLS 1.3 Certificate extensions".to_owned(),
            ));
        }
        pos += ext_len;
    }
    Ok(certs)
}

fn verify_server_cert_chain(
    certs: &[CertificateDer<'static>],
    server_name: &str,
    custom_ca_pem: Option<&[u8]>,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<()> {
    let (leaf, intermediates) = certs.split_first().ok_or_else(|| {
        ZurvanError::Protocol("TLS 1.3 server sent empty certificate chain".to_owned())
    })?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_pem) = custom_ca_pem {
        let mut reader = io::BufReader::new(ca_pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert.map_err(|e| ZurvanError::Protocol(format!("invalid CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| ZurvanError::Protocol(format!("failed to add CA cert: {e}")))?;
        }
    }
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
            .build()
            .map_err(|e| {
                ZurvanError::Protocol(format!("failed to build WebPkiServerVerifier: {e}"))
            })?;
    let sni = ServerName::try_from(server_name.to_owned()).map_err(|e| {
        ZurvanError::InvalidAddress(format!("invalid TLS server name '{server_name}': {e}"))
    })?;
    verifier
        .verify_server_cert(leaf, intermediates, &sni, &[], UnixTime::now())
        .map_err(|e| ZurvanError::Protocol(format!("TLS certificate verification failed: {e}")))?;
    Ok(())
}

fn verify_tls13_certificate_verify(
    body: &[u8],
    leaf: &CertificateDer<'static>,
    transcript_hash: &[u8],
    _provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<()> {
    if body.len() < 4 {
        return Err(ZurvanError::Protocol(
            "truncated TLS 1.3 CertificateVerify message".to_owned(),
        ));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let _ = SignatureScheme::from(scheme);
    let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if 4 + sig_len > body.len() {
        return Err(ZurvanError::Protocol(
            "truncated TLS 1.3 CertificateVerify signature".to_owned(),
        ));
    }
    let sig = &body[4..4 + sig_len];
    let mut signed_content = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
    signed_content.resize(64, 0x20);
    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed_content.push(0x00);
    signed_content.extend_from_slice(transcript_hash);
    zurvan_crypto::verify_x509_tls13_signature(leaf.as_ref(), scheme, &signed_content, sig)
}

fn verify_reality_certificate_msg(body: &[u8], auth_key: &[u8; 32]) -> bool {
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if body.is_empty() {
        return false;
    }
    let ctx_len = usize::from(body[0]);
    let list_off = 1 + ctx_len;
    if list_off + 6 > body.len() {
        return false;
    }
    let list_len = ((usize::from(body[list_off]) << 16)
        | (usize::from(body[list_off + 1]) << 8)
        | usize::from(body[list_off + 2]))
    .min(body.len().saturating_sub(list_off + 3));
    if list_len < 3 {
        return false;
    }
    let cert_off = list_off + 3;
    let cert_len = (usize::from(body[cert_off]) << 16)
        | (usize::from(body[cert_off + 1]) << 8)
        | usize::from(body[cert_off + 2]);
    let cert_start = cert_off + 3;
    if cert_start + cert_len > body.len() || cert_len < 67 {
        return false;
    }
    let cert_der = &body[cert_start..cert_start + cert_len];
    let Some(spki_pos) = cert_der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)
    else {
        return false;
    };
    let pub_start = spki_pos + ED25519_SPKI_PREFIX.len();
    if pub_start + 32 > cert_der.len() {
        return false;
    }
    let ed25519_pub = &cert_der[pub_start..pub_start + 32];
    let sig_start = cert_der.len() - 64;
    if cert_der[sig_start - 3..sig_start] != [0x03, 0x41, 0x00] {
        return false;
    }
    let cert_sig = &cert_der[sig_start..];
    let Ok(expected) = zurvan_crypto::hmac_sha512(auth_key, ed25519_pub) else {
        return false;
    };
    constant_time_eq(cert_sig, &expected)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::core::{
        SniCertResolver, TlsServer, TlsServerOptions, generate_self_signed_pem,
        load_certified_key_from_pem,
    };

    #[tokio::test]
    async fn utls_chrome_client_completes_tls13_pq_handshake_with_rustls_server() {
        let (cert, key) = generate_self_signed_pem(vec!["utls.zurvan.test".to_owned()]).unwrap();
        let ck = load_certified_key_from_pem(&cert, &key).unwrap();
        let resolver = SniCertResolver::new(Some(ck), HashMap::new());
        let server = Arc::new(TlsServer::new(resolver, TlsServerOptions::default()).unwrap());

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            let mut s = srv.accept(server_io).await.unwrap();
            assert_eq!(s.server_name(), Some("utls.zurvan.test"));
            let mut buf = [0_u8; 12];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello-chrome");
            s.write_all(b"server-reply").await.unwrap();
            s.flush().await.unwrap();
            s.negotiated_kx_group()
        });

        let utls = UtlsClient::new(UtlsClientOptions::default()).with_custom_ca_pem(cert);
        let mut c = utls.connect(client_io, "utls.zurvan.test").await.unwrap();
        assert_eq!(c.negotiated_group(), GROUP_X25519_MLKEM768);
        assert_eq!(c.alpn_protocol(), Some(b"h2".as_slice()));
        c.write_all(b"hello-chrome").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0_u8; 12];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"server-reply");

        let srv_kx = srv_task.await.unwrap();
        assert_eq!(srv_kx, Some(rustls::NamedGroup::X25519MLKEM768));

        let (c2_io, s2_io) = tokio::io::duplex(64 * 1024);
        let resumed_srv = Arc::clone(&server);
        let resumed_task = tokio::spawn(async move {
            let mut s = resumed_srv.accept(s2_io).await.unwrap();
            let mut buf = [0_u8; 6];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"psk-ok");
            s.write_all(b"resumd").await.unwrap();
            s.flush().await.unwrap();
        });
        let mut c2 = utls.connect(c2_io, "utls.zurvan.test").await.unwrap();
        assert!(c2.is_resumed(), "expected TLS 1.3 PSK session resumption");
        c2.write_all(b"psk-ok").await.unwrap();
        c2.flush().await.unwrap();
        let mut resp2 = [0_u8; 6];
        c2.read_exact(&mut resp2).await.unwrap();
        assert_eq!(&resp2, b"resumd");
        resumed_task.await.unwrap();
    }

    #[tokio::test]
    async fn utls_transfers_multi_record_bulk_payload() {
        let (cert, key) = generate_self_signed_pem(vec!["bulk.zurvan.test".to_owned()]).unwrap();
        let ck = load_certified_key_from_pem(&cert, &key).unwrap();
        let resolver = SniCertResolver::new(Some(ck), HashMap::new());
        let server = Arc::new(TlsServer::new(resolver, TlsServerOptions::default()).unwrap());

        let total = 200 * 1024;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let srv = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            let mut s = srv.accept(server_io).await.unwrap();
            let mut req = [0_u8; 16];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET /bulk HTTP/1");
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
            s.shutdown().await.unwrap();
        });

        let utls = UtlsClient::new(UtlsClientOptions::default()).with_custom_ca_pem(cert);
        let mut c = utls.connect(client_io, "bulk.zurvan.test").await.unwrap();
        c.write_all(b"GET /bulk HTTP/1").await.unwrap();
        c.flush().await.unwrap();

        let mut received = Vec::with_capacity(total);
        c.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        srv_task.await.unwrap();
    }
}
