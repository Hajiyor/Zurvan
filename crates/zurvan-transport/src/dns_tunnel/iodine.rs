use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use md5::{Digest as _, Md5};
use zurvan_common::{Result, ZurvanError};

use crate::dns_tunnel::codec::{
    DnsRecordType, base32_decode, base32_encode, build_dns_query, build_dns_response,
    extract_dns_response_payload, parse_dns_query,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IodineEncoding {
    #[default]
    Base32,
    Base64,
}

impl IodineEncoding {
    pub fn encode(self, data: &[u8]) -> String {
        match self {
            Self::Base32 => base32_encode(data),
            Self::Base64 => URL_SAFE_NO_PAD.encode(data),
        }
    }

    pub fn decode(self, text: &str) -> Result<Vec<u8>> {
        match self {
            Self::Base32 => base32_decode(text),
            Self::Base64 => URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|e| ZurvanError::Protocol(format!("iodine base64 decode error: {e}"))),
        }
    }
}

pub fn compute_iodine_login_hash(password: &str, seed: u32) -> [u8; 16] {
    let mut pw = [0_u8; 32];
    let bytes = password.as_bytes();
    let n = bytes.len().min(32);
    pw[..n].copy_from_slice(&bytes[..n]);
    let seed_bytes = seed.to_be_bytes();
    for (i, b) in pw.iter_mut().enumerate() {
        *b ^= seed_bytes[i % 4];
    }
    let digest = Md5::digest(pw);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone)]
pub struct IodineFragment {
    pub user_id: u8,
    pub seq_id: u8,
    pub frag_id: u8,
    pub is_last: bool,
    pub payload: Vec<u8>,
}

impl IodineFragment {
    pub fn encode_qname(&self, domain: &str, encoding: IodineEncoding) -> Result<String> {
        let mut hdr = Vec::with_capacity(3 + self.payload.len());
        hdr.push(self.user_id);
        hdr.push(self.seq_id);
        hdr.push((self.frag_id & 0x7f) | if self.is_last { 0x80 } else { 0 });
        hdr.extend_from_slice(&self.payload);
        let encoded = encoding.encode(&hdr);
        let mut qname = String::with_capacity(encoded.len() + domain.len() + 8);
        for chunk in encoded.as_bytes().chunks(63) {
            let s = std::str::from_utf8(chunk)
                .map_err(|e| ZurvanError::Protocol(format!("iodine utf8 error: {e}")))?;
            qname.push_str(s);
            qname.push('.');
        }
        qname.push_str(domain.trim_end_matches('.'));
        if qname.len() > 253 {
            return Err(ZurvanError::Protocol(
                "iodine qname exceeds 253 bytes".into(),
            ));
        }
        Ok(qname)
    }

    pub fn decode_qname(qname: &str, domain: &str, encoding: IodineEncoding) -> Result<Self> {
        let q = qname.trim_end_matches('.');
        let d = domain.trim_end_matches('.');
        let suffix = format!(".{d}");
        let prefix = q
            .strip_suffix(&suffix)
            .or_else(|| {
                let ql = q.to_ascii_lowercase();
                let sl = suffix.to_ascii_lowercase();
                if ql.ends_with(&sl) {
                    Some(&q[..q.len() - sl.len()])
                } else {
                    None
                }
            })
            .ok_or_else(|| ZurvanError::Protocol("iodine qname domain mismatch".into()))?;
        let joined: String = prefix.split('.').collect();
        let raw = encoding.decode(&joined)?;
        if raw.len() < 3 {
            return Err(ZurvanError::Protocol("truncated iodine fragment".into()));
        }
        Ok(Self {
            user_id: raw[0],
            seq_id: raw[1],
            frag_id: raw[2] & 0x7f,
            is_last: (raw[2] & 0x80) != 0,
            payload: raw[3..].to_vec(),
        })
    }
}

#[derive(Debug)]
struct IodineAssembly {
    frags: Vec<Option<Vec<u8>>>,
    last_idx: Option<usize>,
    created: Instant,
}

#[derive(Debug, Default)]
pub struct IodineReassembler {
    pending: HashMap<(u8, u8), IodineAssembly>,
}

impl IodineReassembler {
    pub fn push(&mut self, frag: IodineFragment) -> Option<Vec<u8>> {
        let now = Instant::now();
        self.pending
            .retain(|_, v| now.duration_since(v.created) < Duration::from_secs(5));
        if self.pending.len() >= 128 && !self.pending.contains_key(&(frag.user_id, frag.seq_id)) {
            return None;
        }
        let idx = usize::from(frag.frag_id);
        if idx >= 32 {
            return None;
        }
        let entry = self
            .pending
            .entry((frag.user_id, frag.seq_id))
            .or_insert_with(|| IodineAssembly {
                frags: vec![None; 32],
                last_idx: None,
                created: Instant::now(),
            });
        entry.frags[idx] = Some(frag.payload);
        if frag.is_last {
            entry.last_idx = Some(idx);
        }
        if let Some(last) = entry.last_idx
            && (0..=last).all(|i| entry.frags[i].is_some())
        {
            let done = self.pending.remove(&(frag.user_id, frag.seq_id))?;
            let mut out = Vec::new();
            for item in done.frags.into_iter().take(last + 1).flatten() {
                out.extend_from_slice(&item);
            }
            return Some(out);
        }
        None
    }
}

pub fn fragment_ipv4_for_iodine(
    user_id: u8,
    seq_id: u8,
    ipv4_packet: &[u8],
    max_frag_bytes: usize,
) -> Vec<IodineFragment> {
    let cap = max_frag_bytes.max(32);
    let chunks: Vec<&[u8]> = ipv4_packet.chunks(cap).collect();
    if chunks.len() > 32 {
        tracing::warn!(
            fragments = chunks.len(),
            "iodine IPv4 packet exceeds 32-fragment limit; truncating"
        );
    }
    let total = chunks.len().min(32);
    chunks
        .into_iter()
        .take(total)
        .enumerate()
        .map(|(i, c)| IodineFragment {
            user_id,
            seq_id,
            frag_id: i as u8,
            is_last: i + 1 == total,
            payload: c.to_vec(),
        })
        .collect()
}

pub fn build_iodine_packet_roundtrip(
    tx_id: u16,
    frag: &IodineFragment,
    domain: &str,
    rr_type: DnsRecordType,
    encoding: IodineEncoding,
    downstream_ip_packet: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let qname = frag.encode_qname(domain, encoding)?;
    let qbytes = build_dns_query(tx_id, &qname, rr_type, 1232)?;
    let parsed = parse_dns_query(&qbytes)?;
    let rbytes = build_dns_response(&parsed, rr_type, domain, downstream_ip_packet)?;
    let (_, extracted) = extract_dns_response_payload(&rbytes, rr_type, domain)?;
    Ok((qbytes, extracted))
}

#[derive(Debug, Clone)]
pub struct IodineConfig {
    pub domain: String,
    pub password: String,
    pub record_type: DnsRecordType,
    pub encoding: IodineEncoding,
    pub user_id: u8,
    pub max_frag_bytes: usize,
    pub poll_interval: Duration,
}

impl IodineConfig {
    pub fn new(domain: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            password: password.into(),
            record_type: DnsRecordType::Txt,
            encoding: IodineEncoding::Base32,
            user_id: 1,
            max_frag_bytes: 96,
            poll_interval: Duration::from_millis(80),
        }
    }
}

pub struct IodineStream {
    inner: tokio::io::DuplexStream,
    _task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for IodineStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IodineStream").finish_non_exhaustive()
    }
}

impl IodineStream {
    pub fn connect(
        config: IodineConfig,
        resolvers: std::sync::Arc<crate::dns_tunnel::resolver::ResolverPool>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);
        let child_cancel = cancel.child_token();

        let task = tokio::spawn(async move {
            let mut seq_id = 0_u8;
            let mut tx_id = 1_u16;
            let mut buf = vec![0_u8; 4096];

            let login_seed: u32 = rand::random();
            let login_hash = compute_iodine_login_hash(&config.password, login_seed);
            let mut login_payload = Vec::with_capacity(20);
            login_payload.extend_from_slice(&login_seed.to_be_bytes());
            login_payload.extend_from_slice(&login_hash);
            let login_frag = IodineFragment {
                user_id: config.user_id,
                seq_id,
                frag_id: 0,
                is_last: true,
                payload: login_payload,
            };
            if let Ok(qname) = login_frag.encode_qname(&config.domain, config.encoding)
                && let Ok(qbytes) = build_dns_query(tx_id, &qname, config.record_type, 1232)
            {
                match resolvers.exchange(&qbytes).await {
                    Ok(resp) => {
                        match extract_dns_response_payload(
                            &resp,
                            config.record_type,
                            &config.domain,
                        ) {
                            Ok((resp_tx, _)) if resp_tx == tx_id => {}
                            Ok(_) | Err(_) => {
                                tracing::warn!("iodine login handshake rejected by server");
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "iodine login handshake failed");
                        return;
                    }
                }
                tx_id = tx_id.wrapping_add(1);
                seq_id = seq_id.wrapping_add(1);
            } else {
                tracing::warn!("failed to encode iodine login query");
                return;
            }

            let mut poll_tick = tokio::time::interval(config.poll_interval);
            loop {
                tokio::select! {
                    () = child_cancel.cancelled() => break,
                    read_res = bridge_side.read(&mut buf) => {
                        match read_res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let frags = fragment_ipv4_for_iodine(
                                    config.user_id,
                                    seq_id,
                                    &buf[..n],
                                    config.max_frag_bytes,
                                );
                                seq_id = seq_id.wrapping_add(1);
                                for frag in frags {
                                    if let Ok(qname) = frag.encode_qname(&config.domain, config.encoding)
                                        && let Ok(qbytes) = build_dns_query(tx_id, &qname, config.record_type, 1232)
                                    {
                                        tx_id = tx_id.wrapping_add(1);
                                        if let Ok(resp) = resolvers.exchange(&qbytes).await
                                            && let Ok((_, down)) = extract_dns_response_payload(
                                                &resp,
                                                config.record_type,
                                                &config.domain,
                                            )
                                            && !down.is_empty()
                                            && bridge_side.write_all(&down).await.is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ = poll_tick.tick() => {
                        let poll_frag = IodineFragment {
                            user_id: config.user_id,
                            seq_id,
                            frag_id: 0,
                            is_last: true,
                            payload: Vec::new(),
                        };
                        if let Ok(qname) = poll_frag.encode_qname(&config.domain, config.encoding)
                            && let Ok(qbytes) = build_dns_query(tx_id, &qname, config.record_type, 1232)
                        {
                            tx_id = tx_id.wrapping_add(1);
                            if let Ok(resp) = resolvers.exchange(&qbytes).await
                                && let Ok((_, down)) = extract_dns_response_payload(
                                    &resp,
                                    config.record_type,
                                    &config.domain,
                                )
                                && !down.is_empty()
                                && bridge_side.write_all(&down).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            }
        });

        Self {
            inner: client_side,
            _task: task,
        }
    }
}

impl tokio::io::AsyncRead for IodineStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for IodineStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl zurvan_common::ProxyStream for IodineStream {}
