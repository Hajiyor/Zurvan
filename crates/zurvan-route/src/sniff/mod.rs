pub mod http;
pub mod quic;
pub mod tls;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Tls,
    Http,
    Quic,
    Dns,
    BitTorrent,
    Ssh,
    Rdp,
    Stun,
    Dtls,
}

impl SniffProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::Dns => "dns",
            Self::BitTorrent => "bittorrent",
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Stun => "stun",
            Self::Dtls => "dtls",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffProtocol,
    pub domain: Option<String>,
    pub alpn: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct SniffConfig {
    pub timeout: Duration,

    pub max_peek_bytes: usize,

    pub override_destination: bool,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(150),
            max_peek_bytes: 4096,
            override_destination: true,
        }
    }
}

pub fn sniff_tcp(buf: &[u8]) -> Option<SniffResult> {
    if let Some(tls_res) = tls::sniff_tls_any(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Tls,
            domain: tls_res.sni,
            alpn: tls_res.alpn,
        });
    }
    if let Some(host) = http::sniff_http_host(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Http,
            domain: Some(host.to_owned()),
            alpn: None,
        });
    }
    if http::is_bittorrent(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::BitTorrent,
            domain: None,
            alpn: None,
        });
    }
    if is_ssh_banner(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Ssh,
            domain: None,
            alpn: None,
        });
    }
    if is_rdp_connection_request(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Rdp,
            domain: None,
            alpn: None,
        });
    }
    if http::is_dns_tcp_query(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dns,
            domain: None,
            alpn: None,
        });
    }
    None
}

pub fn sniff_udp(buf: &[u8]) -> Option<SniffResult> {
    if let Some(quic_res) = quic::sniff_quic_initial(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Quic,
            domain: quic_res.sni,
            alpn: quic_res.alpn,
        });
    }
    if is_dtls_client_hello(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dtls,
            domain: None,
            alpn: None,
        });
    }
    if is_stun_packet(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Stun,
            domain: None,
            alpn: None,
        });
    }
    if http::is_dns_udp_query(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dns,
            domain: None,
            alpn: None,
        });
    }
    None
}

fn is_ssh_banner(buf: &[u8]) -> bool {
    buf.starts_with(b"SSH-2.0-") || buf.starts_with(b"SSH-1.")
}

fn is_rdp_connection_request(buf: &[u8]) -> bool {
    if buf.len() < 11 || buf[0] != 0x03 || buf[1] != 0x00 {
        return false;
    }
    let tpkt_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if tpkt_len < 11 || buf.len() < tpkt_len {
        return false;
    }
    let x224_len = usize::from(buf[4]);
    x224_len >= 6 && x224_len + 5 <= tpkt_len && buf[5] == 0xE0
}

fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

fn is_dtls_client_hello(buf: &[u8]) -> bool {
    if buf.len() < 25
        || buf[0] != 22
        || buf[1] != 0xFE
        || (buf[2] != 0xFF && buf[2] != 0xFD)
        || buf[13] != 1
    {
        return false;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[11], buf[12]]));
    (12..=16_384).contains(&rec_len) && buf.len() >= 13 + rec_len
}

#[derive(Debug)]
pub struct PeekedStream<S> {
    peeked: Bytes,
    inner: S,
}

impl<S> PeekedStream<S> {
    pub fn remaining_peeked(&self) -> usize {
        self.peeked.len()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PeekedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.peeked.is_empty() {
            let n = self.peeked.len().min(buf.remaining());
            buf.put_slice(&self.peeked.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeekedStream<S> {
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

impl<S: ProxyStream> ProxyStream for PeekedStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.peeked.is_empty() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        if self.peeked.is_empty() {
            self.inner.as_tcp_stream()
        } else {
            None
        }
    }
}

pub async fn sniff_stream<S: ProxyStream>(
    mut stream: S,
    config: SniffConfig,
) -> Result<(Option<SniffResult>, PeekedStream<S>)> {
    let max_bytes = config.max_peek_bytes.clamp(64, 16 * 1024);
    let mut buf = vec![0_u8; max_bytes];
    let mut filled = 0_usize;
    let deadline = tokio::time::Instant::now() + config.timeout;

    while filled < max_bytes {
        let read_fut = stream.read(&mut buf[filled..]);
        match tokio::time::timeout_at(deadline, read_fut).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                filled += n;
                if let Some(res) = sniff_tcp(&buf[..filled]) {
                    buf.truncate(filled);
                    return Ok((
                        Some(res),
                        PeekedStream {
                            peeked: Bytes::from(buf),
                            inner: stream,
                        },
                    ));
                }
                if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(err)) => return Err(err.into()),
        }
    }

    buf.truncate(filled);
    let final_res = if filled > 0 {
        sniff_tcp(&buf)
    } else {
        None
    };

    Ok((
        final_res,
        PeekedStream {
            peeked: Bytes::from(buf),
            inner: stream,
        },
    ))
}
