use rand::Rng as _;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::constant_time_eq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AnyTlsCommand {
    Waste = 0,
    Syn = 1,
    Psh = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
}

impl AnyTlsCommand {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Waste),
            1 => Ok(Self::Syn),
            2 => Ok(Self::Psh),
            3 => Ok(Self::Fin),
            4 => Ok(Self::Settings),
            5 => Ok(Self::Alert),
            other => Err(ZurvanError::Protocol(format!(
                "unknown AnyTLS command: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AnyTlsPaddingScheme {
    pub stop_after_packets: u8,

    pub min_pad: u16,

    pub max_pad: u16,

    pub split_chunk_size: usize,
}

impl Default for AnyTlsPaddingScheme {
    fn default() -> Self {
        Self {
            stop_after_packets: 8,
            min_pad: 64,
            max_pad: 512,
            split_chunk_size: 400,
        }
    }
}

pub fn anytls_password_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub async fn anytls_client_auth<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    scheme: AnyTlsPaddingScheme,
) -> Result<()> {
    let hash = anytls_password_hash(password);
    let pad_len: u16 = if scheme.max_pad > scheme.min_pad {
        rand::thread_rng().gen_range(scheme.min_pad..=scheme.max_pad)
    } else {
        scheme.min_pad
    };

    let mut buf = Vec::with_capacity(34 + usize::from(pad_len));
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(&pad_len.to_be_bytes());
    let start = buf.len();
    buf.resize(start + usize::from(pad_len), 0);
    rand::thread_rng().fill_bytes(&mut buf[start..]);
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn anytls_server_auth<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_password: &str,
) -> Result<()> {
    let expected = anytls_password_hash(expected_password);
    let mut got = [0_u8; 32];
    reader.read_exact(&mut got).await?;
    let pad_len = usize::from(reader.read_u16().await?);
    if pad_len > 4096 {
        return Err(ZurvanError::Protocol(
            "AnyTLS auth padding exceeds 4 KiB bound".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    if !constant_time_eq(&got, &expected) {
        return Err(ZurvanError::Protocol(
            "AnyTLS authentication failed".to_owned(),
        ));
    }
    Ok(())
}

pub async fn anytls_server_auth_multi<R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &[(String, String)],
) -> Result<String> {
    let mut got = [0_u8; 32];
    reader.read_exact(&mut got).await?;
    let pad_len = usize::from(reader.read_u16().await?);
    if pad_len > 4096 {
        return Err(ZurvanError::Protocol(
            "AnyTLS auth padding exceeds 4 KiB bound".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    for (name, pw) in users {
        let expected = anytls_password_hash(pw);
        if constant_time_eq(&got, &expected) {
            return Ok(name.clone());
        }
    }
    Err(ZurvanError::Protocol(
        "AnyTLS authentication failed".to_owned(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyTlsFrame {
    pub command: AnyTlsCommand,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

pub async fn write_anytls_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &AnyTlsFrame,
    packet_idx: u8,
    scheme: AnyTlsPaddingScheme,
) -> Result<()> {
    if frame.command == AnyTlsCommand::Psh
        && packet_idx < scheme.stop_after_packets
        && scheme.split_chunk_size > 0
        && frame.data.len() > scheme.split_chunk_size
    {
        for chunk in frame.data.chunks(scheme.split_chunk_size) {
            write_raw_frame(writer, AnyTlsCommand::Psh, frame.stream_id, chunk).await?;
            let waste_len: usize = if scheme.max_pad > scheme.min_pad {
                usize::from(rand::thread_rng().gen_range(scheme.min_pad..=scheme.max_pad))
            } else {
                usize::from(scheme.min_pad)
            };
            if waste_len > 0 {
                let mut waste = vec![0_u8; waste_len];
                rand::thread_rng().fill_bytes(&mut waste);
                write_raw_frame(writer, AnyTlsCommand::Waste, 0, &waste).await?;
            }
        }
        return Ok(());
    }

    write_raw_frame(writer, frame.command, frame.stream_id, &frame.data).await
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd: AnyTlsCommand,
    stream_id: u32,
    data: &[u8],
) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| ZurvanError::Protocol("AnyTLS frame exceeds 64 KiB".to_owned()))?;
    let mut hdr = [0_u8; 7];
    hdr[0] = cmd as u8;
    hdr[1..5].copy_from_slice(&stream_id.to_be_bytes());
    hdr[5..7].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&hdr).await?;
    if !data.is_empty() {
        writer.write_all(data).await?;
    }
    Ok(())
}

pub async fn read_anytls_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<AnyTlsFrame> {
    let mut hdr = [0_u8; 7];
    loop {
        reader.read_exact(&mut hdr).await?;
        let command = AnyTlsCommand::from_byte(hdr[0])?;
        let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
        let mut data = vec![0_u8; len];
        if len > 0 {
            reader.read_exact(&mut data).await?;
        }
        if command == AnyTlsCommand::Waste {
            continue;
        }
        return Ok(AnyTlsFrame {
            command,
            stream_id,
            data,
        });
    }
}

pub struct AnyTlsStream<S> {
    inner: S,
    stream_id: u32,
    scheme: AnyTlsPaddingScheme,
    packet_idx: u8,
    raw_read_buf: bytes::BytesMut,
    decoded_read_buf: bytes::BytesMut,
    write_buf: bytes::BytesMut,
    eof: bool,
    fin_sent: bool,
}

impl<S> std::fmt::Debug for AnyTlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsStream")
            .field("stream_id", &self.stream_id)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AnyTlsStream<S> {
    pub fn new(inner: S, stream_id: u32, scheme: AnyTlsPaddingScheme) -> Self {
        Self {
            inner,
            stream_id,
            scheme,
            packet_idx: 0,
            raw_read_buf: bytes::BytesMut::with_capacity(4096),
            decoded_read_buf: bytes::BytesMut::new(),
            write_buf: bytes::BytesMut::new(),
            eof: false,
            fin_sent: false,
        }
    }

    fn encode_frame_into(&mut self, cmd: AnyTlsCommand, stream_id: u32, data: &[u8]) {
        use bytes::BufMut as _;
        let len = data.len().min(usize::from(u16::MAX)) as u16;
        self.write_buf.put_u8(cmd as u8);
        self.write_buf.put_u32(stream_id);
        self.write_buf.put_u16(len);
        self.write_buf.put_slice(&data[..usize::from(len)]);
    }

    fn decode_available_frames(&mut self) -> std::io::Result<()> {
        while self.raw_read_buf.len() >= 7 {
            let cmd_byte = self.raw_read_buf[0];
            let len = usize::from(u16::from_be_bytes([
                self.raw_read_buf[5],
                self.raw_read_buf[6],
            ]));
            if self.raw_read_buf.len() < 7 + len {
                break;
            }
            let frame_bytes = self.raw_read_buf.split_to(7 + len);
            let cmd = AnyTlsCommand::from_byte(cmd_byte)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            let frame_sid = u32::from_be_bytes([
                frame_bytes[1],
                frame_bytes[2],
                frame_bytes[3],
                frame_bytes[4],
            ]);
            let payload = &frame_bytes[7..];
            match cmd {
                AnyTlsCommand::Waste | AnyTlsCommand::Settings | AnyTlsCommand::Syn => {}
                AnyTlsCommand::Psh => {
                    if frame_sid == self.stream_id || self.stream_id == 0 {
                        self.decoded_read_buf.extend_from_slice(payload);
                    }
                }
                AnyTlsCommand::Fin => {
                    if frame_sid == self.stream_id || self.stream_id == 0 {
                        self.eof = true;
                        break;
                    }
                }
                AnyTlsCommand::Alert => {
                    let msg = String::from_utf8_lossy(payload);
                    return Err(std::io::Error::other(format!("AnyTLS alert: {msg}")));
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for AnyTlsStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded_read_buf.is_empty() {
                let take = this.decoded_read_buf.len().min(buf.remaining());
                buf.put_slice(&this.decoded_read_buf.split_to(take));
                return std::task::Poll::Ready(Ok(()));
            }
            if this.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut tmp = [0_u8; 4096];
            let mut rbuf = tokio::io::ReadBuf::new(&mut tmp);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return std::task::Poll::Ready(Ok(()));
                    }
                    this.raw_read_buf.extend_from_slice(filled);
                    this.decode_available_frames()?;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for AnyTlsStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "AnyTLS write zero",
                    )));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let take = buf.len().min(usize::from(u16::MAX));
        let payload = &buf[..take];
        let sid = this.stream_id;
        if this.packet_idx < this.scheme.stop_after_packets
            && this.scheme.split_chunk_size > 0
            && payload.len() > this.scheme.split_chunk_size
        {
            for chunk in payload.chunks(this.scheme.split_chunk_size) {
                this.encode_frame_into(AnyTlsCommand::Psh, sid, chunk);
                let waste_len: usize = if this.scheme.max_pad > this.scheme.min_pad {
                    usize::from(
                        rand::thread_rng().gen_range(this.scheme.min_pad..=this.scheme.max_pad),
                    )
                } else {
                    usize::from(this.scheme.min_pad)
                };
                if waste_len > 0 {
                    let mut waste = vec![0_u8; waste_len];
                    rand::thread_rng().fill_bytes(&mut waste);
                    this.encode_frame_into(AnyTlsCommand::Waste, 0, &waste);
                }
            }
        } else {
            this.encode_frame_into(AnyTlsCommand::Psh, sid, payload);
        }
        this.packet_idx = this.packet_idx.saturating_add(1);

        while !this.write_buf.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending | std::task::Poll::Ready(Ok(0)) => break,
                std::task::Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            let n = std::task::ready!(
                std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.write_buf)
            )?;
            if n == 0 {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "AnyTLS flush write zero",
                )));
            }
            let _ = this.write_buf.split_to(n);
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let sid = self.stream_id;
            self.encode_frame_into(AnyTlsCommand::Fin, sid, &[]);
        }
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> zurvan_common::ProxyStream
    for AnyTlsStream<S>
{
}

pub struct AnyTlsPacketConn {
    stream: tokio::sync::Mutex<zurvan_common::BoxedStream>,
    local_addr: std::net::SocketAddr,
}

impl std::fmt::Debug for AnyTlsPacketConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsPacketConn")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl AnyTlsPacketConn {
    pub fn new(stream: zurvan_common::BoxedStream) -> Self {
        Self {
            stream: tokio::sync::Mutex::new(stream),
            local_addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                0,
            ),
        }
    }
}

impl zurvan_common::PacketConn for AnyTlsPacketConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> zurvan_common::BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            let addr_len = usize::from(stream.read_u16().await.map_err(ZurvanError::Io)?);
            let mut addr_bytes = vec![0_u8; addr_len];
            stream
                .read_exact(&mut addr_bytes)
                .await
                .map_err(ZurvanError::Io)?;
            let payload_len = usize::from(stream.read_u16().await.map_err(ZurvanError::Io)?);
            let mut payload = vec![0_u8; payload_len];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(ZurvanError::Io)?;
            let addr_str = String::from_utf8_lossy(&addr_bytes);
            let addr = if let Ok(sa) = addr_str.parse::<std::net::SocketAddr>() {
                zurvan_common::Address::from_socket_addr(sa)
            } else if let Some((h, p)) = addr_str.rsplit_once(':') {
                let port = p.parse::<u16>().unwrap_or(0);
                zurvan_common::Address::from_domain(h.to_owned(), port)
            } else {
                zurvan_common::Address::from_domain(addr_str.into_owned(), 0)
            };
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, addr))
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a zurvan_common::Address,
    ) -> zurvan_common::BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let addr_s = target.to_string();
            let addr_bytes = addr_s.as_bytes();
            let addr_len = u16::try_from(addr_bytes.len())
                .map_err(|_| ZurvanError::InvalidAddress("AnyTLS UDP addr too long".into()))?;
            let payload_len = u16::try_from(buf.len())
                .map_err(|_| ZurvanError::Protocol("AnyTLS UDP payload too large".into()))?;
            let mut pkt = Vec::with_capacity(4 + addr_bytes.len() + buf.len());
            pkt.extend_from_slice(&addr_len.to_be_bytes());
            pkt.extend_from_slice(addr_bytes);
            pkt.extend_from_slice(&payload_len.to_be_bytes());
            pkt.extend_from_slice(buf);
            let mut stream = self.stream.lock().await;
            stream.write_all(&pkt).await.map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            let _ = stream.shutdown().await;
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
pub struct AnyTlsOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub connect_timeout: std::time::Duration,
}

pub struct AnyTlsOutbound {
    config: AnyTlsOutboundConfig,
    tls_client: zurvan_tls::TlsClient,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for AnyTlsOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl AnyTlsOutbound {
    pub fn new(config: AnyTlsOutboundConfig) -> Result<Self> {
        let tcp_alpn: Vec<Vec<u8>> = config
            .alpn
            .iter()
            .filter(|a| !a.eq_ignore_ascii_case("h3"))
            .map(|a| a.as_bytes().to_vec())
            .collect();
        let tls_client = zurvan_tls::TlsClient::new(zurvan_tls::TlsClientOptions {
            alpn: tcp_alpn,
            ..zurvan_tls::TlsClientOptions::default()
        })?;
        Ok(Self {
            config,
            tls_client,
            dialer: None,
        })
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: std::sync::Arc<dyn zurvan_common::Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }
}

impl zurvan_common::Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move {
            let tcp = crate::dial_tcp_or_detour(
                self.dialer.as_ref(),
                self.config.server.as_str(),
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;

            let sni = if self.config.server_name.is_empty() {
                self.config.server.as_str()
            } else {
                self.config.server_name.as_str()
            };
            let mut tls = self.tls_client.connect(tcp, sni).await?;
            anytls_client_auth(
                &mut tls,
                &self.config.password,
                AnyTlsPaddingScheme::default(),
            )
            .await?;
            let target_bytes = meta.destination.to_string().into_bytes();
            write_anytls_frame(
                &mut tls,
                &AnyTlsFrame {
                    command: AnyTlsCommand::Syn,
                    stream_id: 1,
                    data: target_bytes,
                },
                1,
                AnyTlsPaddingScheme::default(),
            )
            .await?;
            Ok(
                Box::new(AnyTlsStream::new(tls, 1, AnyTlsPaddingScheme::default()))
                    as zurvan_common::BoxedStream,
            )
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move {
            let stream = self.dial_tcp(meta).await?;
            Ok(Box::new(AnyTlsPacketConn::new(stream)) as zurvan_common::BoxedPacketConn)
        })
    }
}
