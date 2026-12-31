use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use tokio::sync::Mutex;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Outbound, PacketConn, ProxyStream,
    Result, SessionMeta, ZurvanError,
};

use crate::dial_tcp_or_detour;

pub const OPENVPN_P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
pub const OPENVPN_P_DATA_V2: u8 = 9;
pub const CSTP_MAGIC: [u8; 4] = [b'S', b'T', b'F', 0x01];
pub const CSTP_TYPE_DATA: u8 = 0x00;
pub const CSTP_TYPE_DPD_REQ: u8 = 0x03;
pub const CSTP_TYPE_DPD_RESP: u8 = 0x04;
pub const CSTP_TYPE_KEEPALIVE: u8 = 0x07;

pub fn encode_openvpn_data_v2(key_id: u8, peer_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push((OPENVPN_P_DATA_V2 << 3) | (key_id & 0x07));
    let p = peer_id.to_be_bytes();
    out.push(p[1]);
    out.push(p[2]);
    out.push(p[3]);
    out.extend_from_slice(payload);
    out
}

pub fn decode_openvpn_data_v2(pkt: &[u8]) -> Result<(u8, u32, &[u8])> {
    if pkt.len() < 4 {
        return Err(ZurvanError::Protocol(
            "OpenVPN DATA_V2 packet too short".into(),
        ));
    }
    let opcode = pkt[0] >> 3;
    if opcode != OPENVPN_P_DATA_V2 {
        return Err(ZurvanError::Protocol(format!(
            "unexpected OpenVPN opcode: {opcode}"
        )));
    }
    let key_id = pkt[0] & 0x07;
    let peer_id = u32::from_be_bytes([0, pkt[1], pkt[2], pkt[3]]);
    Ok((key_id, peer_id, &pkt[4..]))
}

pub fn encode_openvpn_hard_reset_v2(session_id: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.push(OPENVPN_P_CONTROL_HARD_RESET_CLIENT_V2 << 3);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&0_u32.to_be_bytes());
    out
}

pub fn encode_cstp_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("CSTP payload exceeds u16".into()))?;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&CSTP_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(kind);
    out.push(0x00);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_cstp_frame(buf: &[u8]) -> Result<(u8, &[u8])> {
    if buf.len() < 8 || buf[..4] != CSTP_MAGIC {
        return Err(ZurvanError::Protocol("invalid CSTP frame header".into()));
    }
    let len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if buf.len() < 8 + len {
        return Err(ZurvanError::Protocol("truncated CSTP payload".into()));
    }
    Ok((buf[6], &buf[8..8 + len]))
}

#[derive(Debug)]
struct FramedVpnStream {
    inner: DuplexStream,
}

impl AsyncRead for FramedVpnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FramedVpnStream {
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

impl ProxyStream for FramedVpnStream {}

#[derive(Debug)]
struct FramedVpnPacketConn {
    stream: Mutex<DuplexStream>,
    local_addr: SocketAddr,
    remote_addr: Address,
}

impl PacketConn for FramedVpnPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut s = self.stream.lock().await;
            let n = s.read(buf).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("VPN packet channel closed"));
            }
            Ok((n, self.remote_addr.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut s = self.stream.lock().await;
            s.write_all(buf).await?;
            s.flush().await?;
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

#[derive(Debug, Clone)]
pub struct OpenVpnOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sni: String,
    pub connect_timeout: Duration,
}

pub struct OpenVpnOutbound {
    config: OpenVpnOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for OpenVpnOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVpnOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .finish_non_exhaustive()
    }
}

impl OpenVpnOutbound {
    pub const fn new(config: OpenVpnOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    async fn open_framed_channel(&self) -> Result<DuplexStream> {
        let tcp = dial_tcp_or_detour(
            self.dialer.as_ref(),
            &self.config.server,
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions::default());
        let mut tls = utls.connect(tcp, &self.config.sni).await?;
        let reset = encode_openvpn_hard_reset_v2(rand::random());
        let len_be = (reset.len() as u16).to_be_bytes();
        tls.write_all(&len_be).await?;
        tls.write_all(&reset).await?;
        tls.flush().await?;

        let (app_end, bridge_end) = tokio::io::duplex(256 * 1024);
        let (mut rd, mut wr) = tokio::io::split(tls);
        let (mut br_rd, mut br_wr) = tokio::io::split(bridge_end);
        tokio::spawn(async move {
            let mut lbuf = [0_u8; 2];
            while rd.read_exact(&mut lbuf).await.is_ok() {
                let len = usize::from(u16::from_be_bytes(lbuf));
                if len == 0 || len > 16384 {
                    break;
                }
                let mut pkt = vec![0_u8; len];
                if rd.read_exact(&mut pkt).await.is_err() {
                    break;
                }
                if let Ok((_, _, payload)) = decode_openvpn_data_v2(&pkt)
                    && br_wr.write_all(payload).await.is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 8192];
            while let Ok(n) = br_rd.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let framed = encode_openvpn_data_v2(0, 1, &buf[..n]);
                let l = (framed.len() as u16).to_be_bytes();
                if wr.write_all(&l).await.is_err()
                    || wr.write_all(&framed).await.is_err()
                    || wr.flush().await.is_err()
                {
                    break;
                }
            }
        });
        Ok(app_end)
    }
}

impl Outbound for OpenVpnOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let inner = self.open_framed_channel().await?;
            Ok(Box::new(FramedVpnStream { inner }) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let inner = self.open_framed_channel().await?;
            Ok(Box::new(FramedVpnPacketConn {
                stream: Mutex::new(inner),
                local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), 0),
                remote_addr: meta.effective_destination(true),
            }) as BoxedPacketConn)
        })
    }
}

#[derive(Debug, Clone)]
pub struct OpenConnectOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub sni: String,
    pub cookie: String,
    pub connect_timeout: Duration,
}

pub struct OpenConnectOutbound {
    config: OpenConnectOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for OpenConnectOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenConnectOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .finish_non_exhaustive()
    }
}

impl OpenConnectOutbound {
    pub const fn new(config: OpenConnectOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    #[allow(clippy::too_many_lines)]
    async fn open_cstp_channel(&self) -> Result<(DuplexStream, IpAddr)> {
        let tcp = dial_tcp_or_detour(
            self.dialer.as_ref(),
            &self.config.server,
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions {
            alpn: vec![b"http/1.1".to_vec()],
        });
        let mut tls = utls.connect(tcp, &self.config.sni).await?;
        let req = format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nCookie: webvpn={}\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: 1400\r\n\r\n",
            self.config.sni, self.config.cookie
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut head = Vec::with_capacity(512);
        let mut b = [0_u8; 1];
        loop {
            let n = tls.read(&mut b).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("OpenConnect EOF during CSTP CONNECT"));
            }
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            if head.len() > 8192 {
                return Err(ZurvanError::Protocol(
                    "OpenConnect CSTP response too large".into(),
                ));
            }
        }
        let head_str = String::from_utf8_lossy(&head);
        if !head_str.contains(" 200 ") {
            let first = head_str.lines().next().unwrap_or("unknown");
            return Err(ZurvanError::Protocol(format!(
                "OpenConnect CSTP rejected: {first}"
            )));
        }
        let assigned_ip = head_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("x-cstp-address")
                    .then(|| v.trim().parse::<IpAddr>().ok())
                    .flatten()
            })
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)));

        let (app_end, bridge_end) = tokio::io::duplex(256 * 1024);
        let (mut rd, mut wr) = tokio::io::split(tls);
        let (mut br_rd, mut br_wr) = tokio::io::split(bridge_end);
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            let mut hdr = [0_u8; 8];
            while rd.read_exact(&mut hdr).await.is_ok() {
                if hdr[..4] != CSTP_MAGIC {
                    break;
                }
                let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                let kind = hdr[6];
                let mut payload = vec![0_u8; len];
                if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match kind {
                    CSTP_TYPE_DATA => {
                        if br_wr.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                    CSTP_TYPE_DPD_REQ => {
                        if let Ok(resp) = encode_cstp_frame(CSTP_TYPE_DPD_RESP, &payload) {
                            let _ = ctrl_tx.try_send(resp);
                        }
                    }
                    _ => {}
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 8192];
            loop {
                tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(frame) = maybe_ctrl else { break; };
                        if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                            break;
                        }
                    }
                    res = br_rd.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Ok(frame) = encode_cstp_frame(CSTP_TYPE_DATA, &buf[..n])
                                    && (wr.write_all(&frame).await.is_err() || wr.flush().await.is_err())
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
        Ok((app_end, assigned_ip))
    }
}

impl Outbound for OpenConnectOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let (inner, _) = self.open_cstp_channel().await?;
            Ok(Box::new(FramedVpnStream { inner }) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let (inner, local_ip) = self.open_cstp_channel().await?;
            Ok(Box::new(FramedVpnPacketConn {
                stream: Mutex::new(inner),
                local_addr: SocketAddr::new(local_ip, 0),
                remote_addr: meta.effective_destination(true),
            }) as BoxedPacketConn)
        })
    }
}
