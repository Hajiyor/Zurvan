use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_tls::TlsDirectBypass;

pub const FLOW_XTLS_RPRX_VISION: &str = "xtls-rprx-vision";

const TLS13_SUPPORTED_VERSIONS_EXT: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

pub fn is_complete_tls_app_data_record(buf: &[u8]) -> bool {
    let mut i = if buf.len() >= 6
        && buf[0] == 0x14
        && buf[1] == 0x03
        && buf[2] == 0x03
        && buf[3] == 0x00
        && buf[4] == 0x01
        && buf[5] == 0x01
    {
        6
    } else {
        0
    };
    if i >= buf.len() {
        return false;
    }
    while i < buf.len() {
        if i + 5 > buf.len() || buf[i] != 0x17 || buf[i + 1] != 0x03 || buf[i + 2] != 0x03 {
            return false;
        }
        let rec_len = usize::from(u16::from_be_bytes([buf[i + 3], buf[i + 4]]));
        i += 5;
        if i + rec_len > buf.len() {
            return false;
        }
        i += rec_len;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VisionCommand {
    PaddingContinue = 0x00,

    PaddingEnd = 0x01,

    PaddingDirect = 0x02,
}

impl VisionCommand {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            0x00 => Ok(Self::PaddingContinue),
            0x01 => Ok(Self::PaddingEnd),
            0x02 => Ok(Self::PaddingDirect),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown Vision command byte: {other:#x}"),
            )),
        }
    }
}

pub fn validate_vision_transport(
    flow: &str,
    transport_name: &str,
    tls_or_reality: bool,
) -> Result<()> {
    if !matches!(flow, FLOW_XTLS_RPRX_VISION | "xtls-rprx-vision-udp443") {
        return Ok(());
    }
    if !matches!(transport_name, "tcp" | "raw" | "") {
        return Err(ZurvanError::Protocol(format!(
            "xtls-rprx-vision requires raw TCP transport, cannot pair with '{transport_name}'"
        )));
    }
    if !tls_or_reality {
        return Err(ZurvanError::Protocol(
            "xtls-rprx-vision requires outer TLS or REALITY security".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerTlsState {
    Unknown,
    Handshake,
    ApplicationData,
}

pub fn inspect_inner_tls(buf: &[u8]) -> InnerTlsState {
    let is_app_data = (buf.len() >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03)
        || (buf.len() >= 9
            && buf[0] == 0x14
            && buf[1] == 0x03
            && buf[2] == 0x03
            && buf[3] == 0x00
            && buf[4] == 0x01
            && buf[5] == 0x01
            && buf[6] == 0x17
            && buf[7] == 0x03
            && buf[8] == 0x03);
    if is_app_data {
        InnerTlsState::ApplicationData
    } else if (buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04)
        || (buf.len() == 6
            && buf[0] == 0x14
            && buf[1] == 0x03
            && buf[2] == 0x03
            && buf[3] == 0x00
            && buf[4] == 0x01
            && buf[5] == 0x01)
    {
        InnerTlsState::Handshake
    } else {
        InnerTlsState::Unknown
    }
}

#[derive(Debug)]
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    tls_bypass: Option<TlsDirectBypass>,

    tx_direct: bool,
    tx_pending_tls_direct: bool,
    tx_uuid_sent: bool,
    tx_blocks_padded: u8,
    tx_buf: Vec<u8>,
    tx_pos: usize,

    rx_direct: bool,
    rx_tls13_detected: bool,
    rx_packets_inspected: u8,
    rx_uuid_checked: bool,
    rx_header: [u8; 5],
    rx_header_pos: usize,
    rx_uuid_buf: [u8; 16],
    rx_uuid_pos: usize,
    rx_content_rem: usize,
    rx_padding_rem: usize,
    rx_pending_cmd: Option<VisionCommand>,
}

impl<S> VisionStream<S> {
    pub const fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            tls_bypass: None,
            tx_direct: false,
            tx_pending_tls_direct: false,
            tx_uuid_sent: false,
            tx_blocks_padded: 0,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_direct: false,
            rx_tls13_detected: false,
            rx_packets_inspected: 0,
            rx_uuid_checked: false,
            rx_header: [0; 5],
            rx_header_pos: 0,
            rx_uuid_buf: [0; 16],
            rx_uuid_pos: 0,
            rx_content_rem: 0,
            rx_padding_rem: 0,
            rx_pending_cmd: None,
        }
    }

    #[must_use]
    pub fn with_tls_bypass(mut self, bypass: TlsDirectBypass) -> Self {
        self.tls_bypass = Some(bypass);
        self
    }

    pub const fn is_direct_mode(&self) -> bool {
        self.tx_direct && self.rx_direct
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    #[allow(clippy::too_many_lines)]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_direct {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if this.rx_content_rem > 0 {
                let max_read = this.rx_content_rem.min(buf.remaining());
                let mut sub = buf.take(max_read);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if !this.rx_tls13_detected && this.rx_packets_inspected < 8 && n > 0 {
                            this.rx_packets_inspected = this.rx_packets_inspected.saturating_add(1);
                            if sub
                                .filled()
                                .windows(TLS13_SUPPORTED_VERSIONS_EXT.len())
                                .any(|w| w == TLS13_SUPPORTED_VERSIONS_EXT)
                            {
                                this.rx_tls13_detected = true;
                            }
                        }
                        buf.advance(n);
                        this.rx_content_rem -= n;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            while this.rx_padding_rem > 0 {
                let mut discard = [0_u8; 512];
                let take = this.rx_padding_rem.min(discard.len());
                let mut rbuf = ReadBuf::new(&mut discard[..take]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF while skipping Vision padding",
                            )));
                        }
                        this.rx_padding_rem -= n;
                    }
                }
            }

            if let Some(cmd) = this.rx_pending_cmd.take() {
                match cmd {
                    VisionCommand::PaddingContinue => {}
                    VisionCommand::PaddingEnd => {
                        this.rx_direct = true;
                        continue;
                    }
                    VisionCommand::PaddingDirect => {
                        this.rx_direct = true;
                        if let Some(bypass) = &this.tls_bypass {
                            bypass.enable_rx_direct();
                        }
                        continue;
                    }
                }
            }

            if !this.rx_uuid_checked {
                while this.rx_uuid_pos < 16 {
                    let mut rbuf = ReadBuf::new(&mut this.rx_uuid_buf[this.rx_uuid_pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            this.rx_uuid_pos += n;
                        }
                    }
                }
                if this.rx_uuid_buf != this.uuid {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vision leading UUID mismatch",
                    )));
                }
                this.rx_uuid_checked = true;
            }

            while this.rx_header_pos < 5 {
                let mut rbuf = ReadBuf::new(&mut this.rx_header[this.rx_header_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.rx_header_pos += n;
                    }
                }
            }

            let cmd = VisionCommand::from_byte(this.rx_header[0])?;
            let content_len =
                usize::from(u16::from_be_bytes([this.rx_header[1], this.rx_header[2]]));
            let padding_len =
                usize::from(u16::from_be_bytes([this.rx_header[3], this.rx_header[4]]));
            this.rx_header_pos = 0;
            this.rx_content_rem = content_len;
            this.rx_padding_rem = padding_len;
            this.rx_pending_cmd = Some(cmd);
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        if this.tx_pending_tls_direct {
            this.tx_pending_tls_direct = false;
            if let Some(bypass) = &this.tls_bypass {
                bypass.enable_tx_direct();
            }
        }

        if this.tx_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(u16::MAX as usize);
        let tls_state = inspect_inner_tls(&buf[..chunk_len]);
        this.tx_blocks_padded = this.tx_blocks_padded.saturating_add(1);

        let cmd = match tls_state {
            InnerTlsState::ApplicationData => {
                if !is_complete_tls_app_data_record(&buf[..chunk_len]) && this.tx_blocks_padded < 6
                {
                    VisionCommand::PaddingContinue
                } else {
                    this.tx_direct = true;
                    if this.tls_bypass.is_some()
                        && this.rx_tls13_detected
                        && is_complete_tls_app_data_record(&buf[..chunk_len])
                    {
                        this.tx_pending_tls_direct = true;
                        VisionCommand::PaddingDirect
                    } else {
                        VisionCommand::PaddingEnd
                    }
                }
            }
            InnerTlsState::Handshake if this.tx_blocks_padded < 6 => VisionCommand::PaddingContinue,
            _ => {
                this.tx_direct = true;
                VisionCommand::PaddingEnd
            }
        };

        let pad_len: u16 = if chunk_len < 900 {
            rand::thread_rng().gen_range(128..=512)
        } else {
            rand::thread_rng().gen_range(16..=128)
        };

        let extra_uuid = if this.tx_uuid_sent { 0 } else { 16 };
        this.tx_buf
            .reserve(extra_uuid + 5 + chunk_len + usize::from(pad_len));
        if !this.tx_uuid_sent {
            this.tx_buf.extend_from_slice(&this.uuid);
            this.tx_uuid_sent = true;
        }
        this.tx_buf.push(cmd as u8);
        this.tx_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&pad_len.to_be_bytes());
        this.tx_buf.extend_from_slice(&buf[..chunk_len]);
        let pad_start = this.tx_buf.len();
        this.tx_buf.resize(pad_start + usize::from(pad_len), 0);
        rand::thread_rng().fill_bytes(&mut this.tx_buf[pad_start..]);

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        if this.tx_pos == this.tx_buf.len() {
            this.tx_buf.clear();
            this.tx_pos = 0;
            if this.tx_pending_tls_direct {
                this.tx_pending_tls_direct = false;
                if let Some(bypass) = &this.tls_bypass {
                    bypass.enable_tx_direct();
                }
            }
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero during Vision flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        if this.tx_pending_tls_direct {
            this.tx_pending_tls_direct = false;
            if let Some(bypass) = &this.tls_bypass {
                bypass.enable_tx_direct();
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VisionStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.is_direct_mode() && self.tx_pos == self.tx_buf.len() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn complete_tls_app_data_record_checks_boundaries() {
        let complete = [0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        assert!(is_complete_tls_app_data_record(&complete));

        let truncated = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3];
        assert!(!is_complete_tls_app_data_record(&truncated));

        let ccs_and_complete = [
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x02, 9, 8,
        ];
        assert!(is_complete_tls_app_data_record(&ccs_and_complete));

        let ccs_and_truncated = [
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x04, 9, 8,
        ];
        assert!(!is_complete_tls_app_data_record(&ccs_and_truncated));
    }

    #[tokio::test]
    async fn vision_gates_padding_direct_on_inner_tls13_and_complete_record() {
        let uuid = [0x42_u8; 16];
        let bypass = TlsDirectBypass::default();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let mut vc = VisionStream::new(c_io, uuid).with_tls_bypass(bypass.clone());
        let mut vs = VisionStream::new(s_io, uuid);

        let tls12_sh = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        vs.write_all(&tls12_sh).await.unwrap();
        vs.flush().await.unwrap();
        let mut got = [0_u8; 9];
        vc.read_exact(&mut got).await.unwrap();
        assert_eq!(got, tls12_sh);

        let app = [0x17, 0x03, 0x03, 0x00, 0x04, b't', b'e', b's', b't'];
        vc.write_all(&app).await.unwrap();
        vc.flush().await.unwrap();
        assert!(!bypass.is_tx_direct());

        let bypass13 = TlsDirectBypass::default();
        let (c_io2, s_io2) = tokio::io::duplex(64 * 1024);
        let mut vc2 = VisionStream::new(c_io2, uuid).with_tls_bypass(bypass13.clone());
        let mut vs2 = VisionStream::new(s_io2, uuid);

        let mut tls13_sh = vec![0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x06];
        tls13_sh.extend_from_slice(&TLS13_SUPPORTED_VERSIONS_EXT);
        vs2.write_all(&tls13_sh).await.unwrap();
        vs2.flush().await.unwrap();
        let mut got2 = vec![0_u8; tls13_sh.len()];
        vc2.read_exact(&mut got2).await.unwrap();
        assert_eq!(got2, tls13_sh);

        vc2.write_all(&app).await.unwrap();
        vc2.flush().await.unwrap();
        assert!(bypass13.is_tx_direct());
    }
}
