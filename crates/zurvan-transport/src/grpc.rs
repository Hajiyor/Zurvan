use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use http::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};

pub fn encode_grpc_gun_frame(payload: &[u8]) -> Bytes {
    let mut varint = [0_u8; 10];
    let vlen = encode_varint(payload.len() as u64, &mut varint);
    let msg_len = 1 + vlen + payload.len();

    let mut out = BytesMut::with_capacity(5 + msg_len);
    out.put_u8(0x00);
    out.put_u32(msg_len as u32);
    out.put_u8(0x0A);
    out.put_slice(&varint[..vlen]);
    out.put_slice(payload);
    out.freeze()
}

pub fn encode_grpc_gun_frame_gzip(payload: &[u8]) -> Result<Bytes> {
    let mut varint = [0_u8; 10];
    let vlen = encode_varint(payload.len() as u64, &mut varint);
    let mut proto = Vec::with_capacity(1 + vlen + payload.len());
    proto.push(0x0A);
    proto.extend_from_slice(&varint[..vlen]);
    proto.extend_from_slice(payload);

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&proto).map_err(ZurvanError::Io)?;
    let compressed = enc.finish().map_err(ZurvanError::Io)?;

    let mut out = BytesMut::with_capacity(5 + compressed.len());
    out.put_u8(0x01);
    out.put_u32(compressed.len() as u32);
    out.put_slice(&compressed);
    Ok(out.freeze())
}

pub fn decode_grpc_gun_frame(buf: &mut BytesMut) -> Result<Option<Bytes>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let compressed_flag = buf[0];
    if compressed_flag != 0x00 && compressed_flag != 0x01 {
        return Err(ZurvanError::Protocol(format!(
            "invalid gRPC compression flag: {compressed_flag:#x}"
        )));
    }
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if msg_len > 4 * 1024 * 1024 {
        return Err(ZurvanError::Protocol(
            "gRPC frame exceeds 4 MiB bound".to_owned(),
        ));
    }
    if buf.len() < 5 + msg_len {
        return Ok(None);
    }

    let frame = buf.split_to(5 + msg_len);
    let decompressed: Vec<u8>;
    let proto: &[u8] = if compressed_flag == 0x01 {
        let dec = GzDecoder::new(&frame[5..]);
        let mut tmp = Vec::new();
        dec.take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut tmp)
            .map_err(|e| ZurvanError::Protocol(format!("gRPC gzip decompress failed: {e}")))?;
        if tmp.len() > 4 * 1024 * 1024 {
            return Err(ZurvanError::Protocol(
                "decompressed gRPC frame exceeds 4 MiB bound".to_owned(),
            ));
        }
        decompressed = tmp;
        &decompressed
    } else {
        &frame[5..]
    };
    if proto.is_empty() || proto[0] != 0x0A {
        return Err(ZurvanError::Protocol(
            "invalid gRPC gun protobuf tag".to_owned(),
        ));
    }
    let (data_len, consumed) = decode_varint(&proto[1..])?;
    let start = 1 + consumed;
    let end = start + usize::try_from(data_len).unwrap_or(0);
    if end > proto.len() {
        return Err(ZurvanError::Protocol(
            "truncated gRPC gun protobuf payload".to_owned(),
        ));
    }
    Ok(Some(Bytes::copy_from_slice(&proto[start..end])))
}

#[derive(Debug)]
pub struct GrpcH2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    plain_in: Bytes,
    pending_out: Bytes,
    pending_plain_len: usize,
}

impl GrpcH2Stream {
    pub async fn connect<S: ProxyStream>(io: S, host: &str, service_name: &str) -> Result<Self> {
        let (mut client, conn) = h2::client::handshake(io)
            .await
            .map_err(|err| ZurvanError::Protocol(format!("h2 client handshake: {err}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("POST")
            .uri(format!("https://{host}/{service_name}/Tun"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|err| ZurvanError::Protocol(format!("gRPC request build: {err}")))?;

        let (resp_fut, send) = client
            .send_request(req, false)
            .map_err(|err| ZurvanError::Protocol(format!("h2 send_request: {err}")))?;
        let resp = resp_fut
            .await
            .map_err(|err| ZurvanError::Protocol(format!("h2 response: {err}")))?;
        if resp.status() != http::StatusCode::OK {
            return Err(ZurvanError::Protocol(format!(
                "gRPC server returned HTTP {}",
                resp.status()
            )));
        }

        Ok(Self {
            send,
            recv: resp.into_body(),
            raw_in: BytesMut::with_capacity(8192),
            plain_in: Bytes::new(),
            pending_out: Bytes::new(),
            pending_plain_len: 0,
        })
    }

    pub async fn accept_one<S: ProxyStream>(io: S) -> Result<(String, Self)> {
        let mut server = h2::server::handshake(io)
            .await
            .map_err(|err| ZurvanError::Protocol(format!("h2 server handshake: {err}")))?;
        let Some(next) = server.accept().await else {
            return Err(ZurvanError::Closed(
                "h2 connection closed before gRPC request",
            ));
        };
        let (req, mut respond) =
            next.map_err(|err| ZurvanError::Protocol(format!("h2 accept: {err}")))?;
        let path = req.uri().path().to_owned();

        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .map_err(|err| ZurvanError::Protocol(format!("gRPC response build: {err}")))?;
        let send = respond
            .send_response(resp, false)
            .map_err(|err| ZurvanError::Protocol(format!("h2 send_response: {err}")))?;

        tokio::spawn(async move {
            while let Some(Ok((_req, mut extra_respond))) = server.accept().await {
                extra_respond.send_reset(h2::Reason::REFUSED_STREAM);
            }
        });

        Ok((
            path,
            Self {
                send,
                recv: req.into_body(),
                raw_in: BytesMut::with_capacity(8192),
                plain_in: Bytes::new(),
                pending_out: Bytes::new(),
                pending_plain_len: 0,
            },
        ))
    }
}

impl AsyncRead for GrpcH2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plain_in.is_empty() {
                let n = this.plain_in.len().min(buf.remaining());
                buf.put_slice(&this.plain_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match decode_grpc_gun_frame(&mut this.raw_in) {
                Ok(Some(payload)) => {
                    this.plain_in = payload;
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                }
            }

            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    this.raw_in.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for GrpcH2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_out.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(16 * 1024);
            this.pending_out = encode_grpc_gun_frame(&buf[..take]);
            this.pending_plain_len = take;
        }
        while !this.pending_out.is_empty() {
            let want = this.pending_out.len().min(16 * 1024);
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC h2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let send_len = cap.min(want);
                    let chunk = this.pending_out.split_to(send_len);
                    this.send
                        .send_data(chunk, false)
                        .map_err(io::Error::other)?;
                }
            }
        }
        let written = this.pending_plain_len;
        this.pending_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.pending_out.is_empty() {
            let want = this.pending_out.len().min(16 * 1024);
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC h2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let send_len = cap.min(want);
                    let chunk = this.pending_out.split_to(send_len);
                    this.send
                        .send_data(chunk, false)
                        .map_err(io::Error::other)?;
                }
            }
        }
        this.pending_plain_len = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let _ = self.get_mut().send.send_trailers(trailers);
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for GrpcH2Stream {}

fn encode_varint(mut val: u64, out: &mut [u8; 10]) -> usize {
    let mut idx = 0;
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out[idx] = b;
        idx += 1;
        if val == 0 {
            return idx;
        }
    }
}

fn decode_varint(data: &[u8]) -> Result<(u64, usize)> {
    let mut val = 0_u64;
    for (idx, &b) in data.iter().take(10).enumerate() {
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
    }
    Err(ZurvanError::Protocol(
        "invalid gRPC protobuf varint".to_owned(),
    ))
}
