use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::{blake3_hash, constant_time_eq};

pub const HY2_TCP_REQUEST_TYPE: u64 = 0x401;

pub const HY2_AUTH_STATUS_OK: u16 = 233;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hysteria2Masquerade {
    StringBody {
        status: u16,
        content_type: String,
        body: String,
    },
    StaticDir {
        root: String,
    },
    ReverseProxy {
        target_url: String,
    },
}

#[derive(Debug, Clone)]
pub struct SalamanderObfuscator {
    password: Vec<u8>,
}

impl SalamanderObfuscator {
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

    pub fn obfuscate(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut salt = [0_u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = self.derive_key(&salt);

        let mut out = Vec::with_capacity(8 + plaintext.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ key[i % key.len()]);
        }
        out
    }

    pub fn deobfuscate(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < 8 {
            return None;
        }
        let key = self.derive_key(&wire[..8]);
        let mut out = Vec::with_capacity(wire.len() - 8);
        for (i, &b) in wire[8..].iter().enumerate() {
            out.push(b ^ key[i % key.len()]);
        }
        Some(out)
    }

    fn derive_key(&self, salt: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(self.password.len() + salt.len());
        input.extend_from_slice(&self.password);
        input.extend_from_slice(salt);
        blake3_hash(&input)
    }
}

#[derive(Debug)]
pub struct PortHopper {
    start_port: u16,
    end_port: u16,
    interval: Duration,
    current_port: AtomicU16,
    last_hop: std::sync::Mutex<Instant>,
}

impl PortHopper {
    pub fn new(start_port: u16, end_port: u16, interval: Duration) -> Self {
        let (lo, hi) = if start_port <= end_port {
            (start_port, end_port)
        } else {
            (end_port, start_port)
        };
        let initial = rand::thread_rng().gen_range(lo..=hi);
        Self {
            start_port: lo,
            end_port: hi,
            interval,
            current_port: AtomicU16::new(initial),
            last_hop: std::sync::Mutex::new(Instant::now()),
        }
    }

    pub fn current_or_hop(&self) -> u16 {
        if let Ok(mut last) = self.last_hop.lock()
            && last.elapsed() >= self.interval
        {
            let next = rand::thread_rng().gen_range(self.start_port..=self.end_port);
            self.current_port.store(next, Ordering::Relaxed);
            *last = Instant::now();
            return next;
        }
        self.current_port.load(Ordering::Relaxed)
    }

    pub fn force_hop(&self) -> u16 {
        let next = rand::thread_rng().gen_range(self.start_port..=self.end_port);
        self.current_port.store(next, Ordering::Relaxed);
        if let Ok(mut last) = self.last_hop.lock() {
            *last = Instant::now();
        }
        next
    }
}

pub fn verify_hy2_auth(offered: &str, expected_password: &str) -> bool {
    constant_time_eq(offered.as_bytes(), expected_password.as_bytes())
}

pub async fn write_hy2_tcp_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    address: &str,
    padding_len: usize,
) -> Result<()> {
    let mut buf = Vec::with_capacity(16 + address.len() + padding_len);
    encode_quic_varint(HY2_TCP_REQUEST_TYPE, &mut buf);
    encode_quic_varint(address.len() as u64, &mut buf);
    buf.extend_from_slice(address.as_bytes());
    encode_quic_varint(padding_len as u64, &mut buf);
    let start = buf.len();
    buf.resize(start + padding_len, 0);
    rand::thread_rng().fill_bytes(&mut buf[start..]);
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn read_hy2_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let req_type = read_quic_varint(reader).await?;
    if req_type != HY2_TCP_REQUEST_TYPE {
        return Err(ZurvanError::Protocol(format!(
            "unexpected Hysteria 2 stream type: {req_type:#x}"
        )));
    }
    let addr_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 address length overflow".to_owned()))?;
    if addr_len == 0 || addr_len > 2048 {
        return Err(ZurvanError::Protocol(
            "invalid Hysteria 2 address length".to_owned(),
        ));
    }
    let mut addr_bytes = vec![0_u8; addr_len];
    reader.read_exact(&mut addr_bytes).await?;
    let pad_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 padding length overflow".to_owned()))?;
    if pad_len > 4096 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 padding exceeds 4 KiB".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    String::from_utf8(addr_bytes)
        .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 Hysteria 2 address".to_owned()))
}

pub async fn write_hy2_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ok: bool,
    message: &str,
) -> Result<()> {
    let mut buf = Vec::with_capacity(8 + message.len());
    buf.push(u8::from(!ok));
    encode_quic_varint(message.len() as u64, &mut buf);
    buf.extend_from_slice(message.as_bytes());
    encode_quic_varint(0, &mut buf);
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn read_hy2_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let status = reader.read_u8().await?;
    let msg_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 message length overflow".to_owned()))?;
    if msg_len > 16_384 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 response message exceeds 16 KiB limit".to_owned(),
        ));
    }
    let mut msg = vec![0_u8; msg_len];
    if msg_len > 0 {
        reader.read_exact(&mut msg).await?;
    }
    let pad_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 resp padding overflow".to_owned()))?;
    if pad_len > 65_536 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 response padding exceeds 64 KiB limit".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut remaining = pad_len;
        let mut discard = [0_u8; 4096];
        while remaining > 0 {
            let chunk = remaining.min(discard.len());
            reader.read_exact(&mut discard[..chunk]).await?;
            remaining -= chunk;
        }
    }
    if status == 0 {
        Ok(())
    } else {
        Err(ZurvanError::Protocol(format!(
            "Hysteria 2 server error ({status}): {}",
            String::from_utf8_lossy(&msg)
        )))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpFragment {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: String,
    pub payload: Bytes,
}

pub fn fragment_hy2_udp(
    session_id: u32,
    packet_id: u16,
    address: &str,
    payload: &[u8],
    max_datagram_len: usize,
) -> Result<Vec<Bytes>> {
    let header_overhead = 8 + 2 + address.len();
    let max_chunk = max_datagram_len.saturating_sub(header_overhead).max(64);
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk).collect()
    };
    let frag_count = u8::try_from(chunks.len()).map_err(|_| {
        ZurvanError::Protocol("Hysteria 2 UDP payload requires >255 fragments".to_owned())
    })?;

    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut buf = BytesMut::with_capacity(header_overhead + chunk.len());
        buf.put_u32(session_id);
        buf.put_u16(packet_id);
        buf.put_u8(idx as u8);
        buf.put_u8(frag_count);
        let mut var = Vec::with_capacity(4);
        encode_quic_varint(address.len() as u64, &mut var);
        buf.put_slice(&var);
        buf.put_slice(address.as_bytes());
        buf.put_slice(chunk);
        out.push(buf.freeze());
    }
    Ok(out)
}

pub fn decode_hy2_udp_fragment(raw: &[u8]) -> Result<Hy2UdpFragment> {
    if raw.len() < 9 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 UDP datagram too short".to_owned(),
        ));
    }
    let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_id = raw[6];
    let frag_count = raw[7];
    let (addr_len, consumed) = decode_quic_varint_slice(&raw[8..])?;
    let addr_len = usize::try_from(addr_len)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 UDP addr len overflow".to_owned()))?;
    let addr_start = 8 + consumed;
    let addr_end = addr_start + addr_len;
    if addr_end > raw.len() {
        return Err(ZurvanError::Protocol(
            "truncated Hysteria 2 UDP address".to_owned(),
        ));
    }
    let address = std::str::from_utf8(&raw[addr_start..addr_end])
        .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 Hysteria 2 UDP address".to_owned()))?
        .to_owned();
    Ok(Hy2UdpFragment {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        address,
        payload: Bytes::copy_from_slice(&raw[addr_end..]),
    })
}

type ReassemblySlot = (u8, String, BTreeMap<u8, Bytes>, std::time::Instant);

const HY2_REASSEMBLY_TTL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug)]
pub struct Hy2UdpReassembler {
    max_in_flight: usize,
    in_flight: DashMap<(u32, u16), ReassemblySlot>,
}

impl Hy2UdpReassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(16),
            in_flight: DashMap::new(),
        }
    }

    pub fn push(&self, frag: Hy2UdpFragment) -> Option<(String, Bytes)> {
        if frag.frag_count == 0 || frag.frag_id >= frag.frag_count {
            return None;
        }
        if frag.frag_count == 1 {
            return Some((frag.address, frag.payload));
        }
        let now = std::time::Instant::now();
        let key = (frag.session_id, frag.packet_id);
        if !self.in_flight.contains_key(&key) && self.in_flight.len() >= self.max_in_flight {
            self.in_flight
                .retain(|_, slot| now.saturating_duration_since(slot.3) < HY2_REASSEMBLY_TTL);
            if self.in_flight.len() >= self.max_in_flight {
                return None;
            }
        }
        let mut complete = false;
        {
            let mut entry = self
                .in_flight
                .entry(key)
                .or_insert_with(|| (frag.frag_count, frag.address.clone(), BTreeMap::new(), now));
            if entry.0 != frag.frag_count {
                return None;
            }
            entry.2.insert(frag.frag_id, frag.payload);
            if entry.2.len() == usize::from(entry.0) {
                complete = true;
            }
        }
        if complete && let Some((_, (_, addr, parts, _))) = self.in_flight.remove(&key) {
            let total: usize = parts.values().map(Bytes::len).sum();
            let mut combined = BytesMut::with_capacity(total);
            for part in parts.into_values() {
                combined.put_slice(&part);
            }
            return Some((addr, combined.freeze()));
        }
        None
    }
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn decode_quic_varint_slice(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| ZurvanError::Protocol("empty QUIC varint".to_owned()))?;
    let len = 1_usize << (first >> 6);
    if buf.len() < len {
        return Err(ZurvanError::Protocol("truncated QUIC varint".to_owned()));
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

async fn read_quic_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1_usize << (first >> 6);
    let mut val = u64::from(first & 0x3F);
    for _ in 1..len {
        let b = reader.read_u8().await?;
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

#[derive(Debug, Clone)]
pub struct Hysteria2OutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub server_name: String,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
    pub obfs_password: Option<String>,
    pub hop_ports: Vec<u16>,
    pub hop_interval: std::time::Duration,
    pub connect_timeout: std::time::Duration,
}

fn encode_h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_quic_varint(frame_type, &mut out);
    encode_quic_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn encode_qpack_literal_header(name: &str, value: &str, out: &mut Vec<u8>) {
    let name_bytes = name.as_bytes();
    let val_bytes = value.as_bytes();
    encode_qpack_prefixed_int(0x20, 3, name_bytes.len() as u64, out);
    out.extend_from_slice(name_bytes);
    encode_qpack_prefixed_int(0x00, 7, val_bytes.len() as u64, out);
    out.extend_from_slice(val_bytes);
}

fn encode_qpack_prefixed_int(prefix_mask: u8, prefix_bits: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix = (1_u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

pub fn encode_h3_settings_stream() -> Vec<u8> {
    let mut payload = Vec::with_capacity(8);
    encode_quic_varint(0x33, &mut payload);
    encode_quic_varint(1, &mut payload);
    let mut out = vec![0x00];
    out.extend_from_slice(&encode_h3_frame(0x04, &payload));
    out
}

#[allow(clippy::unreadable_literal)]
const HPACK_HUFFMAN_CODES: [(u32, u8); 128] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
];

fn decode_hpack_huffman_ascii(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    for &byte in src {
        acc = (acc << 8) | u64::from(byte);
        bits += 8;
        while bits >= 5 {
            let mut matched = false;
            for (sym, &(code, len)) in HPACK_HUFFMAN_CODES.iter().enumerate() {
                if len <= bits {
                    let shift = bits - len;
                    let candidate = ((acc >> shift) & ((1_u64 << len) - 1)) as u32;
                    if candidate == code {
                        out.push(sym as u8);
                        bits -= len;
                        acc &= (1_u64 << bits).saturating_sub(1);
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
    }
    if bits <= 7 && (bits == 0 || acc == ((1_u64 << bits) - 1)) {
        Some(out)
    } else {
        None
    }
}

fn decode_qpack_prefixed_int(data: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *data.first()?;
    let mask = ((1_u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Some((val, 1));
    }
    let mut shift = 0_u32;
    let mut idx = 1;
    while let Some(&b) = data.get(idx) {
        idx += 1;
        val = val.checked_add(usize::from(b & 0x7F).checked_shl(shift)?)?;
        if (b & 0x80) == 0 {
            return Some((val, idx));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    None
}

fn decode_qpack_string(data: &[u8], prefix_bits: u8) -> Option<(String, usize)> {
    let first = *data.first()?;
    let huffman = (first & (1_u8 << prefix_bits)) != 0;
    let (len, hdr_len) = decode_qpack_prefixed_int(data, prefix_bits)?;
    let end = hdr_len.checked_add(len)?;
    let slice = data.get(hdr_len..end)?;
    let bytes = if huffman {
        decode_hpack_huffman_ascii(slice)?
    } else {
        slice.to_vec()
    };
    let s = String::from_utf8(bytes).ok()?;
    Some((s, end))
}

fn decode_qpack_header_value(frame: &[u8], target_name: &str) -> Option<String> {
    let (frame_type, consumed_t) = decode_quic_varint_slice(frame).ok()?;
    if frame_type != 0x01 {
        return None;
    }
    let (frame_len, consumed_l) = decode_quic_varint_slice(&frame[consumed_t..]).ok()?;
    let start = consumed_t + consumed_l;
    let body_len = usize::try_from(frame_len).ok()?;
    let end = start.checked_add(body_len)?;
    let block = frame.get(start..end)?;
    if block.len() < 2 {
        return None;
    }
    let (_, c1) = decode_qpack_prefixed_int(block, 8)?;
    let (_, c2) = decode_qpack_prefixed_int(block.get(c1..)?, 7)?;
    let mut pos = c1 + c2;
    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            let (idx, n) = decode_qpack_prefixed_int(&block[pos..], 6)?;
            pos += n;
            if target_name.eq_ignore_ascii_case(":status") {
                let status = match idx {
                    24 => Some("103"),
                    25 => Some("200"),
                    26 => Some("304"),
                    27 => Some("404"),
                    28 => Some("503"),
                    63 => Some("100"),
                    64 => Some("204"),
                    65 => Some("206"),
                    66 => Some("302"),
                    67 => Some("400"),
                    68 => Some("403"),
                    69 => Some("421"),
                    70 => Some("425"),
                    71 => Some("500"),
                    _ => None,
                };
                if let Some(s) = status {
                    return Some(s.to_owned());
                }
            }
        } else if (b & 0x40) != 0 {
            let (_, n1) = decode_qpack_prefixed_int(&block[pos..], 4)?;
            pos += n1;
            let (_, n2) = decode_qpack_string(block.get(pos..)?, 7)?;
            pos += n2;
        } else if (b & 0x20) != 0 {
            let (name, n1) = decode_qpack_string(&block[pos..], 3)?;
            pos += n1;
            let (val, n2) = decode_qpack_string(block.get(pos..)?, 7)?;
            pos += n2;
            if name.eq_ignore_ascii_case(target_name) {
                return Some(val);
            }
        } else if (b & 0x10) != 0 {
            let (_, n) = decode_qpack_prefixed_int(&block[pos..], 4)?;
            pos += n;
        } else {
            let (name_idx, n1) = decode_qpack_prefixed_int(&block[pos..], 3)?;
            pos += n1;
            let (val, n2) = decode_qpack_string(block.get(pos..)?, 7)?;
            pos += n2;
            if target_name.eq_ignore_ascii_case(":status") && matches!(name_idx, 24..=28 | 63..=71)
            {
                return Some(val);
            }
        }
    }
    None
}

pub fn extract_hy2_auth_password(frame: &[u8]) -> Option<String> {
    decode_qpack_header_value(frame, "hysteria-auth")
}

pub fn encode_hy2_h3_auth_request(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut header_block = Vec::with_capacity(128 + password.len());
    header_block.push(0x00);
    header_block.push(0x00);
    header_block.push(0xC0 | 0x14);
    header_block.push(0xC0 | 0x17);
    encode_qpack_literal_header(":authority", "hysteria", &mut header_block);
    encode_qpack_literal_header(":path", "/auth", &mut header_block);
    encode_qpack_literal_header("hysteria-auth", password, &mut header_block);
    encode_qpack_literal_header("hysteria-cc-rx", &rx_bps.to_string(), &mut header_block);
    let pad_len = rand::thread_rng().gen_range(64..=128);
    let pad: String = (0..pad_len).map(|_| 'a').collect();
    encode_qpack_literal_header("hysteria-padding", &pad, &mut header_block);
    encode_h3_frame(0x01, &header_block)
}

pub fn encode_hy2_h3_auth_response(status: u16, udp_enabled: bool, rx_bps: u64) -> Vec<u8> {
    let mut header_block = Vec::with_capacity(96);
    header_block.push(0x00);
    header_block.push(0x00);
    encode_qpack_literal_header(":status", &status.to_string(), &mut header_block);
    encode_qpack_literal_header(
        "hysteria-udp",
        if udp_enabled { "true" } else { "false" },
        &mut header_block,
    );
    encode_qpack_literal_header("hysteria-cc-rx", &rx_bps.to_string(), &mut header_block);
    encode_h3_frame(0x01, &header_block)
}

pub fn verify_hy2_h3_auth_response(raw: &[u8]) -> Result<()> {
    let (frame_type, _) = decode_quic_varint_slice(raw)?;
    if frame_type != 0x01 {
        return Err(ZurvanError::Protocol(format!(
            "unexpected Hysteria2 auth HTTP/3 frame type: {frame_type:#x}"
        )));
    }
    match decode_qpack_header_value(raw, ":status").as_deref() {
        Some("233") => Ok(()),
        Some(other) => Err(ZurvanError::Protocol(format!(
            "Hysteria2 server rejected /auth handshake (status {other}, expected 233)"
        ))),
        None => Err(ZurvanError::Protocol(
            "Hysteria2 /auth response missing HTTP/3 :status header".to_owned(),
        )),
    }
}

type Hy2UdpRx = tokio::sync::mpsc::Receiver<(Bytes, String)>;
type Hy2UdpTx = tokio::sync::mpsc::Sender<(Bytes, String)>;

struct Hy2Session {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    udp_sessions: std::sync::Arc<DashMap<u32, Hy2UdpTx>>,
    udp_demux_task: tokio::task::JoinHandle<()>,
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        self.udp_demux_task.abort();
    }
}

impl std::fmt::Debug for Hy2Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2Session")
            .field("remote", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

fn parse_hy2_address(s: &str) -> Result<zurvan_common::Address> {
    if let Ok(sock) = s.parse::<std::net::SocketAddr>() {
        return Ok(zurvan_common::Address::from_socket_addr(sock));
    }
    let (host, port_s) = s
        .rsplit_once(':')
        .ok_or_else(|| ZurvanError::InvalidAddress(format!("invalid Hysteria2 addr '{s}'")))?;
    let port: u16 = port_s
        .parse()
        .map_err(|_| ZurvanError::InvalidAddress(format!("invalid Hysteria2 port '{port_s}'")))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        Ok(zurvan_common::Address::from_ip(ip, port))
    } else {
        Ok(zurvan_common::Address::from_domain(
            host_clean.to_owned(),
            port,
        ))
    }
}

#[derive(Debug)]
pub struct Hy2UdpPacketConn {
    conn: quinn::Connection,
    session_id: u32,
    next_packet_id: AtomicU16,
    rx: tokio::sync::Mutex<Hy2UdpRx>,
    udp_sessions: std::sync::Arc<DashMap<u32, Hy2UdpTx>>,
    local_addr: std::net::SocketAddr,
}

impl Drop for Hy2UdpPacketConn {
    fn drop(&mut self) {
        self.udp_sessions.remove(&self.session_id);
    }
}

impl Hy2UdpPacketConn {
    fn new(
        conn: quinn::Connection,
        session_id: u32,
        rx: Hy2UdpRx,
        udp_sessions: std::sync::Arc<DashMap<u32, Hy2UdpTx>>,
    ) -> Self {
        let local_addr =
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
        Self {
            conn,
            session_id,
            next_packet_id: AtomicU16::new(1),
            rx: tokio::sync::Mutex::new(rx),
            udp_sessions,
            local_addr,
        }
    }
}

impl zurvan_common::PacketConn for Hy2UdpPacketConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> zurvan_common::BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (payload, addr_str) = rx
                .recv()
                .await
                .ok_or(ZurvanError::Closed("Hysteria2 UDP session closed"))?;
            let addr = parse_hy2_address(&addr_str)?;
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
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let pkt_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
            let frags =
                fragment_hy2_udp(self.session_id, pkt_id, &target.to_string(), buf, max_dgram)?;
            for frag in frags {
                self.conn
                    .send_datagram(frag)
                    .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 UDP send: {e}")))?;
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.udp_sessions.remove(&self.session_id);
            Ok(())
        })
    }
}

#[derive(Debug)]
pub struct Hysteria2Outbound {
    config: Hysteria2OutboundConfig,
    insecure: bool,
    alpn: Vec<Vec<u8>>,
    session: tokio::sync::Mutex<Option<std::sync::Arc<Hy2Session>>>,
    next_udp_session: std::sync::atomic::AtomicU32,
}

impl Hysteria2Outbound {
    pub fn new(config: Hysteria2OutboundConfig) -> Self {
        Self {
            config,
            insecure: false,
            alpn: vec![b"h3".to_vec()],
            session: tokio::sync::Mutex::new(None),
            next_udp_session: std::sync::atomic::AtomicU32::new(1),
        }
    }

    #[must_use]
    pub const fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<Vec<u8>>) -> Self {
        if !alpn.is_empty() {
            self.alpn = alpn;
        }
        self
    }

    async fn connect_fresh_session(&self) -> Result<std::sync::Arc<Hy2Session>> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use zurvan_transport::{QuicCongestionControl, QuicOptions, bind_quic_client};

        let remote_addr =
            tokio::net::lookup_host((self.config.server.as_str(), self.config.server_port))
                .await?
                .next()
                .ok_or_else(|| {
                    ZurvanError::InvalidAddress(format!(
                        "failed to resolve Hysteria2 server '{}:{}'",
                        self.config.server, self.config.server_port
                    ))
                })?;

        if self.insecure {
            tracing::warn!(
                tag = %self.config.tag,
                "Hysteria2 insecure TLS mode requested; bind_quic_client does not yet expose skip-verify"
            );
        }
        let cc = if let Some(mbps) = self.config.up_mbps {
            QuicCongestionControl::Brutal {
                target_bps: mbps.saturating_mul(125_000),
            }
        } else {
            QuicCongestionControl::Bbr
        };
        let quic_opts = QuicOptions {
            congestion: cc,
            alpn: self.alpn.clone(),
            salamander_password: self.config.obfs_password.clone(),
            hop_ports: self.config.hop_ports.clone(),
            hop_interval: self.config.hop_interval,
            logical_server_port: self.config.server_port,
            ..QuicOptions::default()
        };
        let bind_addr = if remote_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let endpoint = bind_quic_client(bind_addr, None, &quic_opts)?;
        let sni = if self.config.server_name.is_empty() {
            self.config.server.as_str()
        } else {
            self.config.server_name.as_str()
        };

        let connecting = endpoint
            .connect(remote_addr, sni)
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 QUIC connect: {e}")))?;
        let conn = tokio::time::timeout(self.config.connect_timeout, connecting)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "hysteria2 quic handshake",
                duration: self.config.connect_timeout,
            })?
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 QUIC handshake: {e}")))?;

        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_uni control: {e}")))?;
        let settings_stream = encode_h3_settings_stream();
        ctrl.write_all(&settings_stream)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 write settings: {e}")))?;

        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_bi auth: {e}")))?;
        let rx_bps = self.config.down_mbps.unwrap_or(0).saturating_mul(125_000);
        let auth_req = encode_hy2_h3_auth_request(&self.config.password, rx_bps);
        auth_send
            .write_all(&auth_req)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 write auth: {e}")))?;
        let _ = auth_send.finish();

        let auth_resp =
            tokio::time::timeout(self.config.connect_timeout, auth_recv.read_to_end(8192))
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "hysteria2 auth response",
                    duration: self.config.connect_timeout,
                })?
                .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 read auth response: {e}")))?;
        verify_hy2_h3_auth_response(&auth_resp)?;

        let udp_sessions: std::sync::Arc<DashMap<u32, Hy2UdpTx>> =
            std::sync::Arc::new(DashMap::new());
        let demux_sessions = std::sync::Arc::clone(&udp_sessions);
        let demux_conn = conn.clone();
        let udp_demux_task = tokio::spawn(async move {
            let reassembler = Hy2UdpReassembler::new(256);
            while let Ok(dgram) = demux_conn.read_datagram().await {
                let Ok(frag) = decode_hy2_udp_fragment(&dgram) else {
                    continue;
                };
                let sid = frag.session_id;
                if let Some((addr_str, payload)) = reassembler.push(frag)
                    && let Some(tx) = demux_sessions.get(&sid)
                {
                    let _ = tx.try_send((payload, addr_str));
                }
            }
        });

        Ok(std::sync::Arc::new(Hy2Session {
            _endpoint: endpoint,
            conn,
            udp_sessions,
            udp_demux_task,
        }))
    }

    async fn get_or_connect_session(&self) -> Result<(std::sync::Arc<Hy2Session>, bool)> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard
            && existing.conn.close_reason().is_none()
        {
            return Ok((std::sync::Arc::clone(existing), true));
        }
        let fresh = self.connect_fresh_session().await?;
        *guard = Some(std::sync::Arc::clone(&fresh));
        drop(guard);
        Ok((fresh, false))
    }

    async fn invalidate_session(&self, failed: &std::sync::Arc<Hy2Session>) {
        let mut guard = self.session.lock().await;
        if guard.as_ref().is_some_and(|cur| {
            std::sync::Arc::ptr_eq(cur, failed) || cur.conn.close_reason().is_some()
        }) {
            *guard = None;
        }
    }

    async fn open_tcp_on(
        session: &Hy2Session,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (send, recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_bi: {e}")))?;
        let mut bi = zurvan_transport::QuicBiStream::new(send, recv);
        write_hy2_tcp_request(&mut bi, &meta.destination.to_string(), 16).await?;
        read_hy2_tcp_response(&mut bi).await?;
        Ok(Box::new(bi))
    }

    async fn dial_tcp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (session, reused) = self.get_or_connect_session().await?;
        match Self::open_tcp_on(&session, meta).await {
            Ok(stream) => Ok(stream),
            Err(first_err) if reused => {
                self.invalidate_session(&session).await;
                let (fresh, _) = self.get_or_connect_session().await?;
                Self::open_tcp_on(&fresh, meta).await.map_err(|_| first_err)
            }
            Err(err) => {
                self.invalidate_session(&session).await;
                Err(err)
            }
        }
    }

    async fn dial_udp_inner(&self) -> Result<zurvan_common::BoxedPacketConn> {
        let (session, _) = self.get_or_connect_session().await?;
        let session_id = self.next_udp_session.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::mpsc::channel(128);
        session.udp_sessions.insert(session_id, tx);
        Ok(Box::new(Hy2UdpPacketConn::new(
            session.conn.clone(),
            session_id,
            rx,
            std::sync::Arc::clone(&session.udp_sessions),
        )))
    }
}

impl zurvan_common::Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move { self.dial_udp_inner().await })
    }
}
