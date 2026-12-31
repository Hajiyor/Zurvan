use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use rand::RngCore as _;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use zurvan_common::{Address, BoxedStream, Dialer, Result, ZurvanError};
use zurvan_crypto::X25519Keypair;

use super::control::{DerpNode, parse_control_url};

pub const DERP_FRAME_SERVER_KEY: u8 = 0x01;
pub const DERP_FRAME_CLIENT_INFO: u8 = 0x02;
pub const DERP_FRAME_SERVER_INFO: u8 = 0x03;
pub const DERP_FRAME_SEND_PACKET: u8 = 0x04;
pub const DERP_FRAME_RECV_PACKET: u8 = 0x05;
pub const DERP_FRAME_KEEP_ALIVE: u8 = 0x06;
pub const DERP_FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const DERP_FRAME_PEER_GONE: u8 = 0x08;
pub const DERP_FRAME_PEER_PRESENT: u8 = 0x09;
pub const DERP_FRAME_PING: u8 = 0x12;
pub const DERP_FRAME_PONG: u8 = 0x13;

pub const DERP_MAGIC: [u8; 8] = *b"DERP\x81\x9f\x94\x91";

const MAX_DERP_FRAME_LEN: usize = 1024 * 1024;
const SALSA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerpFrame {
    ServerKey([u8; 32]),
    ClientInfo {
        node_key: [u8; 32],
        payload: Vec<u8>,
    },
    ServerInfo(Vec<u8>),
    SendPacket {
        dst_key: [u8; 32],
        payload: Vec<u8>,
    },
    RecvPacket {
        src_key: [u8; 32],
        payload: Vec<u8>,
    },
    KeepAlive,
    NotePreferred(bool),
    PeerGone([u8; 32]),
    PeerPresent([u8; 32]),
    Ping([u8; 8]),
    Pong([u8; 8]),
}

pub fn encode_derp_frame(frame: &DerpFrame) -> Result<Vec<u8>> {
    let (kind, body): (u8, Vec<u8>) = match frame {
        DerpFrame::ServerKey(k) => {
            let mut b = Vec::with_capacity(40);
            b.extend_from_slice(&DERP_MAGIC);
            b.extend_from_slice(k);
            (DERP_FRAME_SERVER_KEY, b)
        }
        DerpFrame::ClientInfo { node_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(node_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_CLIENT_INFO, b)
        }
        DerpFrame::ServerInfo(info) => (DERP_FRAME_SERVER_INFO, info.clone()),
        DerpFrame::SendPacket { dst_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(dst_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_SEND_PACKET, b)
        }
        DerpFrame::RecvPacket { src_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(src_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_RECV_PACKET, b)
        }
        DerpFrame::KeepAlive => (DERP_FRAME_KEEP_ALIVE, Vec::new()),
        DerpFrame::NotePreferred(pref) => (DERP_FRAME_NOTE_PREFERRED, vec![u8::from(*pref)]),
        DerpFrame::PeerGone(k) => (DERP_FRAME_PEER_GONE, k.to_vec()),
        DerpFrame::PeerPresent(k) => (DERP_FRAME_PEER_PRESENT, k.to_vec()),
        DerpFrame::Ping(data) => (DERP_FRAME_PING, data.to_vec()),
        DerpFrame::Pong(data) => (DERP_FRAME_PONG, data.to_vec()),
    };
    let len = u32::try_from(body.len())
        .map_err(|_| ZurvanError::Protocol("DERP frame body too large".into()))?;
    let mut out = BytesMut::with_capacity(5 + body.len());
    out.put_u8(kind);
    out.put_u32(len);
    out.put_slice(&body);
    Ok(out.to_vec())
}

pub fn decode_derp_frame(kind: u8, body: &[u8]) -> Result<DerpFrame> {
    match kind {
        DERP_FRAME_SERVER_KEY => {
            if body.len() < 40 || body[..8] != DERP_MAGIC {
                return Err(ZurvanError::Protocol("invalid DERP ServerKey frame".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[8..40]);
            Ok(DerpFrame::ServerKey(key))
        }
        DERP_FRAME_CLIENT_INFO => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP ClientInfo".into()));
            }
            let mut node_key = [0_u8; 32];
            node_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::ClientInfo {
                node_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_SERVER_INFO => Ok(DerpFrame::ServerInfo(body.to_vec())),
        DERP_FRAME_SEND_PACKET => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP SendPacket".into()));
            }
            let mut dst_key = [0_u8; 32];
            dst_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::SendPacket {
                dst_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_RECV_PACKET => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP RecvPacket".into()));
            }
            let mut src_key = [0_u8; 32];
            src_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::RecvPacket {
                src_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_KEEP_ALIVE => Ok(DerpFrame::KeepAlive),
        DERP_FRAME_NOTE_PREFERRED => Ok(DerpFrame::NotePreferred(
            body.first().copied().unwrap_or(0) != 0,
        )),
        DERP_FRAME_PEER_GONE => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP PeerGone".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::PeerGone(key))
        }
        DERP_FRAME_PEER_PRESENT => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP PeerPresent".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::PeerPresent(key))
        }
        DERP_FRAME_PING => {
            if body.len() < 8 {
                return Err(ZurvanError::Protocol("truncated DERP Ping".into()));
            }
            let mut data = [0_u8; 8];
            data.copy_from_slice(&body[..8]);
            Ok(DerpFrame::Ping(data))
        }
        DERP_FRAME_PONG => {
            if body.len() < 8 {
                return Err(ZurvanError::Protocol("truncated DERP Pong".into()));
            }
            let mut data = [0_u8; 8];
            data.copy_from_slice(&body[..8]);
            Ok(DerpFrame::Pong(data))
        }
        other => Err(ZurvanError::Protocol(format!(
            "unknown DERP frame type: {other:#x}"
        ))),
    }
}

pub async fn write_derp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &DerpFrame,
) -> Result<()> {
    let encoded = encode_derp_frame(frame)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_derp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<DerpFrame> {
    let mut hdr = [0_u8; 5];
    reader.read_exact(&mut hdr).await?;
    let kind = hdr[0];
    let len = usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]))
        .map_err(|_| ZurvanError::Protocol("DERP frame length overflow".into()))?;
    if len > MAX_DERP_FRAME_LEN {
        return Err(ZurvanError::LimitExceeded(format!(
            "DERP frame length {len} exceeds limit"
        )));
    }
    let mut body = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut body).await?;
    }
    decode_derp_frame(kind, &body)
}

pub fn build_derp_upgrade_request(host: &str) -> String {
    format!("GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
}

fn salsa20_core(x: &mut [u32; 16]) {
    for _ in 0..10 {
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
}

fn load_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let mut x = [
        SALSA20_SIGMA[0],
        load_u32_le(&key[0..4]),
        load_u32_le(&key[4..8]),
        load_u32_le(&key[8..12]),
        load_u32_le(&key[12..16]),
        SALSA20_SIGMA[1],
        load_u32_le(&input[0..4]),
        load_u32_le(&input[4..8]),
        load_u32_le(&input[8..12]),
        load_u32_le(&input[12..16]),
        SALSA20_SIGMA[2],
        load_u32_le(&key[16..20]),
        load_u32_le(&key[20..24]),
        load_u32_le(&key[24..28]),
        load_u32_le(&key[28..32]),
        SALSA20_SIGMA[3],
    ];
    salsa20_core(&mut x);
    let mut out = [0_u8; 32];
    let words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn salsa20_block(key: &[u8; 32], nonce: [u8; 8], counter: u64) -> [u8; 64] {
    let init = [
        SALSA20_SIGMA[0],
        load_u32_le(&key[0..4]),
        load_u32_le(&key[4..8]),
        load_u32_le(&key[8..12]),
        load_u32_le(&key[12..16]),
        SALSA20_SIGMA[1],
        load_u32_le(&nonce[0..4]),
        load_u32_le(&nonce[4..8]),
        (counter & 0xffff_ffff) as u32,
        (counter >> 32) as u32,
        SALSA20_SIGMA[2],
        load_u32_le(&key[16..20]),
        load_u32_le(&key[20..24]),
        load_u32_le(&key[24..28]),
        load_u32_le(&key[28..32]),
        SALSA20_SIGMA[3],
    ];
    let mut x = init;
    salsa20_core(&mut x);
    let mut out = [0_u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[allow(clippy::too_many_lines)]
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = u64::from(load_u32_le(&key[0..4]) & 0x03ff_ffff);
    let r1 = u64::from((load_u32_le(&key[3..7]) >> 2) & 0x03ff_ff03);
    let r2 = u64::from((load_u32_le(&key[6..10]) >> 4) & 0x03ff_c0ff);
    let r3 = u64::from((load_u32_le(&key[9..13]) >> 6) & 0x03f0_3fff);
    let r4 = u64::from((load_u32_le(&key[12..16]) >> 8) & 0x000f_ffff);

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0_u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        h0 += u64::from(load_u32_le(&block[0..4]) & 0x03ff_ffff);
        h1 += u64::from((load_u32_le(&block[3..7]) >> 2) & 0x03ff_ffff);
        h2 += u64::from((load_u32_le(&block[6..10]) >> 4) & 0x03ff_ffff);
        h3 += u64::from((load_u32_le(&block[9..13]) >> 6) & 0x03ff_ffff);
        h4 += u64::from(load_u32_le(&block[12..16]) >> 8) | (u64::from(block[16]) << 24);

        let d0 = u128::from(h0) * u128::from(r0)
            + u128::from(h1) * u128::from(s4)
            + u128::from(h2) * u128::from(s3)
            + u128::from(h3) * u128::from(s2)
            + u128::from(h4) * u128::from(s1);
        let mut d1 = u128::from(h0) * u128::from(r1)
            + u128::from(h1) * u128::from(r0)
            + u128::from(h2) * u128::from(s4)
            + u128::from(h3) * u128::from(s3)
            + u128::from(h4) * u128::from(s2);
        let mut d2 = u128::from(h0) * u128::from(r2)
            + u128::from(h1) * u128::from(r1)
            + u128::from(h2) * u128::from(r0)
            + u128::from(h3) * u128::from(s4)
            + u128::from(h4) * u128::from(s3);
        let mut d3 = u128::from(h0) * u128::from(r3)
            + u128::from(h1) * u128::from(r2)
            + u128::from(h2) * u128::from(r1)
            + u128::from(h3) * u128::from(r0)
            + u128::from(h4) * u128::from(s4);
        let mut d4 = u128::from(h0) * u128::from(r4)
            + u128::from(h1) * u128::from(r3)
            + u128::from(h2) * u128::from(r2)
            + u128::from(h3) * u128::from(r1)
            + u128::from(h4) * u128::from(r0);

        let mut c = d0 >> 26;
        h0 = (d0 & 0x03ff_ffff) as u64;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 & 0x03ff_ffff) as u64;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 & 0x03ff_ffff) as u64;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 & 0x03ff_ffff) as u64;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 & 0x03ff_ffff) as u64;
        h0 += (c as u64) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c0;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = ((h0 | (h1 << 26)) & 0xffff_ffff) + u64::from(load_u32_le(&key[16..20]));
    let mut f1 = (((h1 >> 6) | (h2 << 20)) & 0xffff_ffff) + u64::from(load_u32_le(&key[20..24]));
    let mut f2 = (((h2 >> 12) | (h3 << 14)) & 0xffff_ffff) + u64::from(load_u32_le(&key[24..28]));
    let mut f3 = (((h3 >> 18) | (h4 << 8)) & 0xffff_ffff) + u64::from(load_u32_le(&key[28..32]));

    f1 += f0 >> 32;
    f2 += f1 >> 32;
    f3 += f2 >> 32;

    let mut tag = [0_u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

pub fn nacl_box_seal(
    plaintext: &[u8],
    nonce: &[u8; 24],
    peer_public: &[u8; 32],
    self_private: &[u8; 32],
) -> Vec<u8> {
    let shared = X25519Keypair::from_secret_bytes(*self_private).diffie_hellman(peer_public);
    let shared_key = hsalsa20(shared.as_bytes(), &[0_u8; 16]);
    let mut nonce16 = [0_u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let subkey = hsalsa20(&shared_key, &nonce16);
    let mut nonce8 = [0_u8; 8];
    nonce8.copy_from_slice(&nonce[16..24]);

    let block0 = salsa20_block(&subkey, nonce8, 0);
    let mut poly_key = [0_u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let mut ct = Vec::with_capacity(plaintext.len());
    let first_take = plaintext.len().min(32);
    for i in 0..first_take {
        ct.push(plaintext[i] ^ block0[32 + i]);
    }
    let mut offset = first_take;
    let mut counter: u64 = 1;
    while offset < plaintext.len() {
        let block = salsa20_block(&subkey, nonce8, counter);
        let take = (plaintext.len() - offset).min(64);
        for i in 0..take {
            ct.push(plaintext[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }

    let tag = poly1305_mac(&poly_key, &ct);
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

pub fn nacl_box_open(
    ciphertext: &[u8],
    nonce: &[u8; 24],
    peer_public: &[u8; 32],
    self_private: &[u8; 32],
) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(ZurvanError::Protocol(
            "nacl box ciphertext too short".into(),
        ));
    }
    let shared = X25519Keypair::from_secret_bytes(*self_private).diffie_hellman(peer_public);
    let shared_key = hsalsa20(shared.as_bytes(), &[0_u8; 16]);
    let mut nonce16 = [0_u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let subkey = hsalsa20(&shared_key, &nonce16);
    let mut nonce8 = [0_u8; 8];
    nonce8.copy_from_slice(&nonce[16..24]);

    let block0 = salsa20_block(&subkey, nonce8, 0);
    let mut poly_key = [0_u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let expected_tag = poly1305_mac(&poly_key, &ciphertext[16..]);
    if !bool::from(expected_tag.ct_eq(&ciphertext[..16])) {
        return Err(ZurvanError::Protocol(
            "nacl box authentication failed".into(),
        ));
    }

    let ct = &ciphertext[16..];
    let mut pt = Vec::with_capacity(ct.len());
    let first_take = ct.len().min(32);
    for i in 0..first_take {
        pt.push(ct[i] ^ block0[32 + i]);
    }
    let mut offset = first_take;
    let mut counter: u64 = 1;
    while offset < ct.len() {
        let block = salsa20_block(&subkey, nonce8, counter);
        let take = (ct.len() - offset).min(64);
        for i in 0..take {
            pt.push(ct[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }
    Ok(pt)
}

struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let take = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix.split_to(take));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub struct DerpClient {
    server_key: [u8; 32],
    tx: mpsc::Sender<DerpFrame>,
    peer_rxs: Arc<DashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for DerpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerpClient")
            .field("server_key_prefix", &&self.server_key[..4])
            .finish_non_exhaustive()
    }
}

impl Drop for DerpClient {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl DerpClient {
    pub async fn connect_node(
        node: &DerpNode,
        node_private_key: [u8; 32],
        dialer: Option<&dyn Dialer>,
        timeout: Duration,
    ) -> Result<Self> {
        let connect_host = node
            .ipv4
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| (!node.host_name.is_empty()).then_some(node.host_name.as_str()))
            .ok_or_else(|| ZurvanError::Protocol("DERP node missing host and IPv4".into()))?;
        let sni = if node.host_name.is_empty() {
            connect_host
        } else {
            node.host_name.as_str()
        };
        let port = if node.derp_port == 0 {
            443
        } else {
            node.derp_port
        };
        Self::connect_parts(
            true,
            connect_host,
            sni,
            port,
            node_private_key,
            dialer,
            timeout,
        )
        .await
    }

    pub async fn connect_url(
        url: &str,
        node_private_key: [u8; 32],
        dialer: Option<&dyn Dialer>,
        timeout: Duration,
    ) -> Result<Self> {
        let (is_https, host, port) = parse_control_url(url)?;
        Self::connect_parts(
            is_https,
            &host,
            &host,
            port,
            node_private_key,
            dialer,
            timeout,
        )
        .await
    }

    async fn connect_parts(
        is_https: bool,
        connect_host: &str,
        sni_host: &str,
        port: u16,
        node_private_key: [u8; 32],
        dialer: Option<&dyn Dialer>,
        timeout: Duration,
    ) -> Result<Self> {
        let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
            sni_host.to_owned()
        } else {
            format!("{sni_host}:{port}")
        };
        let raw_stream: BoxedStream = if let Some(d) = dialer {
            let target = if let Ok(ip) = connect_host.parse::<IpAddr>() {
                Address::from_ip(ip, port)
            } else {
                Address::from_domain(connect_host.to_owned(), port)
            };
            tokio::time::timeout(timeout, d.dial_tcp(&target))
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "derp_dialer_connect",
                    duration: timeout,
                })??
        } else {
            Box::new(zurvan_net::connect_tcp_host(connect_host, port, timeout).await?)
        };
        let stream: BoxedStream = if is_https {
            let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions {
                alpn: vec![b"http/1.1".to_vec()],
            });
            let tls = tokio::time::timeout(timeout, utls.connect(raw_stream, sni_host))
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "derp_tls_handshake",
                    duration: timeout,
                })??;
            Box::new(tls)
        } else {
            raw_stream
        };
        Self::connect_on_stream(stream, &host_header, node_private_key, timeout).await
    }

    #[allow(clippy::too_many_lines)]
    pub async fn connect_on_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        mut stream: S,
        host_header: &str,
        node_private_key: [u8; 32],
        timeout: Duration,
    ) -> Result<Self> {
        let req = build_derp_upgrade_request(host_header);
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut head_buf = Vec::with_capacity(512);
        let mut tmp = [0_u8; 512];
        let header_end = tokio::time::timeout(timeout, async {
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(ZurvanError::Closed("DERP EOF before 101 response"));
                }
                head_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos + 4);
                }
                if head_buf.len() > 16 * 1024 {
                    return Err(ZurvanError::Protocol("DERP HTTP headers too large".into()));
                }
            }
        })
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "derp_http_upgrade",
            duration: timeout,
        })??;

        let status_line = String::from_utf8_lossy(&head_buf[..header_end])
            .lines()
            .next()
            .unwrap_or("")
            .to_owned();
        if !status_line.contains(" 101 ") {
            return Err(ZurvanError::Protocol(format!(
                "DERP upgrade rejected: {status_line}"
            )));
        }

        let mut io = PrefixedStream {
            prefix: BytesMut::from(&head_buf[header_end..]),
            inner: stream,
        };

        let server_key = match tokio::time::timeout(timeout, read_derp_frame(&mut io))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "derp_server_key",
                duration: timeout,
            })?? {
            DerpFrame::ServerKey(k) => k,
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "expected DERP ServerKey, got {other:?}"
                )));
            }
        };

        let node_pub = *X25519Keypair::from_secret_bytes(node_private_key).public_bytes();
        let mut nonce = [0_u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let client_info_json = br#"{"version":2}"#;
        let boxed = nacl_box_seal(client_info_json, &nonce, &server_key, &node_private_key);
        let mut payload = Vec::with_capacity(24 + boxed.len());
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&boxed);
        write_derp_frame(
            &mut io,
            &DerpFrame::ClientInfo {
                node_key: node_pub,
                payload,
            },
        )
        .await?;

        match tokio::time::timeout(timeout, read_derp_frame(&mut io))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "derp_server_info",
                duration: timeout,
            })?? {
            DerpFrame::ServerInfo(_) => {}
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "expected DERP ServerInfo, got {other:?}"
                )));
            }
        }
        write_derp_frame(&mut io, &DerpFrame::NotePreferred(true)).await?;

        let (mut reader, mut writer) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::channel::<DerpFrame>(256);
        let peer_rxs: Arc<DashMap<[u8; 32], mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());

        let reader_peers = Arc::clone(&peer_rxs);
        let reader_tx = tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                let Ok(frame) = read_derp_frame(&mut reader).await else {
                    break;
                };
                match frame {
                    DerpFrame::RecvPacket { src_key, payload } => {
                        if let Some(ch) = reader_peers.get(&src_key) {
                            let _ = ch.try_send(payload);
                        }
                    }
                    DerpFrame::Ping(data) => {
                        let _ = reader_tx.try_send(DerpFrame::Pong(data));
                    }
                    DerpFrame::KeepAlive
                    | DerpFrame::PeerPresent(_)
                    | DerpFrame::PeerGone(_)
                    | DerpFrame::Pong(_)
                    | DerpFrame::ServerInfo(_)
                    | DerpFrame::ServerKey(_)
                    | DerpFrame::ClientInfo { .. }
                    | DerpFrame::SendPacket { .. }
                    | DerpFrame::NotePreferred(_) => {}
                }
            }
        });

        let writer_task = tokio::spawn(async move {
            let mut ka = tokio::time::interval(Duration::from_secs(30));
            ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if write_derp_frame(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = ka.tick() => {
                        if write_derp_frame(&mut writer, &DerpFrame::KeepAlive).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            server_key,
            tx,
            peer_rxs,
            reader_task,
            writer_task,
        })
    }

    pub const fn server_key(&self) -> [u8; 32] {
        self.server_key
    }

    pub fn subscribe_peer(&self, peer_key: [u8; 32]) -> mpsc::Receiver<Vec<u8>> {
        let (ptx, prx) = mpsc::channel(256);
        self.peer_rxs.insert(peer_key, ptx);
        prx
    }

    pub async fn send_packet(&self, dst_key: [u8; 32], payload: Vec<u8>) -> Result<()> {
        self.tx
            .send(DerpFrame::SendPacket { dst_key, payload })
            .await
            .map_err(|_| ZurvanError::Closed("DERP client writer closed"))
    }
}

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub fn build_stun_binding_response(request: &[u8], peer: std::net::SocketAddr) -> Option<Vec<u8>> {
    if request.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([request[0], request[1]]);
    let cookie = u32::from_be_bytes([request[4], request[5], request[6], request[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let tx_id = &request[8..20];
    let mut attr = Vec::with_capacity(24);
    let xport = peer.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match peer.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            attr.extend_from_slice(&8_u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01);
            attr.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from(v4) ^ STUN_MAGIC_COOKIE;
            attr.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            attr.extend_from_slice(&20_u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02);
            attr.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0_u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let oct = v6.octets();
            for i in 0..16 {
                attr.push(oct[i] ^ mask[i]);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx_id);
    out.extend_from_slice(&attr);
    Ok::<_, ZurvanError>(out).ok()
}

#[derive(Debug, Clone)]
pub struct DerpServerConfig {
    pub tag: String,
    pub bind_addr: std::net::SocketAddr,
    pub stun_port: Option<u16>,
    pub server_private_key: [u8; 32],
    pub cert_pem: Option<Vec<u8>>,
    pub key_pem: Option<Vec<u8>>,
}

pub struct DerpServer {
    config: DerpServerConfig,
    clients: Arc<DashMap<[u8; 32], mpsc::Sender<DerpFrame>>>,
}

impl std::fmt::Debug for DerpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerpServer")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl DerpServer {
    pub fn new(config: DerpServerConfig) -> Self {
        Self {
            config,
            clients: Arc::new(DashMap::new()),
        }
    }

    pub fn server_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.config.server_private_key).public_bytes()
    }

    pub async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        server_private_key: [u8; 32],
        clients: Arc<DashMap<[u8; 32], mpsc::Sender<DerpFrame>>>,
        mut stream: S,
    ) -> Result<()> {
        let mut head = Vec::with_capacity(512);
        let mut tmp = [0_u8; 512];
        let header_end = loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("DERP client EOF before upgrade"));
            }
            head.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if head.len() > 16 * 1024 {
                return Err(ZurvanError::Protocol(
                    "DERP upgrade request too large".into(),
                ));
            }
        };
        let req_head = String::from_utf8_lossy(&head[..header_end]);
        let mut req_lines = req_head.lines();
        let first_line = req_lines.next().unwrap_or_default();
        let mut parts = first_line.split_whitespace();
        let req_method = parts.next().unwrap_or_default();
        let req_path = parts.next().unwrap_or_default();
        let has_upgrade_derp = req_lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("DERP")
            })
        });
        if !req_method.eq_ignore_ascii_case("GET")
            || req_path.split('?').next().unwrap_or_default() != "/derp"
            || !has_upgrade_derp
        {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(ZurvanError::Protocol(
                "invalid DERP upgrade request (expected GET /derp with Upgrade: DERP)".into(),
            ));
        }
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            )
            .await?;
        let server_pub = *X25519Keypair::from_secret_bytes(server_private_key).public_bytes();
        let mut io = PrefixedStream {
            prefix: BytesMut::from(&head[header_end..]),
            inner: stream,
        };
        write_derp_frame(&mut io, &DerpFrame::ServerKey(server_pub)).await?;
        let DerpFrame::ClientInfo { node_key, payload } = read_derp_frame(&mut io).await? else {
            return Err(ZurvanError::Protocol("expected DERP ClientInfo".into()));
        };
        if payload.len() < 40 {
            return Err(ZurvanError::Protocol(
                "truncated DERP ClientInfo box".into(),
            ));
        }
        let mut nonce = [0_u8; 24];
        nonce.copy_from_slice(&payload[..24]);
        let _client_json = nacl_box_open(&payload[24..], &nonce, &node_key, &server_private_key)?;
        write_derp_frame(&mut io, &DerpFrame::ServerInfo(b"{}".to_vec())).await?;

        let (tx, mut rx) = mpsc::channel::<DerpFrame>(256);
        for existing in clients.iter() {
            if *existing.key() != node_key {
                let _ = existing.value().try_send(DerpFrame::PeerPresent(node_key));
                let _ = tx.try_send(DerpFrame::PeerPresent(*existing.key()));
            }
        }
        clients.insert(node_key, tx.clone());
        let (mut reader, mut writer) = tokio::io::split(io);
        let writer_task = tokio::spawn(async move {
            let mut ka = tokio::time::interval(Duration::from_secs(30));
            ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ka.tick().await;
            loop {
                tokio::select! {
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break };
                        if write_derp_frame(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = ka.tick() => {
                        if write_derp_frame(&mut writer, &DerpFrame::KeepAlive).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        while let Ok(frame) = read_derp_frame(&mut reader).await {
            match frame {
                DerpFrame::SendPacket { dst_key, payload } => {
                    if let Some(dst_tx) = clients.get(&dst_key) {
                        let _ = dst_tx.try_send(DerpFrame::RecvPacket {
                            src_key: node_key,
                            payload,
                        });
                    }
                }
                DerpFrame::Ping(data) => {
                    let _ = tx.try_send(DerpFrame::Pong(data));
                }
                _ => {}
            }
        }
        clients.remove(&node_key);
        for existing in clients.iter() {
            let _ = existing.value().try_send(DerpFrame::PeerGone(node_key));
        }
        writer_task.abort();
        Ok(())
    }

    pub async fn run(&self, cancel: tokio_util::sync::CancellationToken) -> Result<()> {
        let listener = tokio::net::TcpListener::bind(self.config.bind_addr).await?;
        let tls_acceptor = match (&self.config.cert_pem, &self.config.key_pem) {
            (Some(c), Some(k)) => {
                let ck = zurvan_tls::load_certified_key_from_pem(c, k)?;
                Some(Arc::new(zurvan_tls::TlsServer::new(
                    zurvan_tls::SniCertResolver::new(Some(ck), std::collections::HashMap::new()),
                    zurvan_tls::TlsServerOptions {
                        alpn: vec![b"http/1.1".to_vec()],
                        ..zurvan_tls::TlsServerOptions::default()
                    },
                )?))
            }
            _ => None,
        };
        if let Some(stun_port) = self.config.stun_port {
            let stun_addr = std::net::SocketAddr::new(self.config.bind_addr.ip(), stun_port);
            if let Ok(udp) = tokio::net::UdpSocket::bind(stun_addr).await {
                let stun_cancel = cancel.child_token();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1500];
                    loop {
                        tokio::select! {
                            biased;
                            () = stun_cancel.cancelled() => break,
                            res = udp.recv_from(&mut buf) => {
                                if let Ok((n, peer)) = res
                                    && let Some(resp) = build_stun_binding_response(&buf[..n], peer)
                                {
                                    let _ = udp.send_to(&resp, peer).await;
                                }
                            }
                        }
                    }
                });
            }
        }
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = listener.accept() => {
                    let (tcp, _) = res?;
                    let sk = self.config.server_private_key;
                    let clients = Arc::clone(&self.clients);
                    let acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        if let Some(acc) = acceptor {
                            if let Ok(tls) = acc.accept(tcp).await {
                                let _ = Self::serve_stream(sk, clients, tls).await;
                            }
                        } else {
                            let _ = Self::serve_stream(sk, clients, tcp).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }
}
