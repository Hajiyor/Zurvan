use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, BytesMut};
use zurvan_common::{Result, ZurvanError};

pub const PROTO_ICMP: u8 = 1;

pub const PROTO_TCP: u8 = 6;

pub const PROTO_UDP: u8 = 17;

pub const PROTO_ICMPV6: u8 = 58;

pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedPacket<'a> {
    Tcp(TcpPacketView<'a>),
    Udp(UdpPacketView<'a>),
    Icmp(IcmpPacketView<'a>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpPacketView<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpPacketView<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacketView<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

pub fn parse_ip_packet(raw: &[u8]) -> Result<ParsedPacket<'_>> {
    let (parsed, _) = parse_ip_packet_with_sack(raw)?;
    Ok(parsed)
}

pub(crate) fn parse_ip_packet_with_sack(raw: &[u8]) -> Result<(ParsedPacket<'_>, Vec<(u32, u32)>)> {
    if raw.is_empty() {
        return Err(ZurvanError::Protocol("empty IP packet".into()));
    }
    let version = raw[0] >> 4;
    match version {
        4 => parse_ipv4(raw),
        6 => parse_ipv6(raw),
        other => Err(ZurvanError::Protocol(format!(
            "unsupported IP version: {other}"
        ))),
    }
}

fn parse_ipv4(raw: &[u8]) -> Result<(ParsedPacket<'_>, Vec<(u32, u32)>)> {
    if raw.len() < 20 {
        return Err(ZurvanError::Protocol("truncated IPv4 header".into()));
    }
    let ihl = usize::from(raw[0] & 0x0F) * 4;
    if ihl < 20 || raw.len() < ihl {
        return Err(ZurvanError::Protocol("invalid IPv4 IHL".into()));
    }
    if internet_checksum(&raw[..ihl]) != 0 {
        return Err(ZurvanError::Protocol("invalid IPv4 header checksum".into()));
    }
    let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if total_len < ihl || total_len > raw.len() {
        return Err(ZurvanError::Protocol("invalid IPv4 total_length".into()));
    }
    let frag_flags_offset = u16::from_be_bytes([raw[6], raw[7]]);
    if (frag_flags_offset & 0x3FFF) != 0 {
        return Err(ZurvanError::Protocol(
            "fragmented IPv4 packets are not supported".into(),
        ));
    }
    let proto = raw[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
    let l4 = &raw[ihl..total_len];
    parse_l4(proto, src_ip, dst_ip, l4)
}

fn parse_ipv6(raw: &[u8]) -> Result<(ParsedPacket<'_>, Vec<(u32, u32)>)> {
    const MAX_EXT_HEADERS: usize = 16;
    if raw.len() < 40 {
        return Err(ZurvanError::Protocol("truncated IPv6 header".into()));
    }
    let payload_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    if 40 + payload_len > raw.len() {
        return Err(ZurvanError::Protocol("invalid IPv6 payload_length".into()));
    }
    let mut next_header = raw[6];
    let mut src_octets = [0_u8; 16];
    let mut dst_octets = [0_u8; 16];
    src_octets.copy_from_slice(&raw[8..24]);
    dst_octets.copy_from_slice(&raw[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));
    let mut l4 = &raw[40..40 + payload_len];
    for _ in 0..MAX_EXT_HEADERS {
        match next_header {
            0 | 43 | 60 => {
                if l4.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "truncated IPv6 extension header".into(),
                    ));
                }
                let ext_len = (usize::from(l4[1]) + 1) * 8;
                if ext_len > l4.len() {
                    return Err(ZurvanError::Protocol(
                        "invalid IPv6 extension header length".into(),
                    ));
                }
                next_header = l4[0];
                l4 = &l4[ext_len..];
            }
            44 => {
                if l4.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "truncated IPv6 fragment header".into(),
                    ));
                }
                let frag_offset = u16::from_be_bytes([l4[2], l4[3]]) & 0xFFF8;
                let more_fragments = (l4[3] & 0x01) != 0;
                if frag_offset != 0 || more_fragments {
                    return Err(ZurvanError::Protocol(
                        "fragmented IPv6 packets are not supported".into(),
                    ));
                }
                next_header = l4[0];
                l4 = &l4[8..];
            }
            _ => break,
        }
    }
    parse_l4(next_header, src_ip, dst_ip, l4)
}

fn parse_l4(
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    l4: &[u8],
) -> Result<(ParsedPacket<'_>, Vec<(u32, u32)>)> {
    match proto {
        PROTO_TCP => {
            if l4.len() < 20 {
                return Err(ZurvanError::Protocol("truncated TCP header".into()));
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return Err(ZurvanError::Protocol("invalid TCP data offset".into()));
            }
            let flags = l4[13];
            let window = u16::from_be_bytes([l4[14], l4[15]]);
            let opts = &l4[20..data_offset];
            let (mss, wscale) = parse_tcp_options(opts);
            let (_, sack_blocks) = parse_tcp_sack_options(opts);
            Ok((
                ParsedPacket::Tcp(TcpPacketView {
                    src: SocketAddr::new(src_ip, src_port),
                    dst: SocketAddr::new(dst_ip, dst_port),
                    seq,
                    ack,
                    flags,
                    window,
                    mss,
                    wscale,
                    payload: &l4[data_offset..],
                }),
                sack_blocks,
            ))
        }
        PROTO_UDP => {
            if l4.len() < 8 {
                return Err(ZurvanError::Protocol("truncated UDP header".into()));
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || udp_len > l4.len() {
                return Err(ZurvanError::Protocol("invalid UDP length".into()));
            }
            Ok((
                ParsedPacket::Udp(UdpPacketView {
                    src: SocketAddr::new(src_ip, src_port),
                    dst: SocketAddr::new(dst_ip, dst_port),
                    payload: &l4[8..udp_len],
                }),
                Vec::new(),
            ))
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            if l4.len() < 8 {
                return Err(ZurvanError::Protocol("truncated ICMP header".into()));
            }
            let icmp_type = l4[0];
            let code = l4[1];
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            let seq = u16::from_be_bytes([l4[6], l4[7]]);
            Ok((
                ParsedPacket::Icmp(IcmpPacketView {
                    src: src_ip,
                    dst: dst_ip,
                    icmp_type,
                    code,
                    id,
                    seq,
                    payload: &l4[8..],
                }),
                Vec::new(),
            ))
        }
        other => Err(ZurvanError::Protocol(format!(
            "unsupported IP protocol: {other}"
        ))),
    }
}

fn parse_tcp_options(opts: &[u8]) -> (Option<u16>, Option<u8>) {
    let mut mss = None;
    let mut wscale = None;
    let mut i = 0_usize;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= opts.len() && opts[i + 1] == 4 => {
                mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                i += 4;
            }
            3 if i + 3 <= opts.len() && opts[i + 1] == 3 => {
                wscale = Some(opts[i + 2].min(14));
                i += 3;
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 {
                    break;
                }
                i += len;
            }
        }
    }
    (mss, wscale)
}

pub fn parse_tcp_sack_options(opts: &[u8]) -> (bool, Vec<(u32, u32)>) {
    let mut sack_permitted = false;
    let mut blocks = Vec::new();
    let mut i = 0_usize;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            4 if i + 2 <= opts.len() && opts[i + 1] == 2 => {
                sack_permitted = true;
                i += 2;
            }
            5 if i + 2 <= opts.len() => {
                let len = usize::from(opts[i + 1]);
                if len < 2 || i + len > opts.len() {
                    break;
                }
                let mut j = i + 2;
                while j + 8 <= i + len {
                    let left = u32::from_be_bytes([opts[j], opts[j + 1], opts[j + 2], opts[j + 3]]);
                    let right =
                        u32::from_be_bytes([opts[j + 4], opts[j + 5], opts[j + 6], opts[j + 7]]);
                    blocks.push((left, right));
                    j += 8;
                }
                i += len;
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 {
                    break;
                }
                i += len;
            }
        }
    }
    (sack_permitted, blocks)
}

pub fn build_tcp_sack_option(blocks: &[(u32, u32)]) -> Vec<u8> {
    if blocks.is_empty() {
        return Vec::new();
    }
    let count = blocks.len().min(4);
    let opt_len = (2 + count * 8) as u8;
    let mut out = Vec::with_capacity(usize::from(opt_len) + 2);
    out.push(1);
    out.push(1);
    out.push(5);
    out.push(opt_len);
    for &(left, right) in blocks.iter().take(count) {
        out.extend_from_slice(&left.to_be_bytes());
        out.extend_from_slice(&right.to_be_bytes());
    }
    out
}

pub fn build_syn_ack_options(mss: u16, wscale: Option<u8>) -> Vec<u8> {
    let mut opts = Vec::with_capacity(12);
    let [hi, lo] = mss.to_be_bytes();
    opts.extend_from_slice(&[2, 4, hi, lo]);
    opts.extend_from_slice(&[4, 2]);
    if let Some(shift) = wscale {
        opts.extend_from_slice(&[1, 3, 3, shift.min(14)]);
    }
    while !opts.len().is_multiple_of(4) {
        opts.push(1);
    }
    opts
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Result<BytesMut> {
    build_tcp_packet_with_options(src, dst, seq, ack, flags, window, &[], payload)
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet_with_options(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Result<BytesMut> {
    let padded_opts = (options.len() + 3) & !3;
    let header_len = 20 + padded_opts;
    if header_len > 60 {
        return Err(ZurvanError::Protocol(
            "TCP options too large (max 40 bytes)".into(),
        ));
    }
    let data_offset = (header_len / 4) as u8;
    let tcp_len = header_len + payload.len();
    let mut tcp = BytesMut::with_capacity(tcp_len);
    tcp.put_u16(src.port());
    tcp.put_u16(dst.port());
    tcp.put_u32(seq);
    tcp.put_u32(ack);
    tcp.put_u8(data_offset << 4);
    tcp.put_u8(flags);
    tcp.put_u16(window);
    tcp.put_u16(0);
    tcp.put_u16(0);
    tcp.put_slice(options);
    for _ in options.len()..padded_opts {
        tcp.put_u8(0);
    }
    tcp.put_slice(payload);

    let csum = transport_checksum(src.ip(), dst.ip(), PROTO_TCP, &tcp)?;
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    wrap_ip_packet(src.ip(), dst.ip(), PROTO_TCP, &tcp)
}

pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<BytesMut> {
    let udp_len = u16::try_from(8 + payload.len())
        .map_err(|_| ZurvanError::Protocol("UDP payload exceeds 65527 bytes".into()))?;
    let mut udp = BytesMut::with_capacity(usize::from(udp_len));
    udp.put_u16(src.port());
    udp.put_u16(dst.port());
    udp.put_u16(udp_len);
    udp.put_u16(0);
    udp.put_slice(payload);

    let mut csum = transport_checksum(src.ip(), dst.ip(), PROTO_UDP, &udp)?;
    if csum == 0 {
        csum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    wrap_ip_packet(src.ip(), dst.ip(), PROTO_UDP, &udp)
}

pub fn build_icmp_echo_reply(
    src: IpAddr,
    dst: IpAddr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Result<BytesMut> {
    let mut icmp = BytesMut::with_capacity(8 + payload.len());
    let (proto, reply_type) = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (PROTO_ICMP, 0_u8),
        (IpAddr::V6(_), IpAddr::V6(_)) => (PROTO_ICMPV6, 129_u8),
        _ => {
            return Err(ZurvanError::Protocol(
                "mismatched IPv4/IPv6 addresses for ICMP echo reply".into(),
            ));
        }
    };
    icmp.put_u8(reply_type);
    icmp.put_u8(0);
    icmp.put_u16(0);
    icmp.put_u16(id);
    icmp.put_u16(seq);
    icmp.put_slice(payload);

    let csum = if proto == PROTO_ICMP {
        internet_checksum(&icmp)
    } else {
        transport_checksum(src, dst, PROTO_ICMPV6, &icmp)?
    };
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    wrap_ip_packet(src, dst, proto, &icmp)
}

fn wrap_ip_packet(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> Result<BytesMut> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total_len = u16::try_from(20 + l4.len())
                .map_err(|_| ZurvanError::Protocol("IPv4 packet exceeds 65535 bytes".into()))?;
            let mut pkt = BytesMut::with_capacity(usize::from(total_len));
            pkt.put_u8(0x45);
            pkt.put_u8(0);
            pkt.put_u16(total_len);
            pkt.put_u16(0);
            pkt.put_u16(0x4000);
            pkt.put_u8(64);
            pkt.put_u8(proto);
            pkt.put_u16(0);
            pkt.put_slice(&s.octets());
            pkt.put_slice(&d.octets());
            let hdr_csum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
            pkt.put_slice(l4);
            Ok(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let payload_len = u16::try_from(l4.len())
                .map_err(|_| ZurvanError::Protocol("IPv6 payload exceeds 65535 bytes".into()))?;
            let mut pkt = BytesMut::with_capacity(40 + l4.len());
            pkt.put_u32(0x6000_0000);
            pkt.put_u16(payload_len);
            pkt.put_u8(proto);
            pkt.put_u8(64);
            pkt.put_slice(&s.octets());
            pkt.put_slice(&d.octets());
            pkt.put_slice(l4);
            Ok(pkt)
        }
        _ => Err(ZurvanError::Protocol(
            "mismatched IPv4/IPv6 source and destination addresses".into(),
        )),
    }
}

pub(crate) fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> Result<u16> {
    let mut sum: u32 = 0;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = add_bytes(sum, &s.octets());
            sum = add_bytes(sum, &d.octets());
            sum += u32::from(proto);
            sum += l4.len() as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = add_bytes(sum, &s.octets());
            sum = add_bytes(sum, &d.octets());
            let len_bytes = (l4.len() as u32).to_be_bytes();
            sum = add_bytes(sum, &len_bytes);
            sum += u32::from(proto);
        }
        _ => {
            return Err(ZurvanError::Protocol(
                "mismatched IP families in pseudo-header".into(),
            ));
        }
    }
    sum = add_bytes(sum, l4);
    Ok(fold_checksum(sum))
}

pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum(add_bytes(0, data))
}

fn add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u32::from(u16::from_be_bytes([hi, lo]));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
