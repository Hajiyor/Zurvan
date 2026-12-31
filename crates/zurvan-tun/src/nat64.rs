use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zurvan_common::{Result, ZurvanError};

use crate::packet::{
    PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, internet_checksum, transport_checksum,
};

pub const WELL_KNOWN_NAT64_PREFIX: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Translator {
    prefix96: [u8; 12],
}

impl Default for Nat64Translator {
    fn default() -> Self {
        Self {
            prefix96: WELL_KNOWN_NAT64_PREFIX,
        }
    }
}

impl Nat64Translator {
    pub const fn new(prefix96: [u8; 12]) -> Self {
        Self { prefix96 }
    }

    pub fn synthesize_ipv6(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let mut octets = [0_u8; 16];
        octets[..12].copy_from_slice(&self.prefix96);
        octets[12..16].copy_from_slice(&v4.octets());
        Ipv6Addr::from(octets)
    }

    pub fn extract_ipv4(&self, v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let octets = v6.octets();
        if octets[..12] != self.prefix96 {
            return None;
        }
        Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    }

    pub fn try_translate_v4_to_v6_header(
        &self,
        src_v4: Ipv4Addr,
        dst_v4: Ipv4Addr,
        next_header: u8,
        hop_limit: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let payload_len = u16::try_from(payload.len()).map_err(|_| {
            ZurvanError::Protocol(format!(
                "NAT64 IPv6 payload exceeds 65535 bytes: {}",
                payload.len()
            ))
        })?;
        let src_v6 = self.synthesize_ipv6(src_v4);
        let dst_v6 = self.synthesize_ipv6(dst_v4);
        let mut translated = payload.to_vec();
        let mut out_next_header = next_header;

        match next_header {
            PROTO_TCP => {
                if translated.len() < 20 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated TCP payload for checksum translation".into(),
                    ));
                }
                translated[16] = 0;
                translated[17] = 0;
                let csum = transport_checksum(
                    IpAddr::V6(src_v6),
                    IpAddr::V6(dst_v6),
                    PROTO_TCP,
                    &translated,
                )?;
                translated[16..18].copy_from_slice(&csum.to_be_bytes());
            }
            PROTO_UDP => {
                if translated.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated UDP payload for checksum translation".into(),
                    ));
                }
                translated[6] = 0;
                translated[7] = 0;
                let mut csum = transport_checksum(
                    IpAddr::V6(src_v6),
                    IpAddr::V6(dst_v6),
                    PROTO_UDP,
                    &translated,
                )?;
                if csum == 0 {
                    csum = 0xFFFF;
                }
                translated[6..8].copy_from_slice(&csum.to_be_bytes());
            }
            PROTO_ICMP => {
                if translated.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated ICMPv4 payload".into(),
                    ));
                }
                let (icmp6_type, icmp6_code) = match (translated[0], translated[1]) {
                    (8, 0) => (128_u8, 0_u8),
                    (0, 0) => (129_u8, 0_u8),
                    (t, c) => {
                        return Err(ZurvanError::Protocol(format!(
                            "untranslatable ICMPv4 type/code: {t}/{c}"
                        )));
                    }
                };
                out_next_header = PROTO_ICMPV6;
                translated[0] = icmp6_type;
                translated[1] = icmp6_code;
                translated[2] = 0;
                translated[3] = 0;
                let csum = transport_checksum(
                    IpAddr::V6(src_v6),
                    IpAddr::V6(dst_v6),
                    PROTO_ICMPV6,
                    &translated,
                )?;
                translated[2..4].copy_from_slice(&csum.to_be_bytes());
            }
            _ => {}
        }

        let mut out = Vec::with_capacity(40 + translated.len());
        out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.push(out_next_header);
        out.push(hop_limit);
        out.extend_from_slice(&src_v6.octets());
        out.extend_from_slice(&dst_v6.octets());
        out.extend_from_slice(&translated);
        Ok(out)
    }

    pub fn translate_v4_to_v6_header(
        &self,
        src_v4: Ipv4Addr,
        dst_v4: Ipv4Addr,
        next_header: u8,
        hop_limit: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        if let Ok(pkt) =
            self.try_translate_v4_to_v6_header(src_v4, dst_v4, next_header, hop_limit, payload)
        {
            return pkt;
        }
        let Ok(payload_len) = u16::try_from(payload.len()) else {
            return Vec::new();
        };
        let src_v6 = self.synthesize_ipv6(src_v4);
        let dst_v6 = self.synthesize_ipv6(dst_v4);
        let mut out = Vec::with_capacity(40 + payload.len());
        out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.push(next_header);
        out.push(hop_limit);
        out.extend_from_slice(&src_v6.octets());
        out.extend_from_slice(&dst_v6.octets());
        out.extend_from_slice(payload);
        out
    }

    pub fn translate_v6_to_v4_header(
        &self,
        src_v6: Ipv6Addr,
        dst_v6: Ipv6Addr,
        next_header: u8,
        ttl: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let src_v4 = self.extract_ipv4(src_v6).ok_or_else(|| {
            ZurvanError::Protocol("NAT64 source IPv6 address does not match prefix".into())
        })?;
        let dst_v4 = self.extract_ipv4(dst_v6).ok_or_else(|| {
            ZurvanError::Protocol("NAT64 destination IPv6 address does not match prefix".into())
        })?;
        let total_len = u16::try_from(20_usize.saturating_add(payload.len())).map_err(|_| {
            ZurvanError::Protocol(format!(
                "NAT64 IPv4 packet exceeds 65535 bytes: {}",
                20_usize.saturating_add(payload.len())
            ))
        })?;

        let mut translated = payload.to_vec();
        let mut out_proto = next_header;

        match next_header {
            PROTO_TCP => {
                if translated.len() < 20 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated TCP payload for checksum translation".into(),
                    ));
                }
                translated[16] = 0;
                translated[17] = 0;
                let csum = transport_checksum(
                    IpAddr::V4(src_v4),
                    IpAddr::V4(dst_v4),
                    PROTO_TCP,
                    &translated,
                )?;
                translated[16..18].copy_from_slice(&csum.to_be_bytes());
            }
            PROTO_UDP => {
                if translated.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated UDP payload for checksum translation".into(),
                    ));
                }
                translated[6] = 0;
                translated[7] = 0;
                let mut csum = transport_checksum(
                    IpAddr::V4(src_v4),
                    IpAddr::V4(dst_v4),
                    PROTO_UDP,
                    &translated,
                )?;
                if csum == 0 {
                    csum = 0xFFFF;
                }
                translated[6..8].copy_from_slice(&csum.to_be_bytes());
            }
            PROTO_ICMPV6 => {
                if translated.len() < 8 {
                    return Err(ZurvanError::Protocol(
                        "NAT64 truncated ICMPv6 payload".into(),
                    ));
                }
                let (icmp4_type, icmp4_code) = match (translated[0], translated[1]) {
                    (128, 0) => (8_u8, 0_u8),
                    (129, 0) => (0_u8, 0_u8),
                    (t, c) => {
                        return Err(ZurvanError::Protocol(format!(
                            "untranslatable ICMPv6 type/code: {t}/{c}"
                        )));
                    }
                };
                out_proto = PROTO_ICMP;
                translated[0] = icmp4_type;
                translated[1] = icmp4_code;
                translated[2] = 0;
                translated[3] = 0;
                let csum = internet_checksum(&translated);
                translated[2..4].copy_from_slice(&csum.to_be_bytes());
            }
            _ => {}
        }

        let mut out = Vec::with_capacity(20 + translated.len());
        out.push(0x45);
        out.push(0);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&0x4000_u16.to_be_bytes());
        out.push(ttl);
        out.push(out_proto);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&src_v4.octets());
        out.extend_from_slice(&dst_v4.octets());
        let hdr_csum = internet_checksum(&out[..20]);
        out[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        out.extend_from_slice(&translated);
        Ok(out)
    }
}
