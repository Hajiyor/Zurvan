use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, NS, NULL, SRV, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use rand::Rng as _;
use zurvan_common::{Result, ZurvanError};

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsRecordType {
    #[default]
    Txt,
    Cname,
    A,
    Aaaa,
    Mx,
    Ns,
    Srv,
    Null,
    Caa,
}

impl DnsRecordType {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "txt" => Ok(Self::Txt),
            "cname" => Ok(Self::Cname),
            "a" => Ok(Self::A),
            "aaaa" => Ok(Self::Aaaa),
            "mx" => Ok(Self::Mx),
            "ns" => Ok(Self::Ns),
            "srv" => Ok(Self::Srv),
            "null" => Ok(Self::Null),
            "caa" => Ok(Self::Caa),
            other => Err(ZurvanError::Other(format!(
                "unsupported DNS tunnel record type '{other}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Cname => "cname",
            Self::A => "a",
            Self::Aaaa => "aaaa",
            Self::Mx => "mx",
            Self::Ns => "ns",
            Self::Srv => "srv",
            Self::Null => "null",
            Self::Caa => "caa",
        }
    }

    pub const fn to_hickory(self) -> RecordType {
        match self {
            Self::Txt => RecordType::TXT,
            Self::Cname => RecordType::CNAME,
            Self::A => RecordType::A,
            Self::Aaaa => RecordType::AAAA,
            Self::Mx => RecordType::MX,
            Self::Ns => RecordType::NS,
            Self::Srv => RecordType::SRV,
            Self::Null => RecordType::NULL,
            Self::Caa => RecordType::CAA,
        }
    }

    pub fn from_hickory(rt: RecordType) -> Option<Self> {
        match rt {
            RecordType::TXT => Some(Self::Txt),
            RecordType::CNAME => Some(Self::Cname),
            RecordType::A => Some(Self::A),
            RecordType::AAAA => Some(Self::Aaaa),
            RecordType::MX => Some(Self::Mx),
            RecordType::NS => Some(Self::Ns),
            RecordType::SRV => Some(Self::Srv),
            RecordType::NULL => Some(Self::Null),
            RecordType::CAA => Some(Self::Caa),
            _ => None,
        }
    }
}

pub fn base32_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b == b'.' {
            continue;
        }
        let val = match b {
            b'a'..=b'z' => b - b'a',
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => {
                return Err(ZurvanError::Protocol(format!(
                    "invalid base32 byte 0x{b:02x}"
                )));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn apply_0x20_case(s: &str) -> String {
    let mut rng = rand::thread_rng();
    s.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() && rng.gen_bool(0.5) {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

pub fn max_upstream_payload_bytes(tunnel_domain: &str, max_qname_len: usize) -> usize {
    let dom = tunnel_domain.trim_end_matches('.');
    let cap = max_qname_len.min(253);
    if cap <= dom.len() + 2 {
        return 0;
    }
    let avail = cap - dom.len() - 1;
    let full_labels = avail / 64;
    let rem = avail % 64;
    let b32_chars = full_labels * 63 + rem.saturating_sub(1).min(63);
    (b32_chars * 5) / 8
}

pub fn encode_query_name(
    payload: &[u8],
    tunnel_domain: &str,
    max_qname_len: usize,
    randomize_case: bool,
) -> Result<String> {
    let dom = tunnel_domain.trim_end_matches('.');
    let encoded = base32_encode(payload);
    let mut qname = String::with_capacity(encoded.len() + encoded.len() / 63 + dom.len() + 2);
    if encoded.is_empty() {
        qname.push('a');
        qname.push('.');
    } else {
        let bytes = encoded.as_bytes();
        for chunk in bytes.chunks(63) {
            let label = std::str::from_utf8(chunk)
                .map_err(|e| ZurvanError::Protocol(format!("invalid label utf8: {e}")))?;
            if randomize_case {
                qname.push_str(&apply_0x20_case(label));
            } else {
                qname.push_str(label);
            }
            qname.push('.');
        }
    }
    qname.push_str(dom);
    if qname.len() > max_qname_len.min(253) {
        return Err(ZurvanError::Protocol(format!(
            "encoded QNAME length {} exceeds limit {}",
            qname.len(),
            max_qname_len.min(253)
        )));
    }
    Ok(qname)
}

pub fn decode_query_name(qname: &str, tunnel_domain: &str) -> Result<Vec<u8>> {
    let q = qname.trim_end_matches('.').to_ascii_lowercase();
    let d = tunnel_domain.trim_end_matches('.').to_ascii_lowercase();
    let suffix = format!(".{d}");
    let prefix = q.strip_suffix(&suffix).ok_or_else(|| {
        ZurvanError::Protocol(format!("qname '{q}' does not match tunnel domain '{d}'"))
    })?;
    let joined: String = prefix.split('.').collect();
    base32_decode(&joined)
}

#[derive(Debug, Clone)]
pub struct ParsedDnsQuery {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: RecordType,
    pub edns_payload_size: u16,
}

pub fn build_dns_query(
    tx_id: u16,
    qname: &str,
    rr_type: DnsRecordType,
    edns_payload_size: u16,
) -> Result<Vec<u8>> {
    let name = Name::from_str(&format!("{}.", qname.trim_end_matches('.')))
        .map_err(|e| ZurvanError::Protocol(format!("invalid dns name '{qname}': {e}")))?;
    let mut msg = Message::new();
    msg.set_id(tx_id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let mut query = Query::new();
    query.set_name(name);
    query.set_query_type(rr_type.to_hickory());
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);
    if edns_payload_size >= 512 {
        let mut edns = Edns::new();
        edns.set_max_payload(edns_payload_size);
        msg.set_edns(edns);
    }
    msg.to_bytes()
        .map_err(|e| ZurvanError::Protocol(format!("dns query encode failed: {e}")))
}

pub fn parse_dns_query(packet: &[u8]) -> Result<ParsedDnsQuery> {
    let msg = Message::from_bytes(packet)
        .map_err(|e| ZurvanError::Protocol(format!("dns query decode failed: {e}")))?;
    let q = msg
        .queries()
        .first()
        .ok_or_else(|| ZurvanError::Protocol("dns query missing question".into()))?;
    let edns_payload_size = msg.extensions().as_ref().map_or(512, Edns::max_payload);
    Ok(ParsedDnsQuery {
        tx_id: msg.id(),
        qname: q.name().to_utf8().trim_end_matches('.').to_owned(),
        qtype: q.query_type(),
        edns_payload_size,
    })
}

fn encode_name_payload(payload: &[u8], tunnel_domain: &str) -> Result<Name> {
    let mut framed = Vec::with_capacity(2 + payload.len());
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(payload);
    let qname = encode_query_name(&framed, tunnel_domain, 253, false)?;
    Name::from_str(&format!("{qname}."))
        .map_err(|e| ZurvanError::Protocol(format!("invalid rr name: {e}")))
}

fn decode_name_payload(name: &Name, tunnel_domain: &str) -> Result<Vec<u8>> {
    let raw = decode_query_name(&name.to_utf8(), tunnel_domain)?;
    if raw.len() < 2 {
        return Ok(Vec::new());
    }
    let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if raw.len() < 2 + len {
        return Err(ZurvanError::Protocol("truncated name rr payload".into()));
    }
    Ok(raw[2..2 + len].to_vec())
}

#[allow(clippy::too_many_lines)]
pub fn build_dns_response(
    query: &ParsedDnsQuery,
    rr_type: DnsRecordType,
    tunnel_domain: &str,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let qname = Name::from_str(&format!("{}.", query.qname.trim_end_matches('.')))
        .map_err(|e| ZurvanError::Protocol(format!("invalid response qname: {e}")))?;

    let mut header = Header::new();
    header.set_id(query.tx_id);
    header.set_message_type(MessageType::Response);
    header.set_op_code(OpCode::Query);
    header.set_authoritative(true);
    header.set_recursion_desired(true);
    header.set_response_code(ResponseCode::NoError);

    let mut msg = Message::new();
    msg.set_header(header);
    let mut q = Query::new();
    q.set_name(qname.clone());
    q.set_query_type(query.qtype);
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);

    if query.edns_payload_size >= 512 {
        let mut edns = Edns::new();
        edns.set_max_payload(query.edns_payload_size);
        msg.set_edns(edns);
    }

    if !payload.is_empty() {
        match rr_type {
            DnsRecordType::Txt => {
                let chunks: Vec<&[u8]> = payload.chunks(255).collect();
                let rdata = RData::TXT(TXT::from_bytes(chunks));
                msg.add_answer(Record::from_rdata(qname, 60, rdata));
            }
            DnsRecordType::Null => {
                let rdata = RData::NULL(NULL::with(payload.to_vec()));
                msg.add_answer(Record::from_rdata(qname, 60, rdata));
            }
            DnsRecordType::Cname => {
                let target = encode_name_payload(payload, tunnel_domain)?;
                msg.add_answer(Record::from_rdata(qname, 60, RData::CNAME(CNAME(target))));
            }
            DnsRecordType::Ns => {
                let target = encode_name_payload(payload, tunnel_domain)?;
                msg.add_answer(Record::from_rdata(qname, 60, RData::NS(NS(target))));
            }
            DnsRecordType::Mx => {
                let target = encode_name_payload(payload, tunnel_domain)?;
                msg.add_answer(Record::from_rdata(
                    qname,
                    60,
                    RData::MX(MX::new(10, target)),
                ));
            }
            DnsRecordType::Srv => {
                let target = encode_name_payload(payload, tunnel_domain)?;
                msg.add_answer(Record::from_rdata(
                    qname,
                    60,
                    RData::SRV(SRV::new(10, 10, 443, target)),
                ));
            }
            DnsRecordType::Caa => {
                let caa_name = encode_query_name(payload, tunnel_domain, 253, false)?;
                let caa = CAA::new_issue(
                    false,
                    Some(
                        Name::from_str(&format!("{caa_name}."))
                            .map_err(|e| ZurvanError::Protocol(format!("caa name err: {e}")))?,
                    ),
                    Vec::new(),
                );
                msg.add_answer(Record::from_rdata(qname, 60, RData::CAA(caa)));
            }
            DnsRecordType::A => {
                let mut framed = Vec::with_capacity(2 + payload.len());
                framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                framed.extend_from_slice(payload);
                for (seq, chunk) in framed.chunks(3).enumerate() {
                    let seq_byte = u8::try_from(seq).map_err(|_| {
                        ZurvanError::Protocol("A record tunnel payload exceeds 256 records".into())
                    })?;
                    let mut octets = [0_u8; 4];
                    octets[0] = seq_byte;
                    octets[1..=chunk.len()].copy_from_slice(chunk);
                    msg.add_answer(Record::from_rdata(
                        qname.clone(),
                        60,
                        RData::A(A(Ipv4Addr::from(octets))),
                    ));
                }
            }
            DnsRecordType::Aaaa => {
                let mut framed = Vec::with_capacity(2 + payload.len());
                framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                framed.extend_from_slice(payload);
                for (seq, chunk) in framed.chunks(15).enumerate() {
                    let seq_byte = u8::try_from(seq).map_err(|_| {
                        ZurvanError::Protocol(
                            "AAAA record tunnel payload exceeds 256 records".into(),
                        )
                    })?;
                    let mut octets = [0_u8; 16];
                    octets[0] = seq_byte;
                    octets[1..=chunk.len()].copy_from_slice(chunk);
                    msg.add_answer(Record::from_rdata(
                        qname.clone(),
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::from(octets))),
                    ));
                }
            }
        }
    }

    msg.to_bytes()
        .map_err(|e| ZurvanError::Protocol(format!("dns response encode failed: {e}")))
}

#[allow(clippy::too_many_lines)]
pub fn extract_dns_response_payload(
    packet: &[u8],
    rr_type: DnsRecordType,
    tunnel_domain: &str,
) -> Result<(u16, Vec<u8>)> {
    let msg = Message::from_bytes(packet)
        .map_err(|e| ZurvanError::Protocol(format!("dns response decode failed: {e}")))?;
    let tx_id = msg.id();
    if msg.response_code() != ResponseCode::NoError {
        return Err(ZurvanError::Protocol(format!(
            "dns response error code {:?}",
            msg.response_code()
        )));
    }
    if msg.answers().is_empty() {
        return Ok((tx_id, Vec::new()));
    }

    match rr_type {
        DnsRecordType::Txt => {
            let mut out = Vec::new();
            for ans in msg.answers() {
                if let RData::TXT(txt) = ans.data() {
                    for chunk in txt.txt_data() {
                        out.extend_from_slice(chunk);
                    }
                }
            }
            Ok((tx_id, out))
        }
        DnsRecordType::Null => {
            let mut out = Vec::new();
            for ans in msg.answers() {
                if let RData::NULL(null_rr) = ans.data() {
                    out.extend_from_slice(null_rr.anything());
                }
            }
            Ok((tx_id, out))
        }
        DnsRecordType::Cname => {
            for ans in msg.answers() {
                if let RData::CNAME(cname) = ans.data() {
                    return Ok((tx_id, decode_name_payload(&cname.0, tunnel_domain)?));
                }
            }
            Ok((tx_id, Vec::new()))
        }
        DnsRecordType::Ns => {
            for ans in msg.answers() {
                if let RData::NS(ns) = ans.data() {
                    return Ok((tx_id, decode_name_payload(&ns.0, tunnel_domain)?));
                }
            }
            Ok((tx_id, Vec::new()))
        }
        DnsRecordType::Mx => {
            for ans in msg.answers() {
                if let RData::MX(mx) = ans.data() {
                    return Ok((tx_id, decode_name_payload(mx.exchange(), tunnel_domain)?));
                }
            }
            Ok((tx_id, Vec::new()))
        }
        DnsRecordType::Srv => {
            for ans in msg.answers() {
                if let RData::SRV(srv) = ans.data() {
                    return Ok((tx_id, decode_name_payload(srv.target(), tunnel_domain)?));
                }
            }
            Ok((tx_id, Vec::new()))
        }
        DnsRecordType::Caa => {
            for ans in msg.answers() {
                if let RData::CAA(caa) = ans.data()
                    && let Ok((Some(name), _)) = caa.value_as_issue()
                {
                    return Ok((tx_id, decode_query_name(&name.to_utf8(), tunnel_domain)?));
                }
            }
            Ok((tx_id, Vec::new()))
        }
        DnsRecordType::A => {
            let mut parts: Vec<(u8, [u8; 3])> = Vec::new();
            for ans in msg.answers() {
                if let RData::A(a) = ans.data() {
                    let oct = a.0.octets();
                    parts.push((oct[0], [oct[1], oct[2], oct[3]]));
                }
            }
            parts.sort_by_key(|(seq, _)| *seq);
            let mut raw = Vec::with_capacity(parts.len() * 3);
            for (_, chunk) in parts {
                raw.extend_from_slice(&chunk);
            }
            if raw.len() < 2 {
                return Ok((tx_id, Vec::new()));
            }
            let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
            if raw.len() < 2 + len {
                return Err(ZurvanError::Protocol("truncated A rr payload".into()));
            }
            Ok((tx_id, raw[2..2 + len].to_vec()))
        }
        DnsRecordType::Aaaa => {
            let mut parts: Vec<(u8, [u8; 15])> = Vec::new();
            for ans in msg.answers() {
                if let RData::AAAA(aaaa) = ans.data() {
                    let oct = aaaa.0.octets();
                    let mut chunk = [0_u8; 15];
                    chunk.copy_from_slice(&oct[1..16]);
                    parts.push((oct[0], chunk));
                }
            }
            parts.sort_by_key(|(seq, _)| *seq);
            let mut raw = Vec::with_capacity(parts.len() * 15);
            for (_, chunk) in parts {
                raw.extend_from_slice(&chunk);
            }
            if raw.len() < 2 {
                return Ok((tx_id, Vec::new()));
            }
            let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
            if raw.len() < 2 + len {
                return Err(ZurvanError::Protocol("truncated AAAA rr payload".into()));
            }
            Ok((tx_id, raw[2..2 + len].to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_and_qname_roundtrip_with_case_randomization() {
        let data: Vec<u8> = (0_u8..120).collect();
        let qname = encode_query_name(&data, "t.example.com", 253, true).unwrap();
        assert!(qname.len() <= 253);
        for label in qname.split('.') {
            assert!(label.len() <= 63);
        }
        let decoded = decode_query_name(&qname, "t.example.com").unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn all_nine_dns_record_types_roundtrip() {
        let domain = "t.zurvan.test";
        let payload = b"zurvan-dns-tunnel-rr-payload-0123456789";
        for rr in [
            DnsRecordType::Txt,
            DnsRecordType::Null,
            DnsRecordType::Cname,
            DnsRecordType::Ns,
            DnsRecordType::Mx,
            DnsRecordType::Srv,
            DnsRecordType::Caa,
            DnsRecordType::A,
            DnsRecordType::Aaaa,
        ] {
            let qname = encode_query_name(b"probe-id", domain, 253, false).unwrap();
            let qbytes = build_dns_query(0x4242, &qname, rr, 1232).unwrap();
            let parsed = parse_dns_query(&qbytes).unwrap();
            assert_eq!(parsed.tx_id, 0x4242);
            let rbytes = build_dns_response(&parsed, rr, domain, payload).unwrap();
            let (rid, extracted) = extract_dns_response_payload(&rbytes, rr, domain).unwrap();
            assert_eq!(rid, 0x4242);
            assert_eq!(extracted.as_slice(), payload, "rr type {rr:?} mismatch");
        }
    }
}
