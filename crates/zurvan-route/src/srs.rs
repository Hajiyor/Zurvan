use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ipnet::IpNet;
use zurvan_common::{Result, ZurvanError};

use crate::zrs::{RuleSetCompiler, RuleSetData, encode_zrs};

pub const SRS_MAGIC: [u8; 3] = *b"SRS";
pub const SRS_VERSION_1: u8 = 1;
pub const SRS_VERSION_2: u8 = 2;
pub const SRS_VERSION_3: u8 = 3;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_FINAL: u8 = 0xFF;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrsRuleData {
    pub exact_domains: Vec<String>,
    pub suffix_domains: Vec<String>,
    pub keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    pub ip_cidrs: Vec<IpNet>,
    pub source_ip_cidrs: Vec<IpNet>,
    pub ports: Vec<u16>,
    pub source_ports: Vec<u16>,
    pub port_ranges: Vec<String>,
    pub source_port_ranges: Vec<String>,
    pub networks: Vec<String>,
    pub process_names: Vec<String>,
    pub process_paths: Vec<String>,
    pub wifi_ssids: Vec<String>,
    pub wifi_bssids: Vec<String>,
    pub invert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrsLogicalRule {
    pub mode_and: bool,
    pub invert: bool,
    pub rules: Vec<SrsRuleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrsRuleEntry {
    Default(Box<SrsRuleData>),
    Logical(SrsLogicalRule),
}

#[derive(Debug, Clone, Default)]
pub struct SrsDecoded {
    pub version: u8,
    pub data: RuleSetData,
    pub domain_regexes: Vec<String>,
    pub ports: Vec<u16>,
    pub process_names: Vec<String>,
    pub source_ip_cidrs: Vec<IpNet>,
    pub source_ports: Vec<u16>,
    pub port_ranges: Vec<String>,
    pub source_port_ranges: Vec<String>,
    pub networks: Vec<String>,
    pub process_paths: Vec<String>,
    pub wifi_ssids: Vec<String>,
    pub wifi_bssids: Vec<String>,
    pub inverted_rules: Vec<SrsRuleData>,
    pub logical_rules: Vec<SrsLogicalRule>,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| ZurvanError::Protocol("SRS unexpected EOF".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let s = self.read_exact(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let s = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ZurvanError::Protocol("SRS length overflow".into()))?;
        if end > self.buf.len() {
            return Err(ZurvanError::Protocol("SRS truncated payload".into()));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(ZurvanError::Protocol("SRS uvarint overflow".into()));
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err(ZurvanError::Protocol("SRS uvarint too long".into()))
    }

    fn read_string(&mut self) -> Result<String> {
        let len = usize::try_from(self.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS string length overflow".into()))?;
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|e| ZurvanError::Protocol(format!("SRS invalid UTF-8: {e}")))
    }

    fn read_string_list(&mut self) -> Result<Vec<String>> {
        let count = usize::try_from(self.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS list count overflow".into()))?;
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }
}

fn read_ip_set_into(cur: &mut Cursor<'_>, out: &mut Vec<IpNet>) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver != 1 {
        return Err(ZurvanError::Protocol(format!(
            "unsupported SRS ipset version: {ver}"
        )));
    }
    let count = cur.read_u64_be()?;
    for _ in 0..count {
        let from_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS ip from len overflow".into()))?;
        let from_bytes = cur.read_exact(from_len)?;
        let to_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS ip to len overflow".into()))?;
        let to_bytes = cur.read_exact(to_len)?;
        match (from_bytes.len(), to_bytes.len()) {
            (4, 4) => {
                let lo = u32::from_be_bytes([
                    from_bytes[0],
                    from_bytes[1],
                    from_bytes[2],
                    from_bytes[3],
                ]);
                let hi = u32::from_be_bytes([to_bytes[0], to_bytes[1], to_bytes[2], to_bytes[3]]);
                push_v4_range_as_cidrs(out, lo, hi);
            }
            (16, 16) => {
                let mut a = [0_u8; 16];
                let mut b = [0_u8; 16];
                a.copy_from_slice(from_bytes);
                b.copy_from_slice(to_bytes);
                let lo = u128::from_be_bytes(a);
                let hi = u128::from_be_bytes(b);
                push_v6_range_as_cidrs(out, lo, hi);
            }
            _ => {}
        }
    }
    Ok(())
}

fn push_v4_range_as_cidrs(out: &mut Vec<IpNet>, mut start: u32, end: u32) {
    if start > end {
        return;
    }
    while start <= end {
        let tz = if start == 0 {
            32
        } else {
            start.trailing_zeros()
        };
        let mut max_size = 1_u64 << tz;
        let rem = u64::from(end) - u64::from(start) + 1;
        while max_size > rem {
            max_size >>= 1;
        }
        let prefix = 32 - max_size.trailing_zeros() as u8;
        if let Ok(net) = IpNet::new(IpAddr::V4(Ipv4Addr::from(start)), prefix) {
            out.push(net);
        }
        let next = u64::from(start) + max_size;
        if next > u64::from(u32::MAX) {
            break;
        }
        start = next as u32;
    }
}

fn push_v6_range_as_cidrs(out: &mut Vec<IpNet>, mut start: u128, end: u128) {
    if start > end {
        return;
    }
    loop {
        let tz = if start == 0 {
            128
        } else {
            start.trailing_zeros()
        };
        let rem_minus_one = end - start;
        let max_pow = if rem_minus_one == u128::MAX {
            128
        } else {
            (rem_minus_one + 1).ilog2()
        };
        let step_bits = tz.min(max_pow);
        let prefix = (128 - step_bits) as u8;
        if let Ok(net) = IpNet::new(IpAddr::V6(Ipv6Addr::from(start)), prefix) {
            out.push(net);
        }
        if step_bits == 128 {
            break;
        }
        let block_minus_one = (1_u128 << step_bits) - 1;
        let last = start | block_minus_one;
        if last >= end || last == u128::MAX {
            break;
        }
        start = last + 1;
    }
}

fn bitvec_get(words: &[u64], bit_idx: usize) -> bool {
    let word = bit_idx / 64;
    let offset = bit_idx % 64;
    words.get(word).is_some_and(|w| ((w >> offset) & 1) != 0)
}

fn read_u64_le_vec(cur: &mut Cursor<'_>, count: usize) -> Result<Vec<u64>> {
    let byte_len = count
        .checked_mul(8)
        .ok_or_else(|| ZurvanError::Protocol("SRS bitvector length overflow".into()))?;
    let bytes = cur.read_exact(byte_len)?;
    let mut words = Vec::with_capacity(count);
    for chunk in bytes.as_chunks::<8>().0 {
        words.push(u64::from_le_bytes(*chunk));
    }
    Ok(words)
}

fn push_domain_token(raw: &str, exact: &mut Vec<String>, suffix: &mut Vec<String>) {
    if raw.is_empty() {
        return;
    }
    if let Some(sfx) = raw.strip_prefix('.') {
        suffix.push(sfx.to_owned());
    } else {
        exact.push(raw.to_owned());
    }
}

fn read_domain_item(cur: &mut Cursor<'_>, rule: &mut SrsRuleData) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver == 0 {
        let list = cur.read_string_list()?;
        for d in list {
            push_domain_token(&d, &mut rule.exact_domains, &mut rule.suffix_domains);
        }
        return Ok(());
    }
    if ver == 1 {
        let leaves_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain leaves overflow".into()))?;
        let leaves = read_u64_le_vec(cur, leaves_len)?;
        let label_bit_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain bitlen overflow".into()))?;
        let label_bits = read_u64_le_vec(cur, label_bit_len)?;
        let labels_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain labels overflow".into()))?;
        let labels = cur.read_exact(labels_len)?;

        if leaves.is_empty() && label_bits.is_empty() && labels.is_empty() {
            return Ok(());
        }

        let max_bits = label_bits.len() * 64;
        let max_leaves = leaves.len() * 64;
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(Vec::<u8>::new());

        let mut bm_idx = 0_usize;
        let mut label_idx = 0_usize;
        let mut next_node_id = 1_usize;

        const MAX_SRS_V1_NODES: usize = 262_144;
        const MAX_SRS_V1_DEPTH: usize = 256;
        while let Some(prefix) = queue.pop_front() {
            if prefix.len() >= MAX_SRS_V1_DEPTH {
                return Err(ZurvanError::Protocol(
                    "SRS domain trie depth exceeds limit".into(),
                ));
            }
            while bm_idx < max_bits && !bitvec_get(&label_bits, bm_idx) {
                let Some(&byte) = labels.get(label_idx) else {
                    break;
                };
                if next_node_id > MAX_SRS_V1_NODES {
                    return Err(ZurvanError::Protocol(
                        "SRS domain trie node count exceeds limit".into(),
                    ));
                }
                label_idx += 1;
                bm_idx += 1;
                let mut child = Vec::with_capacity(prefix.len() + 1);
                child.extend_from_slice(&prefix);
                child.push(byte);
                let child_id = next_node_id;
                next_node_id += 1;
                if child_id < max_leaves && bitvec_get(&leaves, child_id) {
                    let mut rev = child.clone();
                    rev.reverse();
                    if let Ok(decoded) = std::str::from_utf8(&rev) {
                        if let Some(sfx) = decoded.strip_prefix('\x01') {
                            if !sfx.is_empty() {
                                rule.suffix_domains
                                    .push(sfx.trim_start_matches('.').to_owned());
                            }
                        } else if let Some(sfx) = decoded.strip_prefix('.') {
                            if !sfx.is_empty() {
                                rule.suffix_domains.push(sfx.to_owned());
                            }
                        } else if !decoded.is_empty() {
                            rule.exact_domains.push(decoded.to_owned());
                        }
                    }
                }
                queue.push_back(child);
            }
            if bm_idx >= max_bits {
                break;
            }
            bm_idx += 1;
            if label_idx >= labels.len() && queue.is_empty() {
                break;
            }
        }
        return Ok(());
    }
    Err(ZurvanError::Protocol(format!(
        "unsupported SRS domain matcher version: {ver}"
    )))
}

const MAX_SRS_INFLATED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SRS_RULE_DEPTH: usize = 16;

fn read_rule_entry(cur: &mut Cursor<'_>, depth: usize) -> Result<SrsRuleEntry> {
    if depth > MAX_SRS_RULE_DEPTH {
        return Err(ZurvanError::Protocol(
            "SRS logical rule nesting depth exceeds limit".into(),
        ));
    }
    let rule_type = cur.read_u8()?;
    match rule_type {
        0 => {
            let mut rule = SrsRuleData::default();
            loop {
                let item = cur.read_u8()?;
                match item {
                    ITEM_FINAL => {
                        rule.invert = cur.read_u8()? != 0;
                        return Ok(SrsRuleEntry::Default(Box::new(rule)));
                    }
                    ITEM_QUERY_TYPE => {
                        let count = usize::try_from(cur.read_uvarint()?)
                            .map_err(|_| ZurvanError::Protocol("SRS u16 list overflow".into()))?;
                        for _ in 0..count {
                            let _ = cur.read_u16_be()?;
                        }
                    }
                    ITEM_SOURCE_PORT => {
                        let count = usize::try_from(cur.read_uvarint()?).map_err(|_| {
                            ZurvanError::Protocol("SRS source port overflow".into())
                        })?;
                        for _ in 0..count {
                            rule.source_ports.push(cur.read_u16_be()?);
                        }
                    }
                    ITEM_PORT => {
                        let count = usize::try_from(cur.read_uvarint()?)
                            .map_err(|_| ZurvanError::Protocol("SRS port count overflow".into()))?;
                        for _ in 0..count {
                            rule.ports.push(cur.read_u16_be()?);
                        }
                    }
                    ITEM_DOMAIN => read_domain_item(cur, &mut rule)?,
                    ITEM_DOMAIN_KEYWORD => {
                        rule.keywords.extend(cur.read_string_list()?);
                    }
                    ITEM_DOMAIN_REGEX => {
                        rule.domain_regexes.extend(cur.read_string_list()?);
                    }
                    ITEM_IP_CIDR => read_ip_set_into(cur, &mut rule.ip_cidrs)?,
                    ITEM_SOURCE_IP_CIDR => read_ip_set_into(cur, &mut rule.source_ip_cidrs)?,
                    ITEM_PROCESS_NAME => {
                        rule.process_names.extend(cur.read_string_list()?);
                    }
                    ITEM_PROCESS_PATH => {
                        rule.process_paths.extend(cur.read_string_list()?);
                    }
                    ITEM_NETWORK => {
                        rule.networks.extend(cur.read_string_list()?);
                    }
                    ITEM_PORT_RANGE => {
                        rule.port_ranges.extend(cur.read_string_list()?);
                    }
                    ITEM_SOURCE_PORT_RANGE => {
                        rule.source_port_ranges.extend(cur.read_string_list()?);
                    }
                    ITEM_WIFI_SSID => {
                        rule.wifi_ssids.extend(cur.read_string_list()?);
                    }
                    ITEM_WIFI_BSSID => {
                        rule.wifi_bssids.extend(cur.read_string_list()?);
                    }
                    ITEM_PACKAGE_NAME | ITEM_ADGUARD_DOMAIN | ITEM_PROCESS_PATH_REGEX => {
                        let _ = cur.read_string_list()?;
                    }
                    ITEM_NETWORK_TYPE => {
                        let count = usize::try_from(cur.read_uvarint()?)
                            .map_err(|_| ZurvanError::Protocol("SRS net type overflow".into()))?;
                        let _ = cur.read_exact(count)?;
                    }
                    ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
                    other => {
                        return Err(ZurvanError::Protocol(format!(
                            "unknown SRS rule item tag: {other}"
                        )));
                    }
                }
            }
        }
        1 => {
            let mode = cur.read_u8()?;
            let count = usize::try_from(cur.read_uvarint()?)
                .map_err(|_| ZurvanError::Protocol("SRS logical subrule overflow".into()))?;
            let mut sub_rules = Vec::with_capacity(count.min(256));
            for _ in 0..count {
                sub_rules.push(read_rule_entry(cur, depth + 1)?);
            }
            let invert = cur.read_u8()? != 0;
            Ok(SrsRuleEntry::Logical(SrsLogicalRule {
                mode_and: mode == 0,
                invert,
                rules: sub_rules,
            }))
        }
        other => Err(ZurvanError::Protocol(format!(
            "unknown SRS rule type: {other}"
        ))),
    }
}

fn apply_rule_entry(entry: SrsRuleEntry, compiler: &mut RuleSetCompiler, decoded: &mut SrsDecoded) {
    match entry {
        SrsRuleEntry::Default(rule) => {
            let rule = *rule;
            if rule.invert {
                tracing::warn!("preserving inverted SRS rule separately instead of flattening");
                decoded.inverted_rules.push(rule);
                return;
            }
            for d in rule.exact_domains {
                compiler.add_exact_domain(&d);
            }
            for s in rule.suffix_domains {
                compiler.add_suffix_domain(&s);
            }
            for kw in rule.keywords {
                compiler.add_keyword(&kw);
            }
            for re in rule.domain_regexes {
                compiler.add_domain_regex(&re);
                decoded.domain_regexes.push(re);
            }
            for net in rule.ip_cidrs {
                compiler.add_cidr(net);
            }
            for p in rule.ports {
                compiler.add_port(p);
                decoded.ports.push(p);
            }
            for pn in rule.process_names {
                compiler.add_process_name(&pn);
                decoded.process_names.push(pn);
            }
            decoded.source_ip_cidrs.extend(rule.source_ip_cidrs);
            decoded.source_ports.extend(rule.source_ports);
            decoded.port_ranges.extend(rule.port_ranges);
            decoded.source_port_ranges.extend(rule.source_port_ranges);
            decoded.networks.extend(rule.networks);
            decoded.process_paths.extend(rule.process_paths);
            decoded.wifi_ssids.extend(rule.wifi_ssids);
            decoded.wifi_bssids.extend(rule.wifi_bssids);
        }
        SrsRuleEntry::Logical(logical) => {
            if logical.invert || logical.mode_and {
                tracing::warn!(
                    "preserving logical AND/inverted SRS rule separately instead of flattening"
                );
                decoded.logical_rules.push(logical);
            } else {
                for sub in logical.rules {
                    apply_rule_entry(sub, compiler, decoded);
                }
            }
        }
    }
}

pub fn is_srs_bytes(raw: &[u8]) -> bool {
    raw.len() >= 4 && raw[..3] == SRS_MAGIC
}

pub fn decode_srs(raw: &[u8]) -> Result<SrsDecoded> {
    if !is_srs_bytes(raw) {
        return Err(ZurvanError::Protocol("invalid SRS magic header".into()));
    }
    let version = raw[3];
    if !(SRS_VERSION_1..=SRS_VERSION_3).contains(&version) {
        return Err(ZurvanError::Protocol(format!(
            "unsupported SRS version: {version}"
        )));
    }
    let zlib = ZlibDecoder::new(&raw[4..]);
    let mut inflated = Vec::new();
    zlib.take(MAX_SRS_INFLATED_BYTES + 1)
        .read_to_end(&mut inflated)
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib inflate failed: {e}")))?;
    if inflated.len() as u64 > MAX_SRS_INFLATED_BYTES {
        return Err(ZurvanError::Protocol(
            "SRS inflated payload exceeds size limit".into(),
        ));
    }

    let mut cur = Cursor::new(&inflated);
    let rule_count = usize::try_from(cur.read_uvarint()?)
        .map_err(|_| ZurvanError::Protocol("SRS rule count overflow".into()))?;
    let mut compiler = RuleSetCompiler::new();
    let mut decoded = SrsDecoded {
        version,
        ..SrsDecoded::default()
    };
    for _ in 0..rule_count {
        let entry = read_rule_entry(&mut cur, 0)?;
        apply_rule_entry(entry, &mut compiler, &mut decoded);
    }
    decoded.data = compiler.finish();
    Ok(decoded)
}

pub fn compile_srs_bytes_to_zrs(raw: &[u8]) -> Result<Vec<u8>> {
    let decoded = decode_srs(raw)?;
    encode_zrs(&decoded.data)
}

fn write_uvarint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push(((x as u8) & 0x7f) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    write_uvarint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub fn encode_srs(data: &RuleSetData, version: u8) -> Result<Vec<u8>> {
    use std::io::Write as _;
    let mut body = Vec::new();
    write_uvarint(&mut body, 1);
    body.push(0);

    let mut domains = Vec::with_capacity(data.exact_domains.len() + data.suffix_domains.len());
    for d in &data.exact_domains {
        domains.push(d.clone());
    }
    for s in &data.suffix_domains {
        domains.push(format!(".{s}"));
    }
    if !domains.is_empty() {
        body.push(ITEM_DOMAIN);
        body.push(0);
        write_uvarint(&mut body, domains.len() as u64);
        for d in &domains {
            write_string(&mut body, d);
        }
    }
    if !data.keywords.is_empty() {
        body.push(ITEM_DOMAIN_KEYWORD);
        write_uvarint(&mut body, data.keywords.len() as u64);
        for k in &data.keywords {
            write_string(&mut body, k);
        }
    }
    if !data.domain_regexes.is_empty() {
        body.push(ITEM_DOMAIN_REGEX);
        write_uvarint(&mut body, data.domain_regexes.len() as u64);
        for re in &data.domain_regexes {
            write_string(&mut body, re);
        }
    }
    if !data.ports.is_empty() {
        body.push(ITEM_PORT);
        write_uvarint(&mut body, data.ports.len() as u64);
        for &p in &data.ports {
            body.extend_from_slice(&p.to_be_bytes());
        }
    }
    if !data.process_names.is_empty() {
        body.push(ITEM_PROCESS_NAME);
        write_uvarint(&mut body, data.process_names.len() as u64);
        for pn in &data.process_names {
            write_string(&mut body, pn);
        }
    }
    let ip_count = data.v4_ranges.len() + data.v6_ranges.len();
    if ip_count > 0 {
        body.push(ITEM_IP_CIDR);
        body.push(1);
        body.extend_from_slice(&(ip_count as u64).to_be_bytes());
        for (lo, hi) in &data.v4_ranges {
            write_uvarint(&mut body, 4);
            body.extend_from_slice(&lo.to_be_bytes());
            write_uvarint(&mut body, 4);
            body.extend_from_slice(&hi.to_be_bytes());
        }
        for (lo, hi) in &data.v6_ranges {
            write_uvarint(&mut body, 16);
            body.extend_from_slice(&lo.to_be_bytes());
            write_uvarint(&mut body, 16);
            body.extend_from_slice(&hi.to_be_bytes());
        }
    }
    body.push(ITEM_FINAL);
    body.push(0);

    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&SRS_MAGIC);
    out.push(version.clamp(SRS_VERSION_1, SRS_VERSION_3));
    let mut enc = ZlibEncoder::new(out, Compression::default());
    enc.write_all(&body)
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib compress: {e}")))?;
    enc.finish()
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib finish: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srs_encode_and_decode_roundtrip_all_rule_types() {
        let mut comp = RuleSetCompiler::new();
        comp.add_exact_domain("api.openai.com");
        comp.add_suffix_domain("google.com");
        comp.add_keyword("ads-tracker");
        comp.add_cidr("1.1.1.0/24".parse().unwrap());
        comp.add_cidr("2606:4700::/32".parse().unwrap());
        let data = comp.finish();

        let encoded = encode_srs(&data, SRS_VERSION_3).unwrap();
        assert!(is_srs_bytes(&encoded));
        let decoded = decode_srs(&encoded).unwrap();
        assert_eq!(decoded.version, SRS_VERSION_3);
        assert_eq!(decoded.data.exact_domains, vec!["api.openai.com"]);
        assert_eq!(decoded.data.suffix_domains, vec!["google.com"]);
        assert_eq!(decoded.data.keywords, vec!["ads-tracker"]);
        assert_eq!(decoded.data.v4_ranges.len(), 1);
        assert_eq!(decoded.data.v6_ranges.len(), 1);

        let zrs_bytes = compile_srs_bytes_to_zrs(&encoded).unwrap();
        assert_eq!(&zrs_bytes[..4], b"ZRS1");
    }
}
