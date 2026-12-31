use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use ipnet::IpNet;
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Default)]
pub struct HostsResolver {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str, ips: Vec<IpAddr>) {
        self.entries.insert(
            domain.trim().trim_end_matches('.').to_ascii_lowercase(),
            ips,
        );
    }

    pub fn parse_hosts_text(&mut self, content: &str) {
        for line in content.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            let mut parts = clean.split_whitespace();
            let Some(ip_str) = parts.next() else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            for host in parts {
                let key = host.trim_end_matches('.').to_ascii_lowercase();
                self.entries.entry(key).or_default().push(ip);
            }
        }
    }

    pub fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.entries.get(&key).cloned().unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct RcodeResolver {
    pub rcode: u8,
}

impl RcodeResolver {
    pub const fn new(rcode: u8) -> Self {
        Self { rcode }
    }
}

#[derive(Debug, Clone)]
pub struct DhcpResolver {
    pub interface: Option<String>,
    pub servers: Vec<IpAddr>,
}

impl DhcpResolver {
    pub fn from_resolv_conf(interface: Option<String>) -> Self {
        let mut servers = Vec::new();
        if let Some(ref iface) = interface {
            Self::collect_interface_servers(iface, &mut servers);
        }
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                Self::parse_resolv_conf_text(&raw, &mut servers);
                if !servers.is_empty() && path == "/etc/resolv.conf" {
                    break;
                }
            }
        }
        Self { interface, servers }
    }

    fn parse_resolv_conf_text(raw: &str, out: &mut Vec<IpAddr>) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(ip_s) = rest.split_whitespace().next()
                && let Ok(ip) = ip_s.parse::<IpAddr>()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn collect_interface_servers(iface: &str, out: &mut Vec<IpAddr>) {
        if let Ok(output) = std::process::Command::new("nmcli")
            .args(["-g", "IP4.DNS,IP6.DNS", "device", "show", iface])
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                for token in line.split(['|', ',', ' ']) {
                    let t = token.trim();
                    if let Ok(ip) = t.parse::<IpAddr>()
                        && !out.contains(&ip)
                    {
                        out.push(ip);
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn collect_interface_servers(_iface: &str, _out: &mut Vec<IpAddr>) {}
}

#[derive(Debug, Default, Clone)]
pub struct TailscaleDnsResolver {
    records: Arc<RwLock<BTreeMap<String, Vec<IpAddr>>>>,
}

impl TailscaleDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_record(&self, name: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.records.write() {
            g.insert(name.trim().trim_end_matches('.').to_ascii_lowercase(), ips);
        }
    }

    pub fn remove_record(&self, name: &str) {
        if let Ok(mut g) = self.records.write() {
            g.remove(&name.trim().trim_end_matches('.').to_ascii_lowercase());
        }
    }

    pub fn update_entries(&self, entries: impl IntoIterator<Item = (String, Vec<IpAddr>)>) {
        if let Ok(mut g) = self.records.write() {
            for (name, ips) in entries {
                g.insert(name.trim().trim_end_matches('.').to_ascii_lowercase(), ips);
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.records.write() {
            g.clear();
        }
    }

    pub fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let needle = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.records
            .read()
            .ok()
            .and_then(|g| g.get(&needle).cloned())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
struct SingleFakePool {
    cidr: IpNet,
    capacity: usize,
    next_offset: u128,
    domain_to_ip: HashMap<String, IpAddr>,
    ip_to_domain: HashMap<IpAddr, String>,
    lru: VecDeque<IpAddr>,
}

impl SingleFakePool {
    fn new(cidr: IpNet, capacity: usize) -> Self {
        Self {
            cidr,
            capacity: capacity.max(16),
            next_offset: 0,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn contains_domain(&self, domain: &str) -> Option<IpAddr> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.domain_to_ip.get(&key).copied()
    }

    fn promote(&mut self, ip: IpAddr) {
        if let Some(pos) = self.lru.iter().position(|&item| item == ip) {
            self.lru.remove(pos);
            self.lru.push_back(ip);
        }
    }

    fn allocate(&mut self, domain: &str) -> IpAddr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.get(&key) {
            self.promote(existing);
            return existing;
        }
        if self.lru.len() >= self.capacity
            && let Some(old_ip) = self.lru.pop_front()
            && let Some(old_dom) = self.ip_to_domain.remove(&old_ip)
        {
            self.domain_to_ip.remove(&old_dom);
        }
        let ip = match self.cidr {
            IpNet::V4(v4net) => {
                let base = u32::from(v4net.network());
                let host_bits = 32 - u32::from(v4net.prefix_len());
                let max_hosts: u128 = if host_bits >= 32 {
                    u128::from(u32::MAX)
                } else {
                    u128::from((1_u32 << host_bits).saturating_sub(2).max(1))
                };
                let offset = (self.next_offset % max_hosts) as u32 + 1;
                self.next_offset = (self.next_offset + 1) % max_hosts;
                IpAddr::V4(Ipv4Addr::from(base.wrapping_add(offset)))
            }
            IpNet::V6(v6net) => {
                let base = u128::from(v6net.network());
                let host_bits = 128 - u32::from(v6net.prefix_len());
                let max_hosts: u128 = if host_bits >= 128 {
                    u128::MAX
                } else {
                    (1_u128 << host_bits).saturating_sub(2).max(1)
                };
                let offset = (self.next_offset % max_hosts) + 1;
                self.next_offset = (self.next_offset + 1) % max_hosts;
                IpAddr::V6(Ipv6Addr::from(base.wrapping_add(offset)))
            }
        };
        if let Some(prev_dom) = self.ip_to_domain.insert(ip, key.clone()) {
            self.domain_to_ip.remove(&prev_dom);
            self.lru.retain(|&item| item != ip);
        }
        self.domain_to_ip.insert(key, ip);
        self.lru.push_back(ip);
        ip
    }

    fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.ip_to_domain.get(&ip).cloned()
    }
}

#[derive(Debug)]
pub struct MultiPoolFakeIp {
    pools: RwLock<Vec<SingleFakePool>>,
    v4_rr: AtomicUsize,
    v6_rr: AtomicUsize,
}

impl MultiPoolFakeIp {
    pub fn new(specs: Vec<(IpNet, usize)>) -> Self {
        let pools = specs
            .into_iter()
            .map(|(cidr, cap)| SingleFakePool::new(cidr, cap))
            .collect();
        Self {
            pools: RwLock::new(pools),
            v4_rr: AtomicUsize::new(0),
            v6_rr: AtomicUsize::new(0),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Result<IpAddr> {
        let mut guard = self
            .pools
            .write()
            .map_err(|_| ZurvanError::Other("multipool fakeip lock poisoned".into()))?;
        let mut v4_indices = Vec::new();
        for (idx, pool) in guard.iter().enumerate() {
            if matches!(pool.cidr, IpNet::V4(_)) {
                v4_indices.push(idx);
            }
        }
        if v4_indices.is_empty() {
            return Err(ZurvanError::Protocol(
                "no IPv4 FakeDNS pool configured".into(),
            ));
        }
        for &idx in &v4_indices {
            if let Some(existing) = guard[idx].contains_domain(domain) {
                guard[idx].promote(existing);
                return Ok(existing);
            }
        }
        let start = self.v4_rr.fetch_add(1, Ordering::Relaxed) % v4_indices.len();
        let chosen = v4_indices
            .iter()
            .cycle()
            .skip(start)
            .take(v4_indices.len())
            .copied()
            .find(|&idx| guard[idx].lru.len() < guard[idx].capacity)
            .unwrap_or(v4_indices[start]);
        Ok(guard[chosen].allocate(domain))
    }

    pub fn allocate_v6(&self, domain: &str) -> Result<IpAddr> {
        let mut guard = self
            .pools
            .write()
            .map_err(|_| ZurvanError::Other("multipool fakeip lock poisoned".into()))?;
        let mut v6_indices = Vec::new();
        for (idx, pool) in guard.iter().enumerate() {
            if matches!(pool.cidr, IpNet::V6(_)) {
                v6_indices.push(idx);
            }
        }
        if v6_indices.is_empty() {
            return Err(ZurvanError::Protocol(
                "no IPv6 FakeDNS pool configured".into(),
            ));
        }
        for &idx in &v6_indices {
            if let Some(existing) = guard[idx].contains_domain(domain) {
                guard[idx].promote(existing);
                return Ok(existing);
            }
        }
        let start = self.v6_rr.fetch_add(1, Ordering::Relaxed) % v6_indices.len();
        let chosen = v6_indices
            .iter()
            .cycle()
            .skip(start)
            .take(v6_indices.len())
            .copied()
            .find(|&idx| guard[idx].lru.len() < guard[idx].capacity)
            .unwrap_or(v6_indices[start]);
        Ok(guard[chosen].allocate(domain))
    }

    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        let guard = self.pools.read().ok()?;
        for pool in guard.iter() {
            if let Some(dom) = pool.reverse_lookup(ip) {
                return Some(dom);
            }
        }
        None
    }
}

pub fn encode_edns0_client_subnet(subnet: IpNet) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&8_u16.to_be_bytes());
    let (family, prefix_len, addr_bytes): (u16, u8, Vec<u8>) = match subnet {
        IpNet::V4(v4) => {
            let p = v4.prefix_len();
            let byte_len = usize::from(p).div_ceil(8);
            (1, p, v4.network().octets()[..byte_len].to_vec())
        }
        IpNet::V6(v6) => {
            let p = v6.prefix_len();
            let byte_len = usize::from(p).div_ceil(8);
            (2, p, v6.network().octets()[..byte_len].to_vec())
        }
    };
    let opt_len = (4 + addr_bytes.len()) as u16;
    out.extend_from_slice(&opt_len.to_be_bytes());
    out.extend_from_slice(&family.to_be_bytes());
    out.push(prefix_len);
    out.push(0);
    out.extend_from_slice(&addr_bytes);
    out
}

fn build_dns_answer_with_lookup<F>(
    query: &hickory_proto::op::Message,
    mut lookup: F,
) -> hickory_proto::op::Message
where
    F: FnMut(&str) -> Vec<IpAddr>,
{
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record, RecordType};

    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query.op_code());
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);

    let mut any_found = false;
    for q in query.queries() {
        resp.add_query(q.clone());
        let ips = lookup(&q.name().to_utf8());
        if !ips.is_empty() {
            any_found = true;
        }
        for ip in ips {
            match (q.query_type(), ip) {
                (RecordType::A | RecordType::ANY, IpAddr::V4(v4)) => {
                    resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(v4))));
                }
                (RecordType::AAAA | RecordType::ANY, IpAddr::V6(v6)) => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::AAAA(AAAA(v6)),
                    ));
                }
                _ => {}
            }
        }
    }
    resp.set_response_code(if any_found {
        ResponseCode::NoError
    } else {
        ResponseCode::NXDomain
    });
    resp
}

fn build_dns_rcode_message(
    query: &hickory_proto::op::Message,
    rcode: u8,
) -> hickory_proto::op::Message {
    use hickory_proto::op::{Message, MessageType, ResponseCode};

    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query.op_code());
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::from(0, rcode));
    for q in query.queries() {
        resp.add_query(q.clone());
    }
    resp
}

#[derive(Debug)]
pub struct HostsUpstream {
    tag: String,
    resolver: HostsResolver,
}

impl HostsUpstream {
    pub fn new(tag: String, resolver: HostsResolver) -> Self {
        Self { tag, resolver }
    }

    pub fn from_system_hosts(tag: String) -> Self {
        let mut resolver = HostsResolver::new();
        if let Ok(content) = std::fs::read_to_string("/etc/hosts") {
            resolver.parse_hosts_text(&content);
        }
        Self { tag, resolver }
    }
}

impl crate::DnsUpstream for HostsUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move {
            Ok(build_dns_answer_with_lookup(query, |domain| {
                self.resolver.lookup(domain)
            }))
        })
    }
}

#[derive(Debug)]
pub struct RcodeUpstream {
    tag: String,
    resolver: RcodeResolver,
}

impl RcodeUpstream {
    pub const fn new(tag: String, rcode: u8) -> Self {
        Self {
            tag,
            resolver: RcodeResolver { rcode },
        }
    }
}

impl crate::DnsUpstream for RcodeUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move { Ok(build_dns_rcode_message(query, self.resolver.rcode)) })
    }
}

#[derive(Debug)]
pub struct TailscaleDnsUpstream {
    tag: String,
    resolver: TailscaleDnsResolver,
}

impl TailscaleDnsUpstream {
    pub fn new(tag: String, resolver: TailscaleDnsResolver) -> Self {
        Self { tag, resolver }
    }
}

impl crate::DnsUpstream for TailscaleDnsUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move {
            Ok(build_dns_answer_with_lookup(query, |domain| {
                self.resolver.lookup(domain)
            }))
        })
    }
}

#[derive(Debug)]
pub struct DhcpUpstream {
    tag: String,
    upstreams: Vec<crate::UdpUpstream>,
}

impl DhcpUpstream {
    pub fn new(tag: String, interface: Option<String>, timeout: std::time::Duration) -> Self {
        let discovered = DhcpResolver::from_resolv_conf(interface);
        let mut upstreams: Vec<crate::UdpUpstream> = discovered
            .servers
            .into_iter()
            .map(|ip| {
                crate::UdpUpstream::new(tag.clone(), std::net::SocketAddr::new(ip, 53), timeout)
            })
            .collect();
        if upstreams.is_empty() {
            upstreams.push(crate::UdpUpstream::new(
                tag.clone(),
                std::net::SocketAddr::from(([1, 1, 1, 1], 53)),
                timeout,
            ));
        }
        Self { tag, upstreams }
    }
}

impl crate::DnsUpstream for DhcpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move {
            let mut last_err = None;
            for upstream in &self.upstreams {
                match upstream.exchange(query).await {
                    Ok(resp) => return Ok(resp),
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err
                .unwrap_or_else(|| ZurvanError::Other("no DHCP DNS servers available".to_owned())))
        })
    }
}
