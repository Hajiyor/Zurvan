use std::net::IpAddr;
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::PrefixSet;
use regex::Regex;
use zurvan_common::{Network, Result, ZurvanError};

use crate::domain_trie::DomainTrie;
use crate::zrs::MmapRuleSet;

#[derive(Debug, Clone)]
pub struct RouteContext<'a> {
    pub inbound_tag: &'a str,
    pub network: Network,
    pub protocol: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub user_id: Option<&'a str>,
    pub process_name: Option<&'a str>,
    pub process_uid: Option<u32>,
    pub wifi_ssid: Option<&'a str>,
    pub wifi_bssid: Option<&'a str>,
}

impl Default for RouteContext<'_> {
    fn default() -> Self {
        Self {
            inbound_tag: "",
            network: Network::Tcp,
            protocol: None,
            domain: None,
            dest_ip: None,
            dest_port: 0,
            source_ip: None,
            source_port: None,
            user_id: None,
            process_name: None,
            process_uid: None,
            wifi_ssid: None,
            wifi_bssid: None,
        }
    }
}

static WIFI_INFO: std::sync::OnceLock<std::sync::RwLock<(Option<String>, Option<String>)>> =
    std::sync::OnceLock::new();

pub fn set_wifi_info(ssid: Option<String>, bssid: Option<String>) {
    let lock = WIFI_INFO.get_or_init(|| std::sync::RwLock::new((None, None)));
    if let Ok(mut guard) = lock.write() {
        *guard = (ssid, bssid);
    }
}

pub fn current_wifi_info() -> (Option<String>, Option<String>) {
    WIFI_INFO
        .get()
        .and_then(|lock| lock.read().ok().map(|g| g.clone()))
        .unwrap_or((None, None))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteActionKind {
    #[default]
    Route,

    Reject,

    RejectDrop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub outbound: Arc<str>,
    pub matched_rule: Option<Arc<str>>,
    pub action: RouteActionKind,
}

#[derive(Debug, Default)]
pub struct RuleSpec {
    pub name: Option<String>,
    pub outbound: String,
    pub action: RouteActionKind,
    pub sub_rule: Option<String>,
    pub inbounds: Vec<String>,
    pub networks: Vec<Network>,
    pub protocols: Vec<String>,
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    pub ip_cidrs: Vec<IpNet>,
    pub source_ip_cidrs: Vec<IpNet>,
    pub ports: Vec<u16>,
    pub source_ports: Vec<u16>,
    pub port_ranges: Vec<(u16, u16)>,
    pub users: Vec<String>,
    pub process_names: Vec<String>,
    pub process_uids: Vec<u32>,
    pub wifi_ssids: Vec<String>,
    pub wifi_bssids: Vec<String>,
    pub rule_sets: Vec<Arc<MmapRuleSet>>,
}

pub struct CompiledRule {
    name: Option<Arc<str>>,
    outbound: Arc<str>,
    action: RouteActionKind,
    sub_rule: Option<String>,
    inbounds: Vec<String>,
    networks: Vec<Network>,
    protocols: Vec<String>,
    domain_trie: Option<DomainTrie>,
    keyword_ac: Option<AhoCorasick>,
    regexes: Vec<Regex>,
    v4_trie: Option<PrefixSet<Ipv4Net>>,
    v6_trie: Option<PrefixSet<Ipv6Net>>,
    source_v4_trie: Option<PrefixSet<Ipv4Net>>,
    source_v6_trie: Option<PrefixSet<Ipv6Net>>,
    ports: Vec<u16>,
    source_ports: Vec<u16>,
    port_ranges: Vec<(u16, u16)>,
    users: Vec<String>,
    process_names: Vec<String>,
    process_uids: Vec<u32>,
    wifi_ssids: Vec<String>,
    wifi_bssids: Vec<String>,
    rule_sets: Vec<Arc<MmapRuleSet>>,
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRule")
            .field("name", &self.name)
            .field("outbound", &self.outbound)
            .finish_non_exhaustive()
    }
}

impl CompiledRule {
    pub fn compile(spec: RuleSpec) -> Result<Self> {
        let domain_trie = if spec.domains.is_empty() && spec.domain_suffixes.is_empty() {
            None
        } else {
            let mut trie = DomainTrie::new();
            for d in &spec.domains {
                trie.insert_exact(d);
            }
            for s in &spec.domain_suffixes {
                trie.insert_suffix(s);
            }
            Some(trie)
        };

        let keyword_ac = if spec.domain_keywords.is_empty() {
            None
        } else {
            let lowered: Vec<String> = spec
                .domain_keywords
                .iter()
                .map(|k| k.to_ascii_lowercase())
                .collect();
            let ac = AhoCorasick::new(lowered)
                .map_err(|err| ZurvanError::Other(format!("aho-corasick build failed: {err}")))?;
            Some(ac)
        };

        let mut regexes = Vec::with_capacity(spec.domain_regexes.len());
        for pat in &spec.domain_regexes {
            let re = Regex::new(pat).map_err(|err| {
                ZurvanError::Other(format!("invalid domain regex '{pat}': {err}"))
            })?;
            regexes.push(re);
        }

        let mut v4_set: Option<PrefixSet<Ipv4Net>> = None;
        let mut v6_set: Option<PrefixSet<Ipv6Net>> = None;
        for cidr in spec.ip_cidrs {
            match cidr {
                IpNet::V4(v4) => {
                    v4_set.get_or_insert_with(PrefixSet::new).insert(v4.trunc());
                }
                IpNet::V6(v6) => {
                    v6_set.get_or_insert_with(PrefixSet::new).insert(v6.trunc());
                }
            }
        }

        let mut src_v4_set: Option<PrefixSet<Ipv4Net>> = None;
        let mut src_v6_set: Option<PrefixSet<Ipv6Net>> = None;
        for cidr in spec.source_ip_cidrs {
            match cidr {
                IpNet::V4(v4) => {
                    src_v4_set
                        .get_or_insert_with(PrefixSet::new)
                        .insert(v4.trunc());
                }
                IpNet::V6(v6) => {
                    src_v6_set
                        .get_or_insert_with(PrefixSet::new)
                        .insert(v6.trunc());
                }
            }
        }

        Ok(Self {
            name: spec.name.map(Arc::from),
            outbound: Arc::from(spec.outbound),
            action: spec.action,
            sub_rule: spec.sub_rule,
            inbounds: spec.inbounds,
            networks: spec.networks,
            protocols: spec.protocols,
            domain_trie,
            keyword_ac,
            regexes,
            v4_trie: v4_set,
            v6_trie: v6_set,
            source_v4_trie: src_v4_set,
            source_v6_trie: src_v6_set,
            ports: spec.ports,
            source_ports: spec.source_ports,
            port_ranges: spec.port_ranges,
            users: spec.users,
            process_names: spec.process_names,
            process_uids: spec.process_uids,
            wifi_ssids: spec.wifi_ssids,
            wifi_bssids: spec.wifi_bssids,
            rule_sets: spec.rule_sets,
        })
    }

    #[inline]
    pub fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        if !self.inbounds.is_empty() && !self.inbounds.iter().any(|t| t == ctx.inbound_tag) {
            return false;
        }
        if !self.networks.is_empty() && !self.networks.contains(&ctx.network) {
            return false;
        }
        if !self.protocols.is_empty() {
            let Some(proto) = ctx.protocol else {
                return false;
            };
            if !self.protocols.iter().any(|p| p.eq_ignore_ascii_case(proto)) {
                return false;
            }
        }
        if !self.users.is_empty() {
            let Some(uid) = ctx.user_id else {
                return false;
            };
            if !self.users.iter().any(|u| u == uid) {
                return false;
            }
        }
        if (!self.ports.is_empty() || !self.port_ranges.is_empty())
            && !self.ports.contains(&ctx.dest_port)
            && !self
                .port_ranges
                .iter()
                .any(|&(s, e)| ctx.dest_port >= s && ctx.dest_port <= e)
        {
            return false;
        }
        if !self.process_names.is_empty() {
            let Some(pname) = ctx.process_name else {
                return false;
            };
            if !self
                .process_names
                .iter()
                .any(|p| p == pname || (cfg!(windows) && p.eq_ignore_ascii_case(pname)))
            {
                return false;
            }
        }
        if !self.process_uids.is_empty() {
            let Some(puid) = ctx.process_uid else {
                return false;
            };
            if !self.process_uids.contains(&puid) {
                return false;
            }
        }

        if !self.source_ports.is_empty() {
            let Some(sp) = ctx.source_port else {
                return false;
            };
            if !self.source_ports.contains(&sp) {
                return false;
            }
        }
        if !self.wifi_ssids.is_empty() {
            let Some(ssid) = ctx.wifi_ssid else {
                return false;
            };
            if !self.wifi_ssids.iter().any(|s| s == ssid) {
                return false;
            }
        }
        if !self.wifi_bssids.is_empty() {
            let Some(bssid) = ctx.wifi_bssid else {
                return false;
            };
            if !self
                .wifi_bssids
                .iter()
                .any(|b| b.eq_ignore_ascii_case(bssid))
            {
                return false;
            }
        }
        if !self.matches_source_ip_conditions(ctx.source_ip) {
            return false;
        }

        if !self.matches_domain_conditions(ctx.domain) {
            return false;
        }
        if !self.matches_ip_conditions(ctx.dest_ip) {
            return false;
        }
        self.matches_rule_sets(ctx.dest_ip, ctx.domain)
    }

    #[inline]
    fn matches_source_ip_conditions(&self, source_ip: Option<IpAddr>) -> bool {
        if self.source_v4_trie.is_none() && self.source_v6_trie.is_none() {
            return true;
        }
        let Some(ip) = source_ip else {
            return false;
        };
        match ip {
            IpAddr::V4(v4) => self
                .source_v4_trie
                .as_ref()
                .is_some_and(|trie| trie.get_lpm(&Ipv4Net::from(v4)).is_some()),
            IpAddr::V6(v6) => self
                .source_v6_trie
                .as_ref()
                .is_some_and(|trie| trie.get_lpm(&Ipv6Net::from(v6)).is_some()),
        }
    }

    #[inline]
    fn matches_domain_conditions(&self, domain: Option<&str>) -> bool {
        let has_domain_matcher =
            self.domain_trie.is_some() || self.keyword_ac.is_some() || !self.regexes.is_empty();
        if !has_domain_matcher {
            return true;
        }
        let Some(domain) = domain else {
            return false;
        };
        if let Some(trie) = &self.domain_trie
            && trie.matches(domain)
        {
            return true;
        }
        if let Some(ac) = &self.keyword_ac
            && ac.is_match(&domain.to_ascii_lowercase())
        {
            return true;
        }
        self.regexes.iter().any(|re| re.is_match(domain))
    }

    #[inline]
    fn matches_ip_conditions(&self, dest_ip: Option<IpAddr>) -> bool {
        if self.v4_trie.is_none() && self.v6_trie.is_none() {
            return true;
        }
        let Some(ip) = dest_ip else {
            return false;
        };
        match ip {
            IpAddr::V4(v4) => self
                .v4_trie
                .as_ref()
                .is_some_and(|trie| trie.get_lpm(&Ipv4Net::from(v4)).is_some()),
            IpAddr::V6(v6) => self
                .v6_trie
                .as_ref()
                .is_some_and(|trie| trie.get_lpm(&Ipv6Net::from(v6)).is_some()),
        }
    }

    #[inline]
    fn matches_rule_sets(&self, dest_ip: Option<IpAddr>, domain: Option<&str>) -> bool {
        if self.rule_sets.is_empty() {
            return true;
        }
        for rs in &self.rule_sets {
            if let Some(ip) = dest_ip
                && rs.matches_ip(ip)
            {
                return true;
            }
            if let Some(dom) = domain
                && rs.matches_domain(dom)
            {
                return true;
            }
        }
        false
    }
}

#[derive(Debug)]
pub struct Router {
    rules: Vec<CompiledRule>,
    sub_rules: std::collections::BTreeMap<String, Vec<CompiledRule>>,
    final_outbound: Arc<str>,
}

impl Router {
    pub fn new(specs: Vec<RuleSpec>, final_outbound: impl Into<Arc<str>>) -> Result<Self> {
        Self::with_sub_rules(specs, std::collections::BTreeMap::new(), final_outbound)
    }

    pub fn with_sub_rules(
        specs: Vec<RuleSpec>,
        sub_rule_specs: std::collections::BTreeMap<String, Vec<RuleSpec>>,
        final_outbound: impl Into<Arc<str>>,
    ) -> Result<Self> {
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            rules.push(CompiledRule::compile(spec)?);
        }
        let mut sub_rules = std::collections::BTreeMap::new();
        for (name, sub_specs) in sub_rule_specs {
            let mut compiled = Vec::with_capacity(sub_specs.len());
            for spec in sub_specs {
                compiled.push(CompiledRule::compile(spec)?);
            }
            sub_rules.insert(name, compiled);
        }
        Ok(Self {
            rules,
            sub_rules,
            final_outbound: final_outbound.into(),
        })
    }

    #[inline]
    pub fn route(&self, ctx: &RouteContext<'_>) -> RouteDecision {
        if let Some(decision) = self.eval_rules(&self.rules, ctx, 0) {
            return decision;
        }
        RouteDecision {
            outbound: Arc::clone(&self.final_outbound),
            matched_rule: None,
            action: RouteActionKind::Route,
        }
    }

    fn eval_rules(
        &self,
        rules: &[CompiledRule],
        ctx: &RouteContext<'_>,
        depth: u8,
    ) -> Option<RouteDecision> {
        const MAX_SUB_RULE_DEPTH: u8 = 8;
        for rule in rules {
            if !rule.matches(ctx) {
                continue;
            }
            if let Some(sub_name) = &rule.sub_rule {
                if depth >= MAX_SUB_RULE_DEPTH {
                    continue;
                }
                let Some(nested) = self.sub_rules.get(sub_name) else {
                    continue;
                };
                if let Some(sub_decision) = self.eval_rules(nested, ctx, depth + 1) {
                    return Some(sub_decision);
                }
                continue;
            }
            return Some(RouteDecision {
                outbound: Arc::clone(&rule.outbound),
                matched_rule: rule.name.clone(),
                action: rule.action,
            });
        }
        None
    }
}
