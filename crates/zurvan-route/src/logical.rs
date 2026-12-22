use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalMode {
    And,
    Or,
}

#[derive(Debug, Clone, Default)]
pub struct ExtendedRouteContext {
    pub domain: Option<String>,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
    pub clash_mode: Option<String>,
    pub network_type: Option<String>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub client: Option<String>,
    pub auth_user: Option<String>,
    pub preferred_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum RoutePredicate {
    DomainSuffix(String),
    IpCidr(ipnet::IpNet),
    Port(u16),
    ClashMode(String),
    NetworkType(String),
    NetworkIsExpensive(bool),
    NetworkIsConstrained(bool),
    Client(String),
    AuthUser(String),
    PreferredBy(String),
    IpAcceptAny,
    Logical {
        mode: LogicalMode,
        rules: Vec<Self>,
        invert: bool,
    },
}

impl RoutePredicate {
    pub fn matches(&self, ctx: &ExtendedRouteContext) -> bool {
        match self {
            Self::DomainSuffix(suffix) => ctx.domain.as_deref().is_some_and(|d| {
                let dl = d.trim_end_matches('.').to_ascii_lowercase();
                let sl = suffix
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                !sl.is_empty()
                    && (dl == sl
                        || (dl.len() > sl.len()
                            && dl.ends_with(&sl)
                            && dl.as_bytes()[dl.len() - sl.len() - 1] == b'.'))
            }),
            Self::IpCidr(cidr) => ctx.dest_ip.is_some_and(|ip| cidr.contains(&ip)),
            Self::Port(p) => ctx.dest_port == *p,
            Self::ClashMode(m) => ctx
                .clash_mode
                .as_deref()
                .is_some_and(|cm| cm.eq_ignore_ascii_case(m)),
            Self::NetworkType(nt) => ctx
                .network_type
                .as_deref()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(nt)),
            Self::NetworkIsExpensive(flag) => ctx.network_is_expensive == *flag,
            Self::NetworkIsConstrained(flag) => ctx.network_is_constrained == *flag,
            Self::Client(c) => ctx
                .client
                .as_deref()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(c)),
            Self::AuthUser(u) => ctx.auth_user.as_deref().is_some_and(|cur| cur == u),
            Self::PreferredBy(tag) => ctx.preferred_by.iter().any(|t| t == tag),
            Self::IpAcceptAny => ctx.dest_ip.is_some(),
            Self::Logical {
                mode,
                rules,
                invert,
            } => {
                let raw = match mode {
                    LogicalMode::And => rules.iter().all(|r| r.matches(ctx)),
                    LogicalMode::Or => rules.iter().any(|r| r.matches(ctx)),
                };
                if *invert { !raw } else { raw }
            }
        }
    }
}
