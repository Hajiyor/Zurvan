use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::secret::SecretString;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub log: LogConfig,

    #[serde(default)]
    pub dns: Option<DnsConfig>,

    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,

    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,

    #[serde(default)]
    pub route: RouteConfig,

    #[serde(default)]
    pub api: Option<ApiConfig>,

    #[serde(default)]
    pub reverse: Option<ReverseConfig>,

    #[serde(default)]
    pub policy: Option<PolicyConfig>,

    #[serde(default)]
    pub services: Vec<ServiceConfig>,

    #[serde(default)]
    pub experimental: ExperimentalConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: LogLevel,

    #[serde(default)]
    pub format: LogFormat,

    #[serde(default)]
    pub output: Option<PathBuf>,

    #[serde(default = "default_true")]
    pub timestamp: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: LogFormat::default(),
            output: None,
            timestamp: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Compact,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStrategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
    AsIs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,

    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,

    #[serde(default, rename = "final")]
    pub final_server: Option<String>,

    #[serde(default)]
    pub strategy: DomainStrategy,

    #[serde(default = "default_dns_cache_capacity")]
    pub cache_capacity: usize,

    #[serde(default)]
    pub fakeip: Option<FakeIpConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    pub address: String,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub strategy: Option<DomainStrategy>,
    #[serde(default)]
    pub client_subnet: Option<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    pub server: String,
    #[serde(default)]
    pub disable_cache: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub inet4_range: IpNet,
    #[serde(default)]
    pub inet6_range: Option<IpNet>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundSockoptConfig {
    #[serde(default)]
    pub tcp_fast_open: Option<bool>,
    #[serde(default)]
    pub tcp_keep_alive_idle: Option<u64>,
    #[serde(default)]
    pub mark: Option<u32>,
    #[serde(default)]
    pub tproxy: Option<String>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub reuse_port: Option<bool>,
    #[serde(default)]
    pub dial_mode: Option<String>,
    #[serde(default)]
    pub tcp_mptcp: Option<bool>,
    #[serde(default)]
    pub tcp_congestion: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundFallbackConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    pub dest: String,
    #[serde(default)]
    pub xver: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub tag: String,

    #[serde(default = "default_listen_addr")]
    pub listen: String,

    #[serde(default)]
    pub listen_port: u16,

    #[serde(default)]
    pub sniff: bool,

    #[serde(default)]
    pub sniff_override_destination: bool,

    #[serde(default)]
    pub sockopt: Option<InboundSockoptConfig>,

    #[serde(default)]
    pub finalmask: Option<OutboundFinalmaskConfig>,

    #[serde(default)]
    pub fallbacks: Vec<InboundFallbackConfig>,

    #[serde(flatten)]
    pub settings: InboundSettings,
}

impl InboundConfig {
    pub fn parsed_listen_ip(&self) -> Result<IpAddr, std::net::AddrParseError> {
        self.listen.parse()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum InboundSettings {
    Socks {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Http {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Mixed {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Vless {
        #[serde(default)]
        users: Vec<VlessUser>,
        #[serde(default)]
        decryption: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Vmess {
        #[serde(default)]
        users: Vec<VlessUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    WireGuard {
        private_key: SecretString,
        #[serde(default)]
        peers: Vec<String>,
        #[serde(default)]
        mtu: Option<u16>,
    },
    Trojan {
        #[serde(default)]
        users: Vec<TrojanUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        method: String,
        password: SecretString,
        #[serde(default)]
        users: Vec<ShadowsocksUser>,
    },
    Hysteria2 {
        #[serde(default)]
        users: Vec<Hysteria2User>,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        #[serde(default)]
        obfs: Option<Hysteria2ObfsConfig>,
        #[serde(default)]
        ports: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    Tuic {
        #[serde(default)]
        users: Vec<TuicUser>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    AnyTls {
        #[serde(default)]
        users: Vec<AnyTlsUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    DnsTunnel {
        protocol: DnsTunnelProtocol,
        domain: String,
        #[serde(default)]
        private_key: Option<SecretString>,
        #[serde(default)]
        record_type: Option<String>,
        #[serde(default)]
        clientid_size: Option<usize>,
        #[serde(default)]
        max_qname_len: Option<usize>,
        #[serde(default)]
        dnstt_compat: bool,
        #[serde(default)]
        mkey: Option<SecretString>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        alpn: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        users: Vec<DnsTunnelUser>,
        #[serde(default)]
        target_addr: Option<String>,
    },
    Tun {
        #[serde(default)]
        interface_name: Option<String>,
        #[serde(default)]
        inet4_address: Option<IpNet>,
        #[serde(default)]
        inet6_address: Option<IpNet>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        auto_route: bool,
        #[serde(default)]
        strict_route: bool,
    },
    Tproxy {
        #[serde(default)]
        network: Option<String>,
    },
    Redirect,
    Tunnel {
        target_host: String,
        target_port: u16,
    },
    Tailscale {
        #[serde(default)]
        control_url: Option<String>,
        #[serde(default)]
        auth_key: Option<SecretString>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        state_dir: Option<PathBuf>,
        #[serde(default)]
        ephemeral: bool,
        #[serde(default)]
        advertise_exit_node: bool,
        #[serde(default)]
        advertise_routes: Vec<String>,
        #[serde(default)]
        accept_routes: bool,
    },
    Masque {
        tls: TlsServerConfig,
    },
    Naive {
        #[serde(default)]
        users: Vec<AuthUser>,
        tls: TlsServerConfig,
    },
    ShadowTls {
        #[serde(default = "default_shadowtls_version")]
        version: u8,
        handshake_server: String,
        #[serde(default = "default_https_port")]
        handshake_port: u16,
        #[serde(default)]
        passwords: Vec<SecretString>,
        #[serde(default)]
        detour: Option<String>,
    },
    Hysteria1 {
        #[serde(default)]
        auth_str: Option<SecretString>,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        tls: TlsServerConfig,
    },
    Mieru {
        username: String,
        password: SecretString,
        #[serde(default = "default_mieru_mtu")]
        mtu: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthUser {
    pub username: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: SecretString,
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsTunnelUser {
    pub name: String,
    pub token: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksUser {
    pub name: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2ObfsConfig {
    #[serde(rename = "type")]
    pub kind: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: SecretString,
    pub password: SecretString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HappyEyeballsSettings {
    #[serde(default)]
    pub try_delay_ms: Option<u64>,
    #[serde(default)]
    pub prioritize_ipv6: Option<bool>,
    #[serde(default)]
    pub interleave: Option<usize>,
    #[serde(default)]
    pub assurance_first_interleave: Option<bool>,
    #[serde(default)]
    pub success_definition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NoResponseFallbackConfig {
    pub dialer_proxy: String,
    #[serde(default = "default_fallback_wait_ms")]
    pub wait_ms: u64,
    #[serde(default = "default_fallback_max_buffer")]
    pub max_buffer_size: usize,
    #[serde(default)]
    pub pass_primary_conn_address: bool,
}

const fn default_fallback_wait_ms() -> u64 {
    2500
}

const fn default_fallback_max_buffer() -> usize {
    64 * 1024
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundSockoptConfig {
    #[serde(default)]
    pub dial_mode: Option<String>,
    #[serde(default)]
    pub tcp_user_timeout_ms: Option<u64>,
    #[serde(default)]
    pub tcp_handshake_timeout_ms: Option<u64>,
    #[serde(default)]
    pub happy_eyeballs: Option<HappyEyeballsSettings>,
    #[serde(default)]
    pub no_response_fallback: Option<NoResponseFallbackConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum FinalmaskTcpStepConfig {
    Merge {
        #[serde(default)]
        min_len: Option<usize>,
        #[serde(default)]
        max_len: Option<usize>,
        #[serde(default)]
        wait_ms: Option<u64>,
    },
    Fragment {
        #[serde(default)]
        packets: Option<String>,
        #[serde(default)]
        lengths: Option<String>,
        #[serde(default)]
        delays: Option<String>,
        #[serde(default)]
        max_split: Option<usize>,
    },
    Borrow {
        #[serde(default)]
        data: Option<String>,
    },
    HeaderCustom {
        #[serde(default)]
        client_hex: Option<String>,
        #[serde(default)]
        server_hex: Option<String>,
    },
    Sudoku {
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        ascii_bias: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalmaskUdpNoiseConfig {
    #[serde(default)]
    pub count: Option<usize>,
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub secret: Option<SecretString>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundFinalmaskConfig {
    #[serde(default)]
    pub tcp: Vec<FinalmaskTcpStepConfig>,
    #[serde(default)]
    pub udp: Vec<FinalmaskUdpNoiseConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: String,

    #[serde(default)]
    pub detour: Option<String>,

    #[serde(default)]
    pub sockopt: Option<OutboundSockoptConfig>,

    #[serde(default)]
    pub finalmask: Option<OutboundFinalmaskConfig>,

    #[serde(flatten)]
    pub settings: OutboundSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockMode {
    #[default]
    Silent,
    Rst,
    Nxdomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutboundSettings {
    Direct {
        #[serde(default)]
        bind_interface: Option<String>,
        #[serde(default)]
        routing_mark: Option<u32>,
        #[serde(default)]
        domain_strategy: Option<DomainStrategy>,
    },
    Block {
        #[serde(default)]
        mode: BlockMode,
    },
    Socks {
        server: String,
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
    },
    Http {
        server: String,
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    Vless {
        server: String,
        server_port: u16,
        uuid: SecretString,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        encryption: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Vmess {
        server: String,
        server_port: u16,
        uuid: SecretString,
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Trojan {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        server: String,
        server_port: u16,
        method: String,
        password: SecretString,
    },
    ShadowTls {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        version: Option<u8>,
    },
    Ssh {
        server: String,
        server_port: u16,
        user: String,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        private_key: Option<SecretString>,
        #[serde(default)]
        private_key_path: Option<String>,
        #[serde(default)]
        private_key_passphrase: Option<SecretString>,
        #[serde(default)]
        host_key: Vec<String>,
        #[serde(default)]
        host_key_algorithms: Vec<String>,
        #[serde(default)]
        client_version: Option<String>,
        #[serde(default)]
        keepalive_interval_secs: Option<u64>,
        #[serde(default)]
        keepalive_max: Option<usize>,
    },
    Hysteria2 {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        #[serde(default)]
        obfs: Option<Hysteria2ObfsConfig>,
        #[serde(default)]
        ports: Option<String>,
        #[serde(default)]
        hop_interval: Option<u64>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    Tuic {
        server: String,
        server_port: u16,
        uuid: SecretString,
        password: SecretString,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    AnyTls {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    WireGuard {
        server: String,
        server_port: u16,
        private_key: SecretString,
        peer_public_key: String,
        #[serde(default)]
        pre_shared_key: Option<SecretString>,
        #[serde(default)]
        local_address: Vec<IpNet>,
        #[serde(default)]
        mtu: Option<u16>,
    },
    Tailscale {
        #[serde(default)]
        control_url: Option<String>,
        #[serde(default)]
        auth_key: Option<SecretString>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        state_dir: Option<PathBuf>,
        #[serde(default)]
        ephemeral: bool,
        #[serde(default)]
        exit_node: Option<String>,
        #[serde(default)]
        exit_node_allow_lan_access: bool,
        #[serde(default)]
        accept_routes: bool,
        #[serde(default)]
        udp_timeout_secs: Option<u64>,
        #[serde(default)]
        derp_url: Option<String>,
        #[serde(default)]
        derp_only: bool,
    },
    Masque {
        server: String,
        #[serde(default = "default_https_port")]
        server_port: u16,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        uri_template: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
    },
    Naive {
        server: String,
        #[serde(default = "default_https_port")]
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        insecure: bool,
        #[serde(default = "default_true")]
        padding: bool,
    },
    Tor {
        #[serde(default)]
        executable_path: Option<PathBuf>,
        #[serde(default)]
        data_directory: Option<PathBuf>,
        #[serde(default)]
        extra_args: Vec<String>,
        #[serde(default)]
        socks_addr: Option<String>,
    },
    Hysteria1 {
        server: String,
        server_port: u16,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        auth_str: Option<SecretString>,
        #[serde(default)]
        obfs: Option<SecretString>,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        #[serde(default)]
        insecure: bool,
    },
    Mieru {
        server: String,
        server_port: u16,
        username: String,
        password: SecretString,
        #[serde(default = "default_mieru_mtu")]
        mtu: usize,
    },
    OpenVpn {
        server: String,
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        sni: Option<String>,
    },
    OpenConnect {
        server: String,
        #[serde(default = "default_https_port")]
        server_port: u16,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        cookie: Option<SecretString>,
    },
    DnsTunnel {
        protocol: DnsTunnelProtocol,
        domain: String,
        #[serde(default)]
        resolvers: Vec<String>,
        #[serde(default)]
        pubkey: Option<String>,
        #[serde(default)]
        record_type: Option<String>,
        #[serde(default)]
        clientid_size: Option<usize>,
        #[serde(default)]
        max_qname_len: Option<usize>,
        #[serde(default)]
        dnstt_compat: bool,
        #[serde(default)]
        cert: Option<String>,
        #[serde(default)]
        alpn: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        mkey: Option<SecretString>,
        #[serde(default)]
        auth_token: Option<SecretString>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        schedule: Option<String>,
        #[serde(default)]
        backend: Option<String>,
    },
    Selector {
        outbounds: Vec<String>,
        #[serde(default)]
        default: Option<String>,
    },
    UrlTest {
        outbounds: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        interval_secs: Option<u64>,
        #[serde(default)]
        tolerance_ms: Option<u64>,
    },
    Fallback {
        outbounds: Vec<String>,
    },
    LoadBalance {
        outbounds: Vec<String>,
        #[serde(default)]
        strategy: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsTunnelProtocol {
    Dnstt,
    Vaydns,
    Noizdns,
    Slipstream,
    Masterdns,
    Iodine,
}

impl DnsTunnelProtocol {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dnstt" => Ok(Self::Dnstt),
            "vaydns" => Ok(Self::Vaydns),
            "noizdns" => Ok(Self::Noizdns),
            "slipstream" => Ok(Self::Slipstream),
            "masterdns" | "masterdnsvpn" => Ok(Self::Masterdns),
            "iodine" => Ok(Self::Iodine),
            other => Err(format!("unsupported dns tunnel protocol '{other}'")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dnstt => "dnstt",
            Self::Vaydns => "vaydns",
            Self::Noizdns => "noizdns",
            Self::Slipstream => "slipstream",
            Self::Masterdns => "masterdns",
            Self::Iodine => "iodine",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub reality: Option<RealityServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub handshake_server: String,
    #[serde(default = "default_https_port")]
    pub handshake_port: u16,
    pub private_key: SecretString,
    #[serde(default)]
    pub short_ids: Vec<SecretString>,
    #[serde(default)]
    pub server_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub ech: bool,
    #[serde(default)]
    pub reality: Option<RealityClientConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityClientConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub public_key: String,
    #[serde(default)]
    pub short_id: Option<SecretString>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct XmuxSettings {
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub c_max_reuse_times: Option<usize>,
    #[serde(default)]
    pub h_max_request_times: Option<usize>,
    #[serde(default)]
    pub h_max_reusable_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpDownloadSettings {
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub tls: Option<TlsClientConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TransportConfig {
    Xhttp {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        sc_max_each_post_bytes: Option<usize>,
        #[serde(default)]
        xmux: Option<XmuxSettings>,
        #[serde(default)]
        download_settings: Option<Box<XhttpDownloadSettings>>,
    },
    Ws {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        early_data_header: Option<String>,
        #[serde(default)]
        max_early_data: Option<usize>,
    },
    TcpHttp {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
    },
    HttpUpgrade {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        #[serde(default)]
        service_name: Option<String>,
    },
    Mkcp {
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        tti_ms: Option<u16>,
        #[serde(default)]
        uplink_capacity_mbps: Option<u32>,
        #[serde(default)]
        downlink_capacity_mbps: Option<u32>,
        #[serde(default)]
        congestion: bool,
        #[serde(default)]
        seed: Option<String>,
    },
    Meek {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        path: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleAction {
    #[default]
    Route,

    Reject,

    RejectDrop,

    Sniff,

    Resolve,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,

    #[serde(default)]
    pub sub_rules: std::collections::BTreeMap<String, Vec<RouteRuleConfig>>,

    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,

    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,

    #[serde(default)]
    pub auto_detect_interface: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRuleConfig {
    #[serde(default)]
    pub inbound: Vec<String>,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    pub protocol: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub ip_cidr: Vec<IpNet>,
    #[serde(default)]
    pub source_ip_cidr: Vec<IpNet>,
    #[serde(default)]
    pub port: Vec<u16>,
    #[serde(default)]
    pub source_port: Vec<u16>,
    #[serde(default)]
    pub port_range: Vec<String>,
    #[serde(default)]
    pub user: Vec<String>,
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub process_uid: Vec<u32>,
    #[serde(default)]
    pub wifi_ssid: Vec<String>,
    #[serde(default)]
    pub wifi_bssid: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default)]
    pub sub_rule: Option<String>,
    #[serde(default)]
    pub outbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default)]
    pub grpc_listen: Option<String>,
    #[serde(default)]
    pub rest_listen: Option<String>,
    #[serde(default)]
    pub secret: Option<SecretString>,
    #[serde(default)]
    pub metrics_listen: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub io_uring: bool,
    #[serde(default)]
    pub ktls: bool,
    #[serde(default = "default_true")]
    pub splice: bool,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub max_connections_per_user: Option<usize>,
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_half_close_timeout_secs")]
    pub half_close_timeout_secs: u64,
    #[serde(default)]
    pub cache_file: Option<CacheFileConfig>,
    #[serde(default)]
    pub v2ray_api: Option<V2RayApiConfig>,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            io_uring: false,
            ktls: false,
            splice: true,
            max_connections: None,
            max_connections_per_user: None,
            handshake_timeout_secs: default_handshake_timeout_secs(),
            idle_timeout_secs: default_idle_timeout_secs(),
            half_close_timeout_secs: default_half_close_timeout_secs(),
            cache_file: None,
            v2ray_api: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseConfig {
    #[serde(default)]
    pub bridges: Vec<ReverseEntry>,
    #[serde(default)]
    pub portals: Vec<ReverseEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseEntry {
    pub tag: String,
    pub domain: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub levels: std::collections::BTreeMap<u32, PolicyLevelConfig>,
    #[serde(default)]
    pub system: PolicySystemConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyLevelConfig {
    #[serde(default)]
    pub handshake_secs: Option<u64>,
    #[serde(default)]
    pub conn_idle_secs: Option<u64>,
    #[serde(default)]
    pub uplink_only_secs: Option<u64>,
    #[serde(default)]
    pub downlink_only_secs: Option<u64>,
    #[serde(default)]
    pub buffer_size_kb: Option<usize>,
    #[serde(default)]
    pub stats_user_uplink: bool,
    #[serde(default)]
    pub stats_user_downlink: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySystemConfig {
    #[serde(default)]
    pub stats_inbound_uplink: bool,
    #[serde(default)]
    pub stats_inbound_downlink: bool,
    #[serde(default)]
    pub stats_outbound_uplink: bool,
    #[serde(default)]
    pub stats_outbound_downlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ServiceConfig {
    Derp {
        tag: String,
        listen: String,
        listen_port: u16,
        #[serde(default)]
        stun_port: Option<u16>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    Ntp {
        server: String,
        #[serde(default = "default_ntp_port")]
        server_port: u16,
        #[serde(default = "default_ntp_interval_secs")]
        interval_secs: u64,
    },
    Resolved {
        interface: String,
        #[serde(default)]
        dns_servers: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
    },
    SsmApi {
        listen: String,
        listen_port: u16,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheFileConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub store_selected: bool,
    #[serde(default)]
    pub store_fakeip: bool,
    #[serde(default)]
    pub store_rdrc: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2RayApiConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub stats_inbounds: Vec<String>,
    #[serde(default)]
    pub stats_outbounds: Vec<String>,
    #[serde(default)]
    pub stats_users: Vec<String>,
}

const fn default_shadowtls_version() -> u8 {
    3
}

const fn default_mieru_mtu() -> usize {
    1400
}

const fn default_ntp_port() -> u16 {
    123
}

const fn default_ntp_interval_secs() -> u64 {
    1800
}

const fn default_log_level() -> LogLevel {
    LogLevel::Info
}

const fn default_true() -> bool {
    true
}

const fn default_dns_cache_capacity() -> usize {
    4096
}

fn default_listen_addr() -> String {
    "127.0.0.1".to_owned()
}

const fn default_https_port() -> u16 {
    443
}

const fn default_handshake_timeout_secs() -> u64 {
    10
}

const fn default_idle_timeout_secs() -> u64 {
    300
}

const fn default_half_close_timeout_secs() -> u64 {
    15
}
