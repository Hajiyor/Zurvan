use serde_json::Value;

use crate::error::{ConfigError, ValidationIssue};
use crate::schema::{
    BlockMode, Config, FinalmaskTcpStepConfig, FinalmaskUdpNoiseConfig, HappyEyeballsSettings,
    Hysteria2ObfsConfig, InboundConfig, InboundSettings, NoResponseFallbackConfig, OutboundConfig,
    OutboundFinalmaskConfig, OutboundSettings, OutboundSockoptConfig, RealityClientConfig,
    RouteConfig, RouteRuleConfig, RuleAction, RuleSetConfig, TlsClientConfig, TransportConfig,
    XhttpDownloadSettings, XmuxSettings,
};
use crate::secret::SecretString;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatSource {
    Auto,
    SingBox,
    XrayCore,
    ClashYaml,
}

#[derive(Debug, Clone)]
pub struct ConversionResult {
    pub config: Config,
    pub detected_source: CompatSource,
    pub warnings: Vec<String>,
}

fn compat_err(msg: impl Into<String>) -> ConfigError {
    ConfigError::Validation(vec![ValidationIssue {
        field: "compat".to_owned(),
        message: msg.into(),
    }])
}

pub fn convert_compat_json(
    input: &str,
    source: CompatSource,
) -> Result<ConversionResult, ConfigError> {
    let root: Value = serde_json::from_str(input).map_err(|e| ConfigError::Parse {
        format: crate::loader::ConfigFormat::Json,
        line: Some(e.line()),
        column: Some(e.column()),
        message: e.to_string(),
    })?;

    let detected = match source {
        CompatSource::Auto => detect_source(&root),
        explicit => explicit,
    };

    match detected {
        CompatSource::SingBox => convert_sing_box(&root),
        CompatSource::ClashYaml => convert_clash_yaml(input),
        CompatSource::XrayCore | CompatSource::Auto => convert_xray(&root),
    }
}

#[allow(clippy::too_many_lines)]
pub fn convert_clash_yaml(input: &str) -> Result<ConversionResult, ConfigError> {
    let root: Value = serde_yaml::from_str(input).map_err(|e| ConfigError::Parse {
        format: crate::loader::ConfigFormat::Yaml,
        line: e.location().map(|l| l.line()),
        column: e.location().map(|l| l.column()),
        message: e.to_string(),
    })?;

    let mut cfg = Config::default();
    let mut warnings = Vec::new();

    if let Some(mp) = root.get("mixed-port").and_then(Value::as_u64)
        && mp > 0
    {
        cfg.inbounds.push(InboundConfig {
            tag: "mixed-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: u16::try_from(mp).map_err(|_| {
                ConfigError::Validation(vec![crate::error::ValidationIssue::new(
                    "mixed-port",
                    format!("Clash mixed-port out of range: {mp}"),
                )])
            })?,
            sniff: true,
            sniff_override_destination: true,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Mixed { users: Vec::new() },
        });
    } else if let Some(sp) = root.get("socks-port").and_then(Value::as_u64)
        && sp > 0
    {
        cfg.inbounds.push(InboundConfig {
            tag: "socks-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            listen_port: u16::try_from(sp).map_err(|_| {
                ConfigError::Validation(vec![crate::error::ValidationIssue::new(
                    "port",
                    format!("Clash port out of range: {sp}"),
                )])
            })?,
            sniff: true,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Socks { users: Vec::new() },
        });
    }

    if let Some(proxies) = root.get("proxies").and_then(Value::as_array) {
        for item in proxies {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let server = item
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let port_u64 = item.get("port").and_then(Value::as_u64).unwrap_or(443);
            let port = u16::try_from(port_u64).map_err(|_| {
                ConfigError::Validation(vec![crate::error::ValidationIssue::new(
                    "proxies.port",
                    format!("Clash proxy port out of range: {port_u64}"),
                )])
            })?;
            let tls_on = item.get("tls").and_then(Value::as_bool).unwrap_or(false);
            let sni = item
                .get("servername")
                .or_else(|| item.get("sni"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let tls_cfg = parse_clash_tls(item, tls_on, sni.clone());
            let transport = parse_clash_transport(item);

            let settings = match kind {
                "vless" => OutboundSettings::Vless {
                    server,
                    server_port: port,
                    uuid: SecretString::new(
                        item.get("uuid").and_then(Value::as_str).unwrap_or_default(),
                    ),
                    flow: item
                        .get("flow")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    encryption: None,
                    tls: tls_cfg,
                    transport,
                },
                "vmess" => OutboundSettings::Vmess {
                    server,
                    server_port: port,
                    uuid: SecretString::new(
                        item.get("uuid").and_then(Value::as_str).unwrap_or_default(),
                    ),
                    security: item
                        .get("cipher")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tls: tls_cfg,
                    transport,
                },
                "trojan" => OutboundSettings::Trojan {
                    server,
                    server_port: port,
                    password: SecretString::new(
                        item.get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    ),
                    tls: parse_clash_tls(item, true, sni),
                    transport,
                },
                "ss" => OutboundSettings::Shadowsocks {
                    server,
                    server_port: port,
                    method: item
                        .get("cipher")
                        .and_then(Value::as_str)
                        .unwrap_or("aes-256-gcm")
                        .to_owned(),
                    password: SecretString::new(
                        item.get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    ),
                },
                "hysteria2" => {
                    let obfs = item
                        .get("obfs")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(|k| Hysteria2ObfsConfig {
                            kind: k.to_owned(),
                            password: SecretString::new(
                                item.get("obfs-password")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default(),
                            ),
                        });
                    OutboundSettings::Hysteria2 {
                        server,
                        server_port: port,
                        password: SecretString::new(
                            item.get("password")
                                .and_then(Value::as_str)
                                .unwrap_or_default(),
                        ),
                        up_mbps: item.get("up").and_then(parse_mbps_value),
                        down_mbps: item.get("down").and_then(parse_mbps_value),
                        obfs,
                        ports: parse_server_ports(item.get("ports")),
                        hop_interval: item
                            .get("hop-interval")
                            .or_else(|| item.get("hop_interval"))
                            .and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(parse_duration_secs))
                            }),
                        tls: parse_clash_tls(item, true, sni),
                    }
                }
                "tuic" => OutboundSettings::Tuic {
                    server,
                    server_port: port,
                    uuid: SecretString::new(
                        item.get("uuid").and_then(Value::as_str).unwrap_or_default(),
                    ),
                    password: SecretString::new(
                        item.get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    ),
                    congestion_control: item
                        .get("congestion-controller")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tls: parse_clash_tls(item, true, sni),
                },
                "anytls" => OutboundSettings::AnyTls {
                    server,
                    server_port: port,
                    password: SecretString::new(
                        item.get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    ),
                    tls: parse_clash_tls(item, true, sni),
                },
                other => {
                    warnings.push(format!(
                        "Clash proxy '{name}' type '{other}' not mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.outbounds.push(OutboundConfig {
                tag: name.to_owned(),
                detour: None,
                sockopt: None,
                finalmask: None,
                settings,
            });
        }
    }

    if !cfg.outbounds.iter().any(|o| o.tag == "DIRECT") {
        cfg.outbounds.push(OutboundConfig {
            tag: "DIRECT".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                domain_strategy: None,
                bind_interface: None,
                routing_mark: None,
            },
        });
    }
    if !cfg.outbounds.iter().any(|o| o.tag == "REJECT") {
        cfg.outbounds.push(OutboundConfig {
            tag: "REJECT".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Block {
                mode: BlockMode::Silent,
            },
        });
    }

    if let Some(groups) = root.get("proxy-groups").and_then(Value::as_array) {
        for g in groups {
            let Some(name) = g.get("name").and_then(Value::as_str) else {
                continue;
            };
            let gtype = g.get("type").and_then(Value::as_str).unwrap_or("select");
            let members: Vec<String> = g
                .get("proxies")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if members.is_empty() {
                continue;
            }
            let settings = match gtype {
                "url-test" => OutboundSettings::UrlTest {
                    outbounds: members,
                    url: g.get("url").and_then(Value::as_str).map(str::to_owned),
                    interval_secs: g.get("interval").and_then(Value::as_u64),
                    tolerance_ms: g.get("tolerance").and_then(Value::as_u64),
                },
                "fallback" => OutboundSettings::Fallback { outbounds: members },
                "load-balance" => OutboundSettings::LoadBalance {
                    outbounds: members,
                    strategy: g.get("strategy").and_then(Value::as_str).map(str::to_owned),
                },
                _ => OutboundSettings::Selector {
                    default: members.first().cloned(),
                    outbounds: members,
                },
            };
            cfg.outbounds.push(OutboundConfig {
                tag: name.to_owned(),
                detour: None,
                sockopt: None,
                finalmask: None,
                settings,
            });
        }
    }

    if let Some(rules) = root.get("rules").and_then(Value::as_array) {
        for r in rules.iter().filter_map(Value::as_str) {
            let parts: Vec<&str> = r.split(',').map(str::trim).collect();
            if parts.len() < 2 {
                continue;
            }
            match parts[0].to_ascii_uppercase().as_str() {
                "MATCH" => {
                    cfg.route.final_outbound = Some(parts[1].to_owned());
                }
                "DOMAIN" if parts.len() >= 3 => {
                    cfg.route.rules.push(RouteRuleConfig {
                        domain: vec![parts[1].to_owned()],
                        outbound: parts[2].to_owned(),
                        ..RouteRuleConfig::default()
                    });
                }
                "DOMAIN-SUFFIX" if parts.len() >= 3 => {
                    cfg.route.rules.push(RouteRuleConfig {
                        domain_suffix: vec![parts[1].to_owned()],
                        outbound: parts[2].to_owned(),
                        ..RouteRuleConfig::default()
                    });
                }
                "DOMAIN-KEYWORD" if parts.len() >= 3 => {
                    cfg.route.rules.push(RouteRuleConfig {
                        domain_keyword: vec![parts[1].to_owned()],
                        outbound: parts[2].to_owned(),
                        ..RouteRuleConfig::default()
                    });
                }
                "IP-CIDR" | "IP-CIDR6" if parts.len() >= 3 => {
                    if let Ok(net) = parts[1].parse() {
                        cfg.route.rules.push(RouteRuleConfig {
                            ip_cidr: vec![net],
                            outbound: parts[2].to_owned(),
                            ..RouteRuleConfig::default()
                        });
                    }
                }
                "DST-PORT" if parts.len() >= 3 => {
                    if let Ok(port) = parts[1].parse::<u16>() {
                        cfg.route.rules.push(RouteRuleConfig {
                            port: vec![port],
                            outbound: parts[2].to_owned(),
                            ..RouteRuleConfig::default()
                        });
                    }
                }
                "PROCESS-NAME" if parts.len() >= 3 => {
                    cfg.route.rules.push(RouteRuleConfig {
                        process_name: vec![parts[1].to_owned()],
                        outbound: parts[2].to_owned(),
                        ..RouteRuleConfig::default()
                    });
                }
                other => {
                    warnings.push(format!("Clash rule '{other}' not mapped; skipped"));
                }
            }
        }
    }

    Ok(ConversionResult {
        config: cfg,
        detected_source: CompatSource::ClashYaml,
        warnings,
    })
}

fn detect_source(root: &Value) -> CompatSource {
    if root.get("routing").is_some() {
        return CompatSource::XrayCore;
    }
    if let Some(arr) = root.get("outbounds").and_then(Value::as_array)
        && arr.iter().any(|o| o.get("protocol").is_some())
    {
        return CompatSource::XrayCore;
    }
    CompatSource::SingBox
}

#[allow(clippy::too_many_lines)]
fn convert_sing_box(root: &Value) -> Result<ConversionResult, ConfigError> {
    let mut cfg = Config::default();
    let mut warnings = Vec::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, item) in inbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("in-{idx}"), str::to_owned);
            let listen = item
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .to_owned();
            let listen_port_u64 = item.get("listen_port").and_then(Value::as_u64).unwrap_or(0);
            let listen_port = u16::try_from(listen_port_u64).map_err(|_| {
                ConfigError::Validation(vec![crate::error::ValidationIssue::new(
                    "inbounds.listen_port",
                    format!("sing-box listen_port out of range: {listen_port_u64}"),
                )])
            })?;
            let sniff = item.get("sniff").and_then(Value::as_bool).unwrap_or(false);
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let settings = match kind {
                "mixed" => InboundSettings::Mixed { users: Vec::new() },
                "socks" => InboundSettings::Socks { users: Vec::new() },
                "http" => InboundSettings::Http { users: Vec::new() },
                "tproxy" => InboundSettings::Tproxy { network: None },
                "redirect" => InboundSettings::Redirect,
                "tailscale" => InboundSettings::Tailscale {
                    control_url: item
                        .get("control_url")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    auth_key: item
                        .get("auth_key")
                        .and_then(Value::as_str)
                        .map(SecretString::new),
                    hostname: item
                        .get("hostname")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    state_dir: item
                        .get("state_directory")
                        .or_else(|| item.get("state_dir"))
                        .and_then(Value::as_str)
                        .map(std::path::PathBuf::from),
                    ephemeral: item
                        .get("ephemeral")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    advertise_exit_node: item
                        .get("advertise_exit_node")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    advertise_routes: str_vec_field(item, "advertise_routes"),
                    accept_routes: item
                        .get("accept_routes")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
                "tun" => {
                    let mut inet4_address = item.get("inet4_address").and_then(parse_first_ipnet);
                    let mut inet6_address = item.get("inet6_address").and_then(parse_first_ipnet);
                    if let Some(addrs) = item.get("address").and_then(Value::as_array) {
                        for a in addrs {
                            if let Some(s) = a.as_str()
                                && let Ok(net) = s.parse::<ipnet::IpNet>()
                            {
                                match net {
                                    ipnet::IpNet::V4(_) if inet4_address.is_none() => {
                                        inet4_address = Some(net);
                                    }
                                    ipnet::IpNet::V6(_) if inet6_address.is_none() => {
                                        inet6_address = Some(net);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if inet4_address.is_none() && inet6_address.is_none() {
                        inet4_address = "172.19.0.1/30".parse().ok();
                    }
                    InboundSettings::Tun {
                        interface_name: item
                            .get("interface_name")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        inet4_address,
                        inet6_address,
                        mtu: item
                            .get("mtu")
                            .and_then(Value::as_u64)
                            .and_then(|v| u16::try_from(v).ok()),
                        auto_route: item
                            .get("auto_route")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        strict_route: item
                            .get("strict_route")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    }
                }
                other => {
                    warnings.push(format!(
                        "sing-box inbound '{tag}' type '{other}' not directly mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.inbounds.push(InboundConfig {
                tag,
                listen,
                listen_port,
                sniff,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings,
            });
        }
    }

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, item) in outbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("out-{idx}"), str::to_owned);
            let detour = item
                .get("detour")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let settings = match kind {
                "direct" => OutboundSettings::Direct {
                    bind_interface: None,
                    routing_mark: None,
                    domain_strategy: None,
                },
                "block" => OutboundSettings::Block {
                    mode: BlockMode::Silent,
                },
                "vless" => OutboundSettings::Vless {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    uuid: SecretString::new(str_field(item, "uuid")?),
                    flow: item.get("flow").and_then(Value::as_str).map(str::to_owned),
                    encryption: None,
                    tls: parse_sb_tls(item.get("tls")),
                    transport: parse_sb_transport(item.get("transport")),
                },
                "vmess" => OutboundSettings::Vmess {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    uuid: SecretString::new(str_field(item, "uuid")?),
                    security: item
                        .get("security")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tls: parse_sb_tls(item.get("tls")),
                    transport: parse_sb_transport(item.get("transport")),
                },
                "trojan" => OutboundSettings::Trojan {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    password: SecretString::new(str_field(item, "password")?),
                    tls: parse_sb_tls(item.get("tls")),
                    transport: parse_sb_transport(item.get("transport")),
                },
                "shadowsocks" => OutboundSettings::Shadowsocks {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    method: str_field(item, "method")?,
                    password: SecretString::new(str_field(item, "password")?),
                },
                "hysteria2" => OutboundSettings::Hysteria2 {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    password: SecretString::new(str_field(item, "password")?),
                    up_mbps: item.get("up_mbps").and_then(Value::as_u64),
                    down_mbps: item.get("down_mbps").and_then(Value::as_u64),
                    obfs: item.get("obfs").and_then(|o| {
                        let k = o.get("type").and_then(Value::as_str)?;
                        Some(Hysteria2ObfsConfig {
                            kind: k.to_owned(),
                            password: SecretString::new(
                                o.get("password")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default(),
                            ),
                        })
                    }),
                    ports: parse_server_ports(item.get("server_ports")),
                    hop_interval: item.get("hop_interval").and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(parse_duration_secs))
                    }),
                    tls: parse_sb_tls(item.get("tls")),
                },
                "tuic" => OutboundSettings::Tuic {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    uuid: SecretString::new(str_field(item, "uuid")?),
                    password: SecretString::new(str_field(item, "password")?),
                    congestion_control: item
                        .get("congestion_control")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tls: parse_sb_tls(item.get("tls")),
                },
                "selector" => OutboundSettings::Selector {
                    outbounds: str_vec_field(item, "outbounds"),
                    default: item
                        .get("default")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                "urltest" => OutboundSettings::UrlTest {
                    outbounds: str_vec_field(item, "outbounds"),
                    url: item.get("url").and_then(Value::as_str).map(str::to_owned),
                    interval_secs: item.get("interval").and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(parse_duration_secs))
                    }),
                    tolerance_ms: item.get("tolerance").and_then(Value::as_u64),
                },
                other => {
                    warnings.push(format!(
                        "sing-box outbound '{tag}' type '{other}' not mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.outbounds.push(OutboundConfig {
                tag,
                detour,
                sockopt: None,
                finalmask: None,
                settings,
            });
        }
    }

    if let Some(endpoints) = root.get("endpoints").and_then(Value::as_array) {
        for (idx, item) in endpoints.iter().enumerate() {
            if item.get("type").and_then(Value::as_str) != Some("tailscale") {
                continue;
            }
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("ts-ep-{idx}"), str::to_owned);
            let detour = item
                .get("detour")
                .and_then(Value::as_str)
                .map(str::to_owned);
            cfg.outbounds.push(OutboundConfig {
                tag,
                detour,
                sockopt: None,
                finalmask: None,
                settings: OutboundSettings::Tailscale {
                    control_url: item
                        .get("control_url")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    auth_key: item
                        .get("auth_key")
                        .and_then(Value::as_str)
                        .map(SecretString::new),
                    hostname: item
                        .get("hostname")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    state_dir: item
                        .get("state_directory")
                        .or_else(|| item.get("state_dir"))
                        .and_then(Value::as_str)
                        .map(std::path::PathBuf::from),
                    ephemeral: item
                        .get("ephemeral")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    exit_node: item
                        .get("exit_node")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    exit_node_allow_lan_access: item
                        .get("exit_node_allow_lan_access")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    accept_routes: item
                        .get("accept_routes")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    udp_timeout_secs: item.get("udp_timeout").and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(parse_duration_secs))
                    }),
                    derp_url: item
                        .get("derp_url")
                        .or_else(|| item.get("relay_url"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    derp_only: item
                        .get("derp_only")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
            });
        }
    }

    if let Some(route) = root.get("route") {
        let mut rule_sets = Vec::new();
        if let Some(rs_arr) = route.get("rule_set").and_then(Value::as_array) {
            for rs in rs_arr {
                let Some(tag) = rs.get("tag").and_then(Value::as_str) else {
                    continue;
                };
                let path = rs
                    .get("path")
                    .and_then(Value::as_str)
                    .map(std::path::PathBuf::from);
                let url = rs.get("url").and_then(Value::as_str).map(str::to_owned);
                let update_interval_secs = rs.get("update_interval").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(parse_duration_secs))
                });
                rule_sets.push(RuleSetConfig {
                    tag: tag.to_owned(),
                    path,
                    url,
                    update_interval_secs,
                });
            }
        }
        cfg.route = RouteConfig {
            final_outbound: route
                .get("final")
                .and_then(Value::as_str)
                .map(str::to_owned),
            auto_detect_interface: route
                .get("auto_detect_interface")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            rules: parse_sb_rules(route.get("rules"), &mut warnings),
            rule_sets,
            ..RouteConfig::default()
        };
    }

    Ok(ConversionResult {
        config: cfg,
        detected_source: CompatSource::SingBox,
        warnings,
    })
}

#[allow(clippy::too_many_lines)]
fn convert_xray(root: &Value) -> Result<ConversionResult, ConfigError> {
    let mut cfg = Config::default();
    let mut warnings = Vec::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, item) in inbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("in-{idx}"), str::to_owned);
            let listen = item
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .to_owned();
            let listen_port_u64 = item.get("port").and_then(Value::as_u64).unwrap_or(0);
            let listen_port = u16::try_from(listen_port_u64).map_err(|_| {
                ConfigError::Validation(vec![crate::error::ValidationIssue::new(
                    "inbounds.port",
                    format!("Xray inbound port out of range: {listen_port_u64}"),
                )])
            })?;
            let sniff = item
                .get("sniffing")
                .and_then(|s| s.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
            let settings = match proto {
                "socks" => InboundSettings::Socks { users: Vec::new() },
                "http" => InboundSettings::Http { users: Vec::new() },
                "dokodemo-door" => InboundSettings::Tproxy { network: None },
                other => {
                    warnings.push(format!(
                        "Xray inbound '{tag}' protocol '{other}' not directly mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.inbounds.push(InboundConfig {
                tag,
                listen,
                listen_port,
                sniff,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings,
            });
        }
    }

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, item) in outbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("out-{idx}"), str::to_owned);
            let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
            let settings = match proto {
                "freedom" => OutboundSettings::Direct {
                    bind_interface: None,
                    routing_mark: None,
                    domain_strategy: None,
                },
                "blackhole" => OutboundSettings::Block {
                    mode: BlockMode::Silent,
                },
                "vless" => {
                    let vnext = item.pointer("/settings/vnext/0").ok_or_else(|| {
                        compat_err(format!("Xray VLESS '{tag}' missing settings.vnext[0]"))
                    })?;
                    let user = vnext.pointer("/users/0").ok_or_else(|| {
                        compat_err(format!("Xray VLESS '{tag}' missing users[0]"))
                    })?;
                    let stream = item.get("streamSettings");
                    OutboundSettings::Vless {
                        server: str_field(vnext, "address")?,
                        server_port: port_field(vnext, "port")?,
                        uuid: SecretString::new(str_field(user, "id")?),
                        flow: user
                            .get("flow")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        encryption: user
                            .get("encryption")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty() && *s != "none")
                            .map(SecretString::new),
                        tls: parse_xray_tls(stream),
                        transport: parse_xray_transport(stream),
                    }
                }
                "trojan" => {
                    let srv = item.pointer("/settings/servers/0").ok_or_else(|| {
                        compat_err(format!("Xray Trojan '{tag}' missing settings.servers[0]"))
                    })?;
                    OutboundSettings::Trojan {
                        server: str_field(srv, "address")?,
                        server_port: port_field(srv, "port")?,
                        password: SecretString::new(str_field(srv, "password")?),
                        tls: parse_xray_tls(item.get("streamSettings")),
                        transport: parse_xray_transport(item.get("streamSettings")),
                    }
                }
                "shadowsocks" => {
                    let srv = item.pointer("/settings/servers/0").ok_or_else(|| {
                        compat_err(format!("Xray SS '{tag}' missing settings.servers[0]"))
                    })?;
                    OutboundSettings::Shadowsocks {
                        server: str_field(srv, "address")?,
                        server_port: port_field(srv, "port")?,
                        method: str_field(srv, "method")?,
                        password: SecretString::new(str_field(srv, "password")?),
                    }
                }
                other => {
                    warnings.push(format!(
                        "Xray outbound '{tag}' protocol '{other}' not mapped; skipped"
                    ));
                    continue;
                }
            };
            let stream = item.get("streamSettings");
            let sockopt = parse_xray_sockopt(stream.and_then(|s| s.get("sockopt")));
            let finalmask = parse_xray_finalmask(stream.and_then(|s| s.get("finalmask")));
            let detour = item
                .pointer("/proxySettings/tag")
                .and_then(Value::as_str)
                .or_else(|| {
                    stream
                        .and_then(|s| s.pointer("/sockopt/dialerProxy"))
                        .and_then(Value::as_str)
                })
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            cfg.outbounds.push(OutboundConfig {
                tag,
                detour,
                sockopt,
                finalmask,
                settings,
            });
        }
    }

    if let Some(rules) = root.pointer("/routing/rules").and_then(Value::as_array) {
        for r in rules {
            let Some(outbound) = r.get("outboundTag").and_then(Value::as_str) else {
                continue;
            };
            let mut domain_suffix = Vec::new();
            let mut domain = Vec::new();
            for d in str_vec_field(r, "domain") {
                if let Some(sfx) = d.strip_prefix("domain:") {
                    domain_suffix.push(format!(".{sfx}"));
                } else if let Some(full) = d.strip_prefix("full:") {
                    domain.push(full.to_owned());
                } else {
                    domain_suffix.push(d);
                }
            }
            cfg.route.rules.push(RouteRuleConfig {
                inbound: str_vec_field(r, "inboundTag"),
                protocol: str_vec_field(r, "protocol"),
                domain,
                domain_suffix,
                ip_cidr: str_vec_field(r, "ip")
                    .into_iter()
                    .filter_map(|s| s.parse().ok())
                    .collect(),
                outbound: outbound.to_owned(),
                ..RouteRuleConfig::default()
            });
        }
    }
    if cfg.route.final_outbound.is_none() {
        let default_out = cfg
            .outbounds
            .iter()
            .find(|o| !matches!(o.settings, OutboundSettings::Block { .. }))
            .or_else(|| cfg.outbounds.first());
        if let Some(out) = default_out {
            cfg.route.final_outbound = Some(out.tag.clone());
        }
    }

    Ok(ConversionResult {
        config: cfg,
        detected_source: CompatSource::XrayCore,
        warnings,
    })
}

fn parse_sb_tls(val: Option<&Value>) -> Option<TlsClientConfig> {
    let v = val?;
    if !v.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    let reality = v.get("reality").and_then(|r| {
        if r.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            Some(RealityClientConfig {
                enabled: true,
                public_key: r
                    .get("public_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                short_id: r
                    .get("short_id")
                    .and_then(Value::as_str)
                    .map(SecretString::new),
            })
        } else {
            None
        }
    });
    Some(TlsClientConfig {
        enabled: true,
        server_name: v
            .get("server_name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        alpn: str_vec_field(v, "alpn"),
        fingerprint: v
            .pointer("/utls/fingerprint")
            .and_then(Value::as_str)
            .map(str::to_owned),
        insecure: v.get("insecure").and_then(Value::as_bool).unwrap_or(false),
        ech: v
            .pointer("/ech/enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        reality,
    })
}

fn parse_xray_tls(stream: Option<&Value>) -> Option<TlsClientConfig> {
    let s = stream?;
    let security = s.get("security").and_then(Value::as_str)?;
    match security {
        "tls" => {
            let t = s.get("tlsSettings");
            Some(TlsClientConfig {
                enabled: true,
                server_name: t
                    .and_then(|v| v.get("serverName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                alpn: t.map_or_else(Vec::new, |v| str_vec_field(v, "alpn")),
                fingerprint: t
                    .and_then(|v| v.get("fingerprint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                insecure: t
                    .and_then(|v| v.get("allowInsecure"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ech: false,
                reality: None,
            })
        }
        "reality" => {
            let r = s.get("realitySettings");
            Some(TlsClientConfig {
                enabled: true,
                server_name: r
                    .and_then(|v| v.get("serverName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                alpn: Vec::new(),
                fingerprint: r
                    .and_then(|v| v.get("fingerprint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                insecure: false,
                ech: false,
                reality: Some(RealityClientConfig {
                    enabled: true,
                    public_key: r
                        .and_then(|v| v.get("publicKey"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    short_id: r
                        .and_then(|v| v.get("shortId"))
                        .and_then(Value::as_str)
                        .filter(|sid| !sid.is_empty())
                        .map(SecretString::new),
                }),
            })
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn parse_xray_transport(stream: Option<&Value>) -> Option<TransportConfig> {
    let s = stream?;
    match s.get("network").and_then(Value::as_str) {
        Some("xhttp" | "splithttp") => {
            let x = s
                .get("xhttpSettings")
                .or_else(|| s.get("splithttpSettings"));
            let extra = x.and_then(|v| v.get("extra"));
            let (sc_max, xmux, dl_from_extra) = parse_xhttp_extra_value(extra);
            let dl_top = x
                .and_then(|v| v.get("downloadSettings"))
                .and_then(parse_xhttp_download_settings);
            Some(TransportConfig::Xhttp {
                path: x
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: x
                    .and_then(|v| v.get("host"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                mode: x
                    .and_then(|v| v.get("mode"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                sc_max_each_post_bytes: sc_max.or_else(|| {
                    x.and_then(|v| v.get("scMaxEachPostBytes"))
                        .and_then(parse_range_or_usize)
                }),
                xmux,
                download_settings: dl_top.or(dl_from_extra).map(Box::new),
            })
        }
        Some("ws") => {
            let w = s.get("wsSettings");
            Some(TransportConfig::Ws {
                path: w
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: w
                    .and_then(|v| {
                        v.get("host").or_else(|| {
                            v.get("headers")
                                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                        })
                    })
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                early_data_header: None,
                max_early_data: None,
            })
        }
        Some("tcp" | "raw") => {
            let hdr = s.get("tcpSettings").and_then(|t| t.get("header"));
            let is_http = hdr
                .and_then(|h| h.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("http"));
            if !is_http {
                return None;
            }
            let req = hdr.and_then(|h| h.get("request"));
            let path = req
                .and_then(|r| r.get("path"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned);
            let host = req
                .and_then(|r| r.get("headers"))
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                .and_then(|v| {
                    v.as_str()
                        .or_else(|| v.as_array().and_then(|a| a.first()).and_then(Value::as_str))
                })
                .map(str::to_owned);
            Some(TransportConfig::TcpHttp { path, host })
        }
        Some("grpc") => {
            let g = s.get("grpcSettings");
            Some(TransportConfig::Grpc {
                service_name: g
                    .and_then(|v| v.get("serviceName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        Some("httpupgrade") => {
            let h = s.get("httpupgradeSettings");
            Some(TransportConfig::HttpUpgrade {
                path: h
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: h
                    .and_then(|v| v.get("host"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        Some("mkcp" | "kcp") => {
            let k = s.get("kcpSettings");
            Some(TransportConfig::Mkcp {
                mtu: k
                    .and_then(|v| v.get("mtu"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok()),
                tti_ms: k
                    .and_then(|v| v.get("tti"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok()),
                uplink_capacity_mbps: k
                    .and_then(|v| v.get("uplinkCapacity"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                downlink_capacity_mbps: k
                    .and_then(|v| v.get("downlinkCapacity"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                congestion: k
                    .and_then(|v| v.get("congestion"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                seed: k
                    .and_then(|v| v.get("seed"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        Some("meek") => {
            let m = s.get("meekSettings");
            Some(TransportConfig::Meek {
                url: m
                    .and_then(|v| v.get("url"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: m
                    .and_then(|v| v.get("host"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                path: m
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        _ => None,
    }
}

fn parse_duration_secs(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(d) = trimmed.strip_suffix('d') {
        return d.parse::<u64>().ok().map(|v| v.saturating_mul(86_400));
    }
    if let Some(h) = trimmed.strip_suffix('h') {
        return h.parse::<u64>().ok().map(|v| v.saturating_mul(3_600));
    }
    if let Some(m) = trimmed.strip_suffix('m') {
        return m.parse::<u64>().ok().map(|v| v.saturating_mul(60));
    }
    if let Some(sec) = trimmed.strip_suffix('s') {
        return sec.parse::<u64>().ok();
    }
    trimmed.parse::<u64>().ok()
}

fn parse_clash_tls(item: &Value, enabled: bool, sni: Option<String>) -> Option<TlsClientConfig> {
    if !enabled {
        return None;
    }
    let reality = item.get("reality-opts").and_then(|r| {
        let pk = r.get("public-key").and_then(Value::as_str)?;
        Some(RealityClientConfig {
            enabled: true,
            public_key: pk.to_owned(),
            short_id: r
                .get("short-id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
        })
    });
    Some(TlsClientConfig {
        enabled: true,
        server_name: sni,
        alpn: str_vec_field(item, "alpn"),
        fingerprint: item
            .get("client-fingerprint")
            .or_else(|| item.get("fingerprint"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        insecure: item
            .get("skip-cert-verify")
            .or_else(|| item.get("insecure"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ech: false,
        reality,
    })
}

fn parse_clash_transport(item: &Value) -> Option<TransportConfig> {
    match item.get("network").and_then(Value::as_str) {
        Some("ws") => {
            let opts = item.get("ws-opts");
            Some(TransportConfig::Ws {
                path: opts
                    .and_then(|o| o.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: opts
                    .and_then(|o| {
                        o.pointer("/headers/Host")
                            .or_else(|| o.pointer("/headers/host"))
                    })
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                early_data_header: opts
                    .and_then(|o| o.get("early-data-header-name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                max_early_data: opts
                    .and_then(|o| o.get("max-early-data"))
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok()),
            })
        }
        Some("grpc") => {
            let opts = item.get("grpc-opts");
            Some(TransportConfig::Grpc {
                service_name: opts
                    .and_then(|o| o.get("grpc-service-name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        Some("http" | "h2") => {
            let opts = item.get("http-opts").or_else(|| item.get("h2-opts"));
            Some(TransportConfig::TcpHttp {
                path: opts
                    .and_then(|o| o.get("path"))
                    .and_then(|v| {
                        v.as_str().or_else(|| {
                            v.as_array().and_then(|a| a.first()).and_then(Value::as_str)
                        })
                    })
                    .map(str::to_owned),
                host: opts
                    .and_then(|o| {
                        o.get("host")
                            .or_else(|| o.pointer("/headers/Host"))
                            .or_else(|| o.pointer("/headers/host"))
                    })
                    .and_then(|v| {
                        v.as_str().or_else(|| {
                            v.as_array().and_then(|a| a.first()).and_then(Value::as_str)
                        })
                    })
                    .map(str::to_owned),
            })
        }
        _ => None,
    }
}

fn parse_sb_transport(val: Option<&Value>) -> Option<TransportConfig> {
    let t = val?;
    match t.get("type").and_then(Value::as_str) {
        Some("ws") => Some(TransportConfig::Ws {
            path: t.get("path").and_then(Value::as_str).map(str::to_owned),
            host: t
                .pointer("/headers/Host")
                .or_else(|| t.pointer("/headers/host"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            early_data_header: t
                .get("early_data_header_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            max_early_data: t
                .get("max_early_data")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok()),
        }),
        Some("httpupgrade") => Some(TransportConfig::HttpUpgrade {
            path: t.get("path").and_then(Value::as_str).map(str::to_owned),
            host: t.get("host").and_then(Value::as_str).map(str::to_owned),
        }),
        Some("grpc") => Some(TransportConfig::Grpc {
            service_name: t
                .get("service_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        Some("http") => Some(TransportConfig::TcpHttp {
            path: t.get("path").and_then(Value::as_str).map(str::to_owned),
            host: t
                .get("host")
                .and_then(|v| {
                    v.as_str()
                        .or_else(|| v.as_array().and_then(|a| a.first()).and_then(Value::as_str))
                })
                .map(str::to_owned),
        }),
        _ => None,
    }
}

fn parse_first_ipnet(val: &Value) -> Option<ipnet::IpNet> {
    match val {
        Value::String(s) => s.parse().ok(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .find_map(|s| s.parse().ok()),
        _ => None,
    }
}

fn parse_server_ports(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => (!s.trim().is_empty()).then(|| s.clone()),
        Value::Array(arr) => {
            let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            (!parts.is_empty()).then(|| parts.join(","))
        }
        _ => None,
    }
}

fn parse_mbps_value(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

fn parse_sb_rules(rules: Option<&Value>, warnings: &mut Vec<String>) -> Vec<RouteRuleConfig> {
    let Some(arr) = rules.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in arr {
        let action_str = r.get("action").and_then(Value::as_str).unwrap_or("route");
        let (action, outbound) = match action_str {
            "reject" => {
                let method = r.get("method").and_then(Value::as_str).unwrap_or("default");
                let act = if method == "drop" {
                    RuleAction::RejectDrop
                } else {
                    RuleAction::Reject
                };
                (act, "block".to_owned())
            }
            "sniff" => (RuleAction::Sniff, String::new()),
            "resolve" => (RuleAction::Resolve, String::new()),
            "hijack-dns" => (RuleAction::Route, "dns-out".to_owned()),
            "route" => {
                let Some(ob) = r.get("outbound").and_then(Value::as_str) else {
                    continue;
                };
                (RuleAction::Route, ob.to_owned())
            }
            other => {
                warnings.push(format!(
                    "sing-box route rule action '{other}' not mapped; skipped"
                ));
                continue;
            }
        };
        let ports: Vec<u16> = match r.get("port") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|p| u16::try_from(p).ok())
                .collect(),
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        out.push(RouteRuleConfig {
            inbound: str_vec_field(r, "inbound"),
            protocol: str_vec_field(r, "protocol"),
            network: str_vec_field(r, "network"),
            domain: str_vec_field(r, "domain"),
            domain_suffix: str_vec_field(r, "domain_suffix"),
            domain_keyword: str_vec_field(r, "domain_keyword"),
            ip_cidr: str_vec_field(r, "ip_cidr")
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            port: ports,
            process_name: str_vec_field(r, "process_name"),
            rule_set: str_vec_field(r, "rule_set"),
            action,
            outbound,
            ..RouteRuleConfig::default()
        });
    }
    out
}

fn str_field(v: &Value, key: &str) -> Result<String, ConfigError> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| compat_err(format!("missing string field '{key}'")))
}

fn port_field(v: &Value, key: &str) -> Result<u16, ConfigError> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| compat_err(format!("missing or invalid port field '{key}'")))
}

fn str_vec_field(v: &Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn parse_range_or_usize(v: &Value) -> Option<usize> {
    if let Some(n) = v.as_u64() {
        return usize::try_from(n).ok();
    }
    if let Some(s) = v.as_str() {
        let first = s.split('-').next().unwrap_or(s).trim();
        return first.parse::<usize>().ok();
    }
    if let Some(obj) = v.as_object() {
        return obj
            .get("from")
            .or_else(|| obj.get("to"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
    }
    None
}

fn parse_range_or_u64(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        let first = s.split('-').next().unwrap_or(s).trim();
        return first.parse::<u64>().ok();
    }
    if let Some(obj) = v.as_object() {
        return obj
            .get("from")
            .or_else(|| obj.get("to"))
            .and_then(Value::as_u64);
    }
    None
}

pub(crate) fn parse_xhttp_download_settings(v: &Value) -> Option<XhttpDownloadSettings> {
    let obj = v.as_object()?;
    let x = obj
        .get("xhttpSettings")
        .or_else(|| obj.get("splithttpSettings"));
    let tls = parse_xray_tls(Some(v));
    let server = obj
        .get("address")
        .or_else(|| obj.get("server"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let server_port = obj
        .get("port")
        .or_else(|| obj.get("server_port"))
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok());
    let host = x
        .and_then(|s| s.get("host"))
        .or_else(|| obj.get("host"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let path = x
        .and_then(|s| s.get("path"))
        .or_else(|| obj.get("path"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mode = x
        .and_then(|s| s.get("mode"))
        .or_else(|| obj.get("mode"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if server.is_none() && host.is_none() && path.is_none() && tls.is_none() {
        return None;
    }
    Some(XhttpDownloadSettings {
        server,
        server_port,
        host,
        path,
        mode,
        tls,
    })
}

pub(crate) fn parse_xhttp_extra_value(
    extra: Option<&Value>,
) -> (
    Option<usize>,
    Option<XmuxSettings>,
    Option<XhttpDownloadSettings>,
) {
    let Some(obj) = extra.and_then(Value::as_object) else {
        return (None, None, None);
    };
    let sc_max = obj.get("scMaxEachPostBytes").and_then(parse_range_or_usize);
    let xmux = obj
        .get("xmux")
        .and_then(Value::as_object)
        .map(|x| XmuxSettings {
            max_concurrency: x.get("maxConcurrency").and_then(parse_range_or_usize),
            max_connections: x.get("maxConnections").and_then(parse_range_or_usize),
            c_max_reuse_times: x.get("cMaxReuseTimes").and_then(parse_range_or_usize),
            h_max_request_times: x.get("hMaxRequestTimes").and_then(parse_range_or_usize),
            h_max_reusable_secs: x.get("hMaxReusableSecs").and_then(parse_range_or_u64),
        });
    let download = obj
        .get("downloadSettings")
        .and_then(parse_xhttp_download_settings);
    (sc_max, xmux, download)
}

fn parse_xray_sockopt(sockopt: Option<&Value>) -> Option<OutboundSockoptConfig> {
    let obj = sockopt?.as_object()?;
    let dial_mode = obj.get("dialMode").and_then(|v| {
        if let Some(s) = v.as_str() {
            Some(s.to_owned())
        } else {
            v.as_object()
                .and_then(|m| m.get("mode").or_else(|| m.get("type")))
                .and_then(Value::as_str)
                .map(str::to_owned)
        }
    });
    let tcp_user_timeout_ms = obj.get("tcpUserTimeout").and_then(Value::as_u64);
    let tcp_handshake_timeout_ms = obj.get("tcpHandshakeTimeout").and_then(Value::as_u64);
    let happy_eyeballs = obj
        .get("happyEyeballs")
        .and_then(Value::as_object)
        .map(|h| HappyEyeballsSettings {
            try_delay_ms: h.get("tryDelayMs").and_then(Value::as_u64),
            prioritize_ipv6: h.get("prioritizeIPv6").and_then(Value::as_bool),
            interleave: h
                .get("interleave")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok()),
            assurance_first_interleave: h.get("assuranceFirstInterleave").and_then(Value::as_bool),
            success_definition: h
                .get("successDefinition")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    let no_response_fallback = obj
        .get("fallback")
        .and_then(|f| f.get("noResponseFallbackDialerProxy"))
        .or_else(|| obj.get("noResponseFallbackDialerProxy"))
        .and_then(|v| {
            if let Some(tag) = v.as_str() {
                return Some(NoResponseFallbackConfig {
                    dialer_proxy: tag.to_owned(),
                    wait_ms: 2500,
                    max_buffer_size: 64 * 1024,
                    pass_primary_conn_address: false,
                });
            }
            let fo = v.as_object()?;
            let tag = fo
                .get("dialerProxy")
                .or_else(|| fo.get("tag"))
                .and_then(Value::as_str)?;
            Some(NoResponseFallbackConfig {
                dialer_proxy: tag.to_owned(),
                wait_ms: fo.get("waitMs").and_then(Value::as_u64).unwrap_or(2500),
                max_buffer_size: fo
                    .get("maxBufferSize")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(64 * 1024),
                pass_primary_conn_address: fo
                    .get("passPrimaryConnAddress")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        });

    if dial_mode.is_none()
        && tcp_user_timeout_ms.is_none()
        && tcp_handshake_timeout_ms.is_none()
        && happy_eyeballs.is_none()
        && no_response_fallback.is_none()
    {
        return None;
    }

    Some(OutboundSockoptConfig {
        dial_mode,
        tcp_user_timeout_ms,
        tcp_handshake_timeout_ms,
        happy_eyeballs,
        no_response_fallback,
    })
}

fn parse_xray_finalmask(finalmask: Option<&Value>) -> Option<OutboundFinalmaskConfig> {
    let obj = finalmask?.as_object()?;
    let mut tcp = Vec::new();
    if let Some(arr) = obj.get("tcp").and_then(Value::as_array) {
        for item in arr {
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let settings = item.get("settings").unwrap_or(item);
            match kind {
                "merge" => tcp.push(FinalmaskTcpStepConfig::Merge {
                    min_len: settings.get("minLen").and_then(parse_range_or_usize),
                    max_len: settings.get("maxLen").and_then(parse_range_or_usize),
                    wait_ms: settings.get("waitMs").and_then(parse_range_or_u64),
                }),
                "fragment" => tcp.push(FinalmaskTcpStepConfig::Fragment {
                    packets: settings
                        .get("packets")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    lengths: settings
                        .get("lengths")
                        .or_else(|| settings.get("length"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    delays: settings
                        .get("delays")
                        .or_else(|| settings.get("interval"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    max_split: settings.get("maxSplit").and_then(parse_range_or_usize),
                }),
                "borrow" => tcp.push(FinalmaskTcpStepConfig::Borrow {
                    data: settings
                        .get("data")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                }),
                "header-custom" => tcp.push(FinalmaskTcpStepConfig::HeaderCustom {
                    client_hex: settings
                        .get("clientHex")
                        .or_else(|| settings.get("client"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    server_hex: settings
                        .get("serverHex")
                        .or_else(|| settings.get("server"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                }),
                "sudoku" => tcp.push(FinalmaskTcpStepConfig::Sudoku {
                    password: settings
                        .get("password")
                        .or_else(|| settings.get("key"))
                        .and_then(Value::as_str)
                        .map(SecretString::from),
                    ascii_bias: settings
                        .get("asciiBias")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                }),
                _ => {}
            }
        }
    }
    let mut udp = Vec::new();
    if let Some(arr) = obj.get("udp").and_then(Value::as_array) {
        for item in arr {
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "noise" {
                let settings = item.get("settings").unwrap_or(item);
                udp.push(FinalmaskUdpNoiseConfig {
                    count: settings.get("count").and_then(parse_range_or_usize),
                    min_len: settings.get("minLen").and_then(parse_range_or_usize),
                    max_len: settings.get("maxLen").and_then(parse_range_or_usize),
                    secret: settings
                        .get("secret")
                        .and_then(Value::as_str)
                        .map(SecretString::from),
                });
            }
        }
    }
    if tcp.is_empty() && udp.is_empty() {
        return None;
    }
    Some(OutboundFinalmaskConfig { tcp, udp })
}
