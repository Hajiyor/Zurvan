#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zurvan_config::{
    CompatSource, Config, ConfigFormat, InboundConfig, InboundSettings, OutboundConfig,
    OutboundSettings, RouteConfig, convert_compat_json, load_from_file, parse_share_uri,
    serialize_config,
};
use zurvan_route::{RuleSetCompiler, compile_to_zrs_file};

#[cfg(all(feature = "mimalloc", feature = "jemalloc"))]
compile_error!("Features `mimalloc` and `jemalloc` are mutually exclusive; enable at most one.");

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const fn active_allocator() -> &'static str {
    #[cfg(feature = "mimalloc")]
    {
        "mimalloc"
    }
    #[cfg(all(not(feature = "mimalloc"), feature = "jemalloc", target_os = "linux"))]
    {
        "tikv-jemallocator"
    }
    #[cfg(all(
        not(feature = "mimalloc"),
        not(all(feature = "jemalloc", target_os = "linux"))
    ))]
    {
        "system"
    }
}

const VERSION_DISPLAY: &str = concat!(
    "v",
    env!("CARGO_PKG_VERSION"),
    " Build ",
    env!("ZURVAN_BUILD_NUMBER")
);

#[derive(Debug, Parser)]
#[command(
    name = "Zurvan",
    bin_name = "zurvan",
    version = VERSION_DISPLAY,
    about = "Zurvan — Next-generation high-performance Rust proxy core"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run {
        #[arg(short = 'c', long = "config", conflicts_with = "uri")]
        config: Option<PathBuf>,

        #[arg(long = "uri", conflicts_with = "config")]
        uri: Option<String>,

        #[arg(long = "relay")]
        relay: Option<String>,

        #[arg(long = "listen", default_value = "127.0.0.1:1080")]
        listen: String,

        #[arg(long = "system-proxy")]
        system_proxy: bool,

        #[arg(long = "tun")]
        tun: bool,

        #[arg(long = "tun-name", default_value = "zurvan0")]
        tun_name: String,

        #[arg(long = "tproxy")]
        tproxy: bool,

        #[arg(long = "tproxy-port", default_value_t = 12345)]
        tproxy_port: u16,

        #[arg(long = "fragment", num_args = 0..=1, default_missing_value = "auto")]
        fragment: Option<String>,

        #[arg(long = "ff", num_args = 0..=1, default_missing_value = "oob")]
        ff: Option<String>,

        #[arg(long = "dial-mode")]
        dial_mode: Option<String>,

        #[arg(long = "fakeip")]
        fakeip: bool,

        #[arg(long = "format", value_enum)]
        format: Option<FormatArg>,

        #[arg(long = "log-level", default_value = "info")]
        log_level: String,
    },

    Check {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,

        #[arg(long = "format", value_enum)]
        format: Option<FormatArg>,

        #[arg(long = "dump-redacted")]
        dump_redacted: bool,
    },

    CompileRules {
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },

    DecompileRules {
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },

    RealityCheck {
        target: String,
    },

    Convert {
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        #[arg(long = "from", value_enum, default_value = "auto")]
        from: CompatArg,

        #[arg(long = "to", value_enum, default_value = "toml")]
        to: FormatArg,
    },

    Ping {
        #[arg(short = 'c', long = "config", conflicts_with_all = ["uri", "sub"])]
        config: Option<PathBuf>,

        #[arg(long = "uri", conflicts_with_all = ["config", "sub"])]
        uri: Option<String>,

        #[arg(long = "sub", conflicts_with_all = ["config", "uri"])]
        sub: Option<PathBuf>,

        #[arg(long = "mode", value_enum, default_value = "both")]
        mode: PingModeArg,

        #[arg(long = "url", default_value = zurvan_core::DEFAULT_PING_URL)]
        url: String,

        #[arg(long = "timeout", default_value_t = 5000)]
        timeout_ms: u64,

        #[arg(long = "count", default_value_t = 1)]
        count: usize,

        #[arg(long = "concurrency", default_value_t = 16)]
        concurrency: usize,

        #[arg(long = "json")]
        json: bool,
    },

    Sub {
        url: String,

        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        #[arg(long = "listen", default_value = "127.0.0.1:1080")]
        listen: String,

        #[arg(long = "timeout", default_value_t = 10000)]
        timeout_ms: u64,
    },

    Geodata {
        url: String,

        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        #[arg(long = "timeout", default_value_t = 15000)]
        timeout_ms: u64,
    },

    Version,

    Doctor,

    Keygen {
        #[arg(value_enum, default_value = "all")]
        kind: KeygenKind,
    },

    DnsProbe {
        domain: String,

        #[arg(long = "resolvers", default_value = "1.1.1.1:53,8.8.8.8:53,9.9.9.9:53")]
        resolvers: String,

        #[arg(long = "timeout-ms", default_value_t = 3000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PingModeArg {
    Both,
    Tcp,
    Real,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeygenKind {
    All,
    Uuid,
    X25519,
    Reality,
    Mlkem768,
    Vlessenc,
    Ss2022,
    Dnstt,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompatArg {
    Auto,
    SingBox,
    Xray,
}

impl From<CompatArg> for CompatSource {
    fn from(value: CompatArg) -> Self {
        match value {
            CompatArg::Auto => Self::Auto,
            CompatArg::SingBox => Self::SingBox,
            CompatArg::Xray => Self::XrayCore,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Toml,
    Json,
    Yaml,
}

impl From<FormatArg> for ConfigFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Toml => Self::Toml,
            FormatArg::Json => Self::Json,
            FormatArg::Yaml => Self::Yaml,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    zurvan_core::init_console_utf8();
    let cli = Cli::parse();

    match cli.command {
        Command::Run {
            config,
            uri,
            relay,
            listen,
            system_proxy,
            tun,
            tun_name,
            tproxy,
            tproxy_port,
            fragment,
            ff,
            dial_mode,
            fakeip,
            format,
            log_level,
        } => cmd_run(RunOptions {
            config_path: config.as_ref(),
            uri: uri.as_deref(),
            relay: relay.as_deref(),
            listen: &listen,
            system_proxy,
            tun,
            tun_name: &tun_name,
            tproxy,
            tproxy_port,
            fragment: fragment.as_deref(),
            ff: ff.as_deref(),
            dial_mode: dial_mode.as_deref(),
            fakeip,
            format,
            log_level: &log_level,
        }),
        Command::Check {
            config,
            format,
            dump_redacted,
        } => cmd_check(&config, format, dump_redacted),
        Command::CompileRules { input, output } => cmd_compile_rules(&input, &output),
        Command::DecompileRules { input, output } => cmd_decompile_rules(&input, &output),
        Command::RealityCheck { target } => cmd_reality_check(&target),
        Command::Convert {
            input,
            output,
            from,
            to,
        } => cmd_convert(&input, output.as_ref(), from, to),
        Command::Ping {
            config,
            uri,
            sub,
            mode,
            url,
            timeout_ms,
            count,
            concurrency,
            json,
        } => cmd_ping(
            config.as_ref(),
            uri.as_deref(),
            sub.as_ref(),
            mode,
            &url,
            timeout_ms,
            count,
            concurrency,
            json,
        ),
        Command::Sub {
            url,
            output,
            listen,
            timeout_ms,
        } => cmd_sub(&url, output.as_ref(), &listen, timeout_ms),
        Command::Geodata {
            url,
            output,
            timeout_ms,
        } => cmd_geodata(&url, &output, timeout_ms),
        Command::Version => {
            println!(
                "Zurvan {} (allocator: {}, profile: {}, target: {}/{})",
                VERSION_DISPLAY,
                active_allocator(),
                if cfg!(feature = "full") {
                    "full"
                } else {
                    "lite"
                },
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            ExitCode::SUCCESS
        }
        Command::Doctor => cmd_doctor(),
        Command::Keygen { kind } => cmd_keygen(kind),
        Command::DnsProbe {
            domain,
            resolvers,
            timeout_ms,
        } => cmd_dns_probe(&domain, &resolvers, timeout_ms),
    }
}

#[derive(Clone, Copy)]
struct RunOptions<'a> {
    config_path: Option<&'a PathBuf>,
    uri: Option<&'a str>,
    relay: Option<&'a str>,
    listen: &'a str,
    system_proxy: bool,
    tun: bool,
    tun_name: &'a str,
    tproxy: bool,
    tproxy_port: u16,
    fragment: Option<&'a str>,
    ff: Option<&'a str>,
    dial_mode: Option<&'a str>,
    fakeip: bool,
    format: Option<FormatArg>,
    log_level: &'a str,
}

#[allow(clippy::too_many_lines)]
fn cmd_run(opts: RunOptions<'_>) -> ExitCode {
    let RunOptions {
        config_path,
        uri,
        relay,
        listen,
        system_proxy,
        tun,
        tun_name,
        tproxy,
        tproxy_port,
        fragment,
        ff,
        dial_mode,
        fakeip,
        format,
        log_level,
    } = opts;
    let _ = tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level)),
        )
        .try_init();

    let mut cfg = if let Some(path) = config_path {
        match load_from_file(path, format.map(Into::into)) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: failed to load config '{}': {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(raw_uri) = uri {
        let mut parsed_outbound = match parse_share_uri(raw_uri) {
            Ok(ob) => ob,
            Err(err) => {
                eprintln!("error: invalid share URI: {err}");
                return ExitCode::FAILURE;
            }
        };
        let mut outbounds = Vec::new();
        if let Some(relay_uri) = relay {
            let mut relay_ob = match parse_share_uri(relay_uri) {
                Ok(ob) => ob,
                Err(err) => {
                    eprintln!("error: invalid --relay URI: {err}");
                    return ExitCode::FAILURE;
                }
            };
            "relay-detour".clone_into(&mut relay_ob.tag);
            parsed_outbound.detour = Some("relay-detour".to_owned());
            outbounds.push(relay_ob);
        }
        let listen_addr: std::net::SocketAddr = match listen.parse() {
            Ok(a) => a,
            Err(err) => {
                eprintln!("error: invalid --listen address '{listen}': {err}");
                return ExitCode::FAILURE;
            }
        };
        let proxy_tag = parsed_outbound.tag.clone();
        outbounds.push(parsed_outbound);
        outbounds.push(OutboundConfig {
            tag: "direct".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        });
        Config {
            inbounds: vec![InboundConfig {
                tag: "mixed-in".to_owned(),
                listen: listen_addr.ip().to_string(),
                listen_port: listen_addr.port(),
                sniff: true,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Mixed { users: Vec::new() },
            }],
            outbounds,
            route: RouteConfig {
                final_outbound: Some(proxy_tag),
                ..RouteConfig::default()
            },
            ..Config::default()
        }
    } else if ff.is_some() || dial_mode.is_some() {
        let listen_addr: std::net::SocketAddr = match listen.parse() {
            Ok(a) => a,
            Err(err) => {
                eprintln!("error: invalid --listen address '{listen}': {err}");
                return ExitCode::FAILURE;
            }
        };
        Config {
            inbounds: vec![InboundConfig {
                tag: "mixed-in".to_owned(),
                listen: listen_addr.ip().to_string(),
                listen_port: listen_addr.port(),
                sniff: true,
                sniff_override_destination: false,
                sockopt: None,
                finalmask: None,
                fallbacks: Vec::new(),
                settings: InboundSettings::Mixed { users: Vec::new() },
            }],
            outbounds: vec![OutboundConfig {
                tag: "direct".to_owned(),
                detour: None,
                sockopt: None,
                finalmask: None,
                settings: OutboundSettings::Direct {
                    bind_interface: None,
                    routing_mark: None,
                    domain_strategy: None,
                },
            }],
            route: RouteConfig {
                final_outbound: Some("direct".to_owned()),
                ..RouteConfig::default()
            },
            ..Config::default()
        }
    } else {
        eprintln!("error: pass `-c <config>`, `--uri <share-uri>`, or `--ff <preset>`");
        return ExitCode::FAILURE;
    };

    if let Some(preset) = ff {
        match zurvan_transport::parse_ff_preset(preset) {
            Ok((preset_dm, steps)) => {
                zurvan_transport::set_default_tcp_finalmask(steps);
                if dial_mode.is_none()
                    && let Some(dm_spec) = preset_dm
                {
                    match zurvan_net::DialModeOptions::parse(&dm_spec) {
                        Ok(dm) => zurvan_net::set_default_dial_mode(Some(dm)),
                        Err(err) => {
                            eprintln!("error: invalid preset dialMode '{dm_spec}': {err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                println!("F&F DPI-bypass preset enabled: {preset}");
            }
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(dm_spec) = dial_mode {
        match zurvan_net::DialModeOptions::parse(dm_spec) {
            Ok(dm) => {
                zurvan_net::set_default_dial_mode(Some(dm));
                println!("TCP dialMode enabled: {dm_spec}");
            }
            Err(err) => {
                eprintln!("error: invalid --dial-mode '{dm_spec}': {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(frag_spec) = fragment {
        match zurvan_transport::TcpFragmentConfig::parse_spec(frag_spec) {
            Ok(fcfg) => {
                zurvan_transport::set_default_tcp_fragment(Some(fcfg));
                println!(
                    "TLS ClientHello fragmentation enabled ({}-{} B, {}-{} ms)",
                    fcfg.min_len,
                    fcfg.max_len,
                    fcfg.min_delay.as_millis(),
                    fcfg.max_delay.as_millis()
                );
            }
            Err(err) => {
                eprintln!("error: invalid --fragment spec '{frag_spec}': {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if fakeip {
        let dns = cfg.dns.get_or_insert_with(|| zurvan_config::DnsConfig {
            servers: Vec::new(),
            rules: Vec::new(),
            final_server: None,
            strategy: zurvan_config::DomainStrategy::default(),
            cache_capacity: 8192,
            fakeip: None,
        });
        if let Some(existing) = &mut dns.fakeip {
            existing.enabled = true;
        } else {
            dns.fakeip = Some(zurvan_config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".parse().unwrap_or_else(|_| unreachable!()),
                inet6_range: "fc00::/18".parse().ok(),
            });
        }
    }

    if tun
        && !cfg
            .inbounds
            .iter()
            .any(|ib| matches!(ib.settings, InboundSettings::Tun { .. }))
    {
        cfg.inbounds.push(InboundConfig {
            tag: "tun-in".to_owned(),
            listen: "0.0.0.0".to_owned(),
            listen_port: 0,
            sniff: true,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Tun {
                interface_name: Some(tun_name.to_owned()),
                inet4_address: "172.19.0.1/30".parse().ok(),
                inet6_address: "fdfe:dcba:9876::1/126".parse().ok(),
                mtu: Some(1500),
                auto_route: true,
                strict_route: false,
            },
        });
    }

    if tproxy
        && !cfg
            .inbounds
            .iter()
            .any(|ib| matches!(ib.settings, InboundSettings::Tproxy { .. }))
    {
        cfg.inbounds.push(InboundConfig {
            tag: "tproxy-in".to_owned(),
            listen: "0.0.0.0".to_owned(),
            listen_port: tproxy_port,
            sniff: true,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Tproxy {
                network: Some("tcp,udp".to_owned()),
            },
        });
    }

    let default_workers = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 16);
    let workers = std::env::var("ZURVAN_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_workers);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(512 * 1024)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let exit_code = rt.block_on(async move {
        let tracker =
            zurvan_common::ConnectionTracker::new(zurvan_common::TrackerConfig::default());
        let engine = match zurvan_core::ZurvanEngine::start(
            cfg.clone(),
            std::sync::Arc::clone(&tracker),
            true,
        )
        .await
        {
            Ok(e) => std::sync::Arc::new(e),
            Err(err) => {
                eprintln!("error: failed to start Zurvan engine: {err}");
                return ExitCode::FAILURE;
            }
        };

        #[cfg(feature = "full")]
        let api_cancel = tokio_util::sync::CancellationToken::new();
        #[cfg(feature = "full")]
        let runtime_services = zurvan_api::RuntimeServices::start(
            &cfg,
            std::sync::Arc::clone(&engine),
            std::sync::Arc::clone(&tracker),
            api_cancel.clone(),
        )
        .await;
        #[cfg(feature = "full")]
        {
            if let Some(addr) = runtime_services.rest_addr {
                println!("Control Plane / Clash / Metrics API listening on {addr}");
            }
            if let Some(addr) = runtime_services.metrics_addr {
                println!("Metrics API listening on {addr}");
            }
            if let Some(addr) = runtime_services.grpc_addr {
                println!("V2Ray Protobuf gRPC API listening on {addr}");
            }
            if let Some(addr) = runtime_services.ssm_addr {
                println!("SSM HTTP API listening on {addr}");
            }
        }
        #[cfg(not(feature = "full"))]
        {
            let has_apis_or_services = cfg.api.is_some()
                || cfg.experimental.v2ray_api.is_some()
                || cfg
                    .experimental
                    .cache_file
                    .as_ref()
                    .is_some_and(|c| c.enabled)
                || !cfg.services.is_empty();
            if has_apis_or_services {
                tracing::warn!(
                    "built without `full` feature (lite profile); APIs, services, and cache_file are disabled"
                );
            }
        }

        let sysproxy_guard = if system_proxy {
            let local_proxy = cfg.inbounds.iter().find(|ib| {
                matches!(
                    ib.settings,
                    InboundSettings::Mixed { .. }
                        | InboundSettings::Socks { .. }
                        | InboundSettings::Http { .. }
                )
            });
            if let Some(ib) = local_proxy {
                let host = if ib.listen == "0.0.0.0" || ib.listen == "::" {
                    "127.0.0.1"
                } else {
                    ib.listen.as_str()
                };
                let sp_cfg = zurvan_core::SystemProxyConfig::local_mixed(host, ib.listen_port);
                match zurvan_core::SystemProxyGuard::enable(&sp_cfg) {
                    Ok(guard) => {
                        println!(
                            "System proxy enabled ({:?}) -> {}:{} (auto-restored on exit)",
                            guard.backend(),
                            host,
                            ib.listen_port
                        );
                        Some(guard)
                    }
                    Err(err) => {
                        eprintln!("warning: failed to enable system proxy: {err}");
                        None
                    }
                }
            } else {
                eprintln!(
                    "warning: --system-proxy requested but no mixed/socks/http inbound is configured"
                );
                None
            }
        } else {
            None
        };

        for ib in &cfg.inbounds {
            match &ib.settings {
                InboundSettings::Tun { interface_name, .. } => {
                    println!(
                        "Zurvan {} TUN active on {} [{}]",
                        VERSION_DISPLAY,
                        interface_name.as_deref().unwrap_or("zurvan0"),
                        ib.tag
                    );
                }
                _ => {
                    println!(
                        "Zurvan {} listening on {}:{} [{}]",
                        VERSION_DISPLAY,
                        ib.listen,
                        ib.listen_port,
                        ib.tag
                    );
                }
            }
        }
        if let Some(final_ob) = &cfg.route.final_outbound {
            println!("Default outbound: {final_ob}");
        }
        println!("Press Ctrl+C to stop (send SIGHUP to hot-reload when using -c).");

        loop {
            match zurvan_core::wait_for_signal().await {
                Ok(zurvan_core::SignalEvent::Reload) => {
                    if let Some(path) = config_path {
                        match load_from_file(path, format.map(Into::into)) {
                            Ok(new_cfg) => {
                                #[cfg(feature = "full")]
                                let reload_res = runtime_services
                                    .control_plane
                                    .trigger_reload(new_cfg)
                                    .await
                                    .map(|()| engine.snapshot().generation);
                                #[cfg(not(feature = "full"))]
                                let reload_res = engine
                                    .reload(new_cfg)
                                    .await
                                    .map(|_| engine.snapshot().generation);
                                match reload_res {
                                    Ok(generation) => println!(
                                        "Reloaded '{}' (generation {generation}).",
                                        path.display(),
                                    ),
                                    Err(err) => eprintln!("error: hot reload failed: {err}"),
                                }
                            }
                            Err(err) => eprintln!("error: failed to parse reloaded config: {err}"),
                        }
                    }
                }
                Ok(zurvan_core::SignalEvent::Shutdown) | Err(_) => {
                    drop(sysproxy_guard);
                    #[cfg(feature = "full")]
                    runtime_services.shutdown();
                    let remaining = engine
                        .shutdown_for_exit(std::time::Duration::from_millis(250))
                        .await;
                    std::mem::forget(engine);
                    println!("Zurvan stopped cleanly (remaining active sessions: {remaining}).");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                    zurvan_net::fast_exit_process(0);
                }
            }
        }
    });

    rt.shutdown_background();
    exit_code
}

fn cmd_check(config: &PathBuf, format: Option<FormatArg>, dump_redacted: bool) -> ExitCode {
    match load_from_file(config, format.map(Into::into)) {
        Ok(parsed) => {
            println!(
                "Configuration '{}' is valid ({} inbound(s), {} outbound(s), {} route rule(s)).",
                config.display(),
                parsed.inbounds.len(),
                parsed.outbounds.len(),
                parsed.route.rules.len(),
            );
            if dump_redacted {
                println!("{parsed:#?}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn v4_range_to_cidrs(mut lo: u32, hi: u32) -> Vec<String> {
    let mut out = Vec::new();
    if lo > hi {
        return out;
    }
    loop {
        let max_align = if lo == 0 { 32 } else { lo.trailing_zeros() };
        let remaining = u64::from(hi) - u64::from(lo) + 1;
        let max_size = remaining.ilog2();
        let host_bits = max_align.min(max_size);
        let prefix = 32 - host_bits;
        out.push(format!("{}/{}", std::net::Ipv4Addr::from(lo), prefix));
        if host_bits == 32 {
            break;
        }
        let step = 1_u64 << host_bits;
        let next = u64::from(lo) + step;
        if next > u64::from(hi) || next > u64::from(u32::MAX) {
            break;
        }
        lo = next as u32;
    }
    out
}

fn v6_range_to_cidrs(mut lo: u128, hi: u128) -> Vec<String> {
    let mut out = Vec::new();
    if lo > hi {
        return out;
    }
    loop {
        let max_align = if lo == 0 { 128 } else { lo.trailing_zeros() };
        let diff = hi - lo;
        let max_size = if diff == u128::MAX {
            128
        } else {
            (diff + 1).ilog2()
        };
        let host_bits = max_align.min(max_size);
        let prefix = 128 - host_bits;
        out.push(format!("{}/{}", std::net::Ipv6Addr::from(lo), prefix));
        if host_bits == 128 {
            break;
        }
        let step = 1_u128 << host_bits;
        let Some(next) = lo.checked_add(step) else {
            break;
        };
        if next > hi {
            break;
        }
        lo = next;
    }
    out
}

fn cmd_decompile_rules(input: &PathBuf, output: &PathBuf) -> ExitCode {
    let raw = match std::fs::read(input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let mut compiler = RuleSetCompiler::new();
    if let Err(err) = compiler.parse_singbox_srs(&raw) {
        eprintln!("error: failed to decompile '{}': {err}", input.display());
        return ExitCode::FAILURE;
    }
    let data = compiler.finish();
    let mut cidrs: Vec<String> = data
        .v4_ranges
        .iter()
        .flat_map(|(lo, hi)| v4_range_to_cidrs(*lo, *hi))
        .collect();
    cidrs.extend(
        data.v6_ranges
            .iter()
            .flat_map(|(lo, hi)| v6_range_to_cidrs(*lo, *hi)),
    );
    let doc = serde_json::json!({
        "version": 2,
        "rules": [{
            "domain": data.exact_domains,
            "domain_suffix": data.suffix_domains,
            "domain_keyword": data.keywords,
            "ip_cidr": cidrs
        }]
    });
    match serde_json::to_string_pretty(&doc) {
        Ok(s) => match std::fs::write(output, s) {
            Ok(()) => {
                println!(
                    "Decompiled '{}' -> '{}' ({} exact, {} suffix, {} keyword, {} IP ranges).",
                    input.display(),
                    output.display(),
                    data.exact_domains.len(),
                    data.suffix_domains.len(),
                    data.keywords.len(),
                    cidrs.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: failed to write '{}': {err}", output.display());
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("error: failed to serialize JSON: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_compile_rules(input: &PathBuf, output: &PathBuf) -> ExitCode {
    let content = match std::fs::read_to_string(input) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let mut compiler = RuleSetCompiler::new();
    let is_json = input
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || content.trim_start().starts_with('{');

    if is_json {
        if let Err(err) = compiler.parse_singbox_json(&content) {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    } else {
        compiler.parse_text_list(&content);
    }

    let data = compiler.finish();
    match compile_to_zrs_file(&data, output) {
        Ok(summary) => {
            println!(
                "Compiled '{}' -> '{}' ({} bytes: {} IPv4, {} IPv6, {} exact, {} suffix, {} keyword).",
                input.display(),
                output.display(),
                summary.bytes_written,
                summary.v4_ranges,
                summary.v6_ranges,
                summary.exact_domains,
                summary.suffix_domains,
                summary.keywords,
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_reality_check(target: &str) -> ExitCode {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port_num) => (h.to_owned(), port_num),
            Err(_) => (target.to_owned(), 443),
        },
        None => (target.to_owned(), 443),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(zurvan_tls::check_reality_target(&host, port)) {
        Ok(report) => {
            println!(
                "REALITY target '{}': tls1.3={}, h2={}, kx={}, cert={}B -> {}",
                report.target,
                report.tls13_supported,
                report.h2_supported,
                report.kx_group,
                report.leaf_cert_bytes,
                if report.suitable {
                    "SUITABLE"
                } else {
                    "NOT SUITABLE"
                }
            );
            if report.suitable {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: reality-check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_convert(
    input: &PathBuf,
    output: Option<&PathBuf>,
    from: CompatArg,
    to: FormatArg,
) -> ExitCode {
    let raw = match std::fs::read_to_string(input) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let result = match convert_compat_json(&raw, from.into()) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: conversion failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    let rendered = match serialize_config(&result.config, to.into()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to serialize converted config: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, rendered) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Converted '{}' ({:?}) -> '{}' ({} warning(s)).",
            input.display(),
            result.detected_source,
            out_path.display(),
            result.warnings.len()
        );
    } else {
        println!("{rendered}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn cmd_ping(
    config_path: Option<&PathBuf>,
    uri: Option<&str>,
    sub_path: Option<&PathBuf>,
    mode: PingModeArg,
    url: &str,
    timeout_ms: u64,
    count: usize,
    concurrency: usize,
    as_json: bool,
) -> ExitCode {
    let cfg = if let Some(path) = config_path {
        match load_from_file(path, None) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: failed to load config '{}': {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(raw_uri) = uri {
        match parse_share_uri(raw_uri) {
            Ok(ob) => Config {
                outbounds: vec![ob],
                ..Config::default()
            },
            Err(err) => {
                eprintln!("error: invalid share URI: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(path) = sub_path {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "error: failed to read subscription '{}': {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        };
        match zurvan_config::parse_subscription(&raw) {
            Ok(outbounds) if !outbounds.is_empty() => Config {
                outbounds,
                ..Config::default()
            },
            Ok(_) => {
                eprintln!(
                    "error: subscription '{}' contained no valid nodes",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
            Err(err) => {
                eprintln!("error: failed to parse subscription: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        eprintln!("error: pass one of `--uri <uri>`, `-c <config>`, or `--sub <file>`");
        return ExitCode::FAILURE;
    };

    let default_workers = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 16);
    let workers = std::env::var("ZURVAN_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_workers);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(512 * 1024)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms.max(100));
    let exit_code = rt.block_on(async move {
        let tcp_results = if matches!(mode, PingModeArg::Both | PingModeArg::Tcp) {
            zurvan_core::ping_outbounds_tcp(&cfg.outbounds, timeout, count, concurrency).await
        } else {
            Vec::new()
        };

        let real_results = if matches!(mode, PingModeArg::Both | PingModeArg::Real) {
            let mgr = match zurvan_core::build_outbounds_from_config(&cfg) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("error: failed to build outbounds for real-delay probe: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let tags: Vec<String> = cfg
                .outbounds
                .iter()
                .filter(|o| zurvan_core::extract_outbound_endpoint(o).is_some())
                .map(|o| o.tag.clone())
                .collect();
            zurvan_core::ping_outbounds_real_delay(mgr, tags, url.to_owned(), timeout, concurrency)
                .await
        } else {
            Vec::new()
        };

        let total_probes = tcp_results.len() + real_results.len();
        let tcp_ok = tcp_results.iter().any(|r| r.avg_ms.is_some());
        let real_ok = real_results.iter().any(|r| r.rtt_ms.is_some());
        let any_ok = tcp_ok || real_ok;

        if as_json {
            let payload = serde_json::json!({
                "tcp": tcp_results,
                "real_delay": real_results,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
            );
            return if total_probes > 0 && !any_ok {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }

        if !tcp_results.is_empty() {
            println!("TCP Ping (samples={count}, timeout={timeout_ms}ms):");
            for r in &tcp_results {
                if let Some(avg) = r.avg_ms {
                    println!(
                        "  {:<24} {}:{} -> {} ms (min={} max={} ok={}/{})",
                        r.tag,
                        r.server,
                        r.port,
                        avg,
                        r.min_ms.unwrap_or(avg),
                        r.max_ms.unwrap_or(avg),
                        r.received,
                        r.sent
                    );
                } else {
                    println!(
                        "  {:<24} {}:{} -> FAIL ({})",
                        r.tag,
                        r.server,
                        r.port,
                        r.error.as_deref().unwrap_or("timeout")
                    );
                }
            }
        }

        if !real_results.is_empty() {
            println!("Real Delay Ping ({url}, timeout={timeout_ms}ms):");
            for r in &real_results {
                if let Some(ms) = r.rtt_ms {
                    println!(
                        "  {:<24} -> {} ms (HTTP {})",
                        r.tag,
                        ms,
                        r.status_code.unwrap_or(0)
                    );
                } else {
                    println!(
                        "  {:<24} -> FAIL ({})",
                        r.tag,
                        r.error.as_deref().unwrap_or("timeout")
                    );
                }
            }
        }

        if total_probes > 0 && !any_ok {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    });

    rt.shutdown_background();
    exit_code
}

fn cmd_sub(url: &str, output: Option<&PathBuf>, listen: &str, timeout_ms: u64) -> ExitCode {
    let listen_addr: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("error: invalid --listen address '{listen}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms.max(500));
    let nodes = match rt.block_on(zurvan_core::fetch_subscription_outbounds(url, timeout)) {
        Ok(n) if !n.is_empty() => n,
        Ok(_) => {
            eprintln!("error: subscription '{url}' contained no valid proxy nodes");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("error: failed to fetch subscription '{url}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let count = nodes.len();
    let cfg = zurvan_core::build_subscription_config(
        nodes,
        &listen_addr.ip().to_string(),
        listen_addr.port(),
    );
    let rendered = match serialize_config(&cfg, ConfigFormat::Toml) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to serialize config: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, rendered) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Fetched {count} node(s) from subscription -> '{}' (with `auto` urltest + `proxy` selector).",
            out_path.display()
        );
    } else {
        println!("{rendered}");
    }
    ExitCode::SUCCESS
}

fn cmd_geodata(url: &str, output: &std::path::Path, timeout_ms: u64) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let timeout = std::time::Duration::from_millis(timeout_ms.max(500));
    match rt.block_on(zurvan_core::fetch_and_compile_geodata(url, output, timeout)) {
        Ok(summary) => {
            println!(
                "Updated geodata '{}' -> '{}' ({} bytes: {} IPv4, {} IPv6, {} exact, {} suffix, {} keyword).",
                url,
                output.display(),
                summary.bytes_written,
                summary.v4_ranges,
                summary.v6_ranges,
                summary.exact_domains,
                summary.suffix_domains,
                summary.keywords,
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: geodata update failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_doctor() -> ExitCode {
    let hw = zurvan_crypto::HardwareCryptoCaps::detect();
    let ipv6_ready = std::net::TcpListener::bind("[::1]:0").is_ok();

    println!("Zurvan System Diagnostics");

    #[cfg(target_os = "windows")]
    {
        let os_ver = std::process::Command::new("cmd")
            .args(["/C", "ver"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Windows".to_owned());
        let elevated = zurvan_tun::is_elevated();
        let wintun_status = match zurvan_tun::find_wintun_dll() {
            Some(path) => format!("found ({})", path.display()),
            None => "missing (place wintun.dll next to zurvan.exe)".to_owned(),
        };
        let egress_status = match zurvan_net::detect_default_egress_interface() {
            Ok((idx, alias)) => format!("{alias} (if_index={idx})"),
            Err(err) => format!("unavailable ({err})"),
        };
        let sysproxy_status = match zurvan_core::read_windows_system_proxy() {
            Ok(snap) => {
                let enabled = snap.proxy_enable.unwrap_or(0) != 0;
                match (enabled, snap.proxy_server) {
                    (true, Some(srv)) => format!("enabled ({srv})"),
                    (true, None) => "enabled (no server set)".to_owned(),
                    (false, _) => "disabled".to_owned(),
                }
            }
            Err(err) => format!("unavailable ({err})"),
        };

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  Admin/UAC   : {elevated}");
        println!("  wintun.dll  : {wintun_status}");
        println!("  default NIC : {egress_status}");
        println!("  WinINet     : {sysproxy_status}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(target_os = "macos")]
    {
        let sw_ver = |flag: &str| -> Option<String> {
            std::process::Command::new("sw_vers")
                .arg(flag)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let os_ver = match (sw_ver("-productVersion"), sw_ver("-buildVersion")) {
            (Some(v), Some(b)) => format!("macOS {v} ({b})"),
            (Some(v), None) => format!("macOS {v}"),
            _ => "macOS".to_owned(),
        };
        let root = zurvan_tun::is_root();
        let egress_status = match zurvan_net::detect_default_egress_gateway() {
            Ok((idx, iface, Some(gw))) => format!("{iface} (if_index={idx}, gw={gw})"),
            Ok((idx, iface, None)) => format!("{iface} (if_index={idx})"),
            Err(err) => format!("unavailable ({err})"),
        };
        let service = zurvan_core::detect_macos_active_service().ok();
        let sysproxy_status = match service.as_deref() {
            Some(svc) => match zurvan_core::read_macos_system_proxy(svc) {
                Ok(snap) => {
                    let mut active = Vec::new();
                    if snap.http.enabled {
                        active.push(format!("http={}:{}", snap.http.server, snap.http.port));
                    }
                    if snap.https.enabled {
                        active.push(format!("https={}:{}", snap.https.server, snap.https.port));
                    }
                    if snap.socks.enabled {
                        active.push(format!("socks={}:{}", snap.socks.server, snap.socks.port));
                    }
                    if active.is_empty() {
                        format!("disabled ({svc})")
                    } else {
                        format!("enabled on {svc} ({})", active.join(", "))
                    }
                }
                Err(err) => format!("unavailable ({err})"),
            },
            None => "no active network service detected".to_owned(),
        };

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  root/sudo   : {root}");
        println!("  utun        : native PF_SYSTEM (com.apple.net.utun_control)");
        println!("  default NIC : {egress_status}");
        println!("  SystemProxy : {sysproxy_status}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(target_os = "android")]
    {
        let getprop = |key: &str| -> Option<String> {
            std::process::Command::new("getprop")
                .arg(key)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let os_ver = match (
            getprop("ro.build.version.release"),
            getprop("ro.build.version.sdk"),
        ) {
            (Some(rel), Some(sdk)) => format!("Android {rel} (API {sdk})"),
            (Some(rel), None) => format!("Android {rel}"),
            _ => "Android".to_owned(),
        };
        let tun_exists = std::path::Path::new("/dev/net/tun").exists();

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  VpnService  : supported (FD handoff + SCM_RIGHTS protect)");
        println!("  /dev/net/tun: {tun_exists}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "android")))]
    {
        let offload = zurvan_net::KernelOffloadCaps::detect();
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|_| std::env::consts::OS.to_owned(), |s| s.trim().to_owned());
        let bbr = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
            .is_ok_and(|s| s.split_whitespace().any(|c| c == "bbr"));
        let tun_exists = std::path::Path::new("/dev/net/tun").exists();

        println!("  kernel      : {kernel}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  splice      : {}", offload.splice_supported);
        println!("  kTLS        : {}", offload.ktls.supported);
        println!("  io_uring    : {}", offload.io_uring.available);
        println!("  TCP BBR     : {bbr}");
        println!("  /dev/net/tun: {tun_exists}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    ExitCode::SUCCESS
}

fn cmd_keygen(kind: KeygenKind) -> ExitCode {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use rand::RngCore;

    let mut rng = rand::rngs::OsRng;

    if matches!(kind, KeygenKind::All | KeygenKind::Uuid) {
        println!("uuid            : {}", uuid::Uuid::new_v4());
    }
    if matches!(
        kind,
        KeygenKind::All | KeygenKind::X25519 | KeygenKind::Reality
    ) {
        let kp = zurvan_crypto::X25519Keypair::generate();
        let priv_key = kp.secret_key();
        println!(
            "x25519_private  : {}",
            URL_SAFE_NO_PAD.encode(priv_key.as_bytes())
        );
        println!(
            "x25519_public   : {}",
            URL_SAFE_NO_PAD.encode(kp.public_bytes())
        );
        println!("wg_private      : {}", STANDARD.encode(priv_key.as_bytes()));
        println!("wg_public       : {}", STANDARD.encode(kp.public_bytes()));
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Reality) {
        use std::fmt::Write;
        let mut sid = [0_u8; 8];
        rng.fill_bytes(&mut sid);
        let mut hex_sid = String::with_capacity(16);
        for b in sid {
            let _ = write!(hex_sid, "{b:02x}");
        }
        println!("reality_short_id: {hex_sid}");
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Mlkem768) {
        let kp = zurvan_crypto::MlKem768Keypair::generate();
        let ek = kp.encapsulation_key_bytes();
        let dk = kp.decapsulation_key_bytes();
        println!("mlkem768_ek_len : {} bytes", ek.len());
        println!("mlkem768_ek     : {}", URL_SAFE_NO_PAD.encode(&ek));
        println!("mlkem768_dk_len : {} bytes", dk.len());
        println!("mlkem768_dk     : {}", URL_SAFE_NO_PAD.encode(&dk));
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Vlessenc) {
        let kp = zurvan_crypto::X25519Keypair::generate();
        let priv_b64 = URL_SAFE_NO_PAD.encode(kp.secret_key().as_bytes());
        let pub_b64 = URL_SAFE_NO_PAD.encode(kp.public_bytes());
        println!("vless_decryption: mlkem768x25519plus.native.600s.{priv_b64}");
        println!("vless_encryption: mlkem768x25519plus.native.0rtt.{pub_b64}");
        println!("vless_xorpub_dec: mlkem768x25519plus.xorpub.600s.{priv_b64}");
        println!("vless_xorpub_enc: mlkem768x25519plus.xorpub.0rtt.{pub_b64}");
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Ss2022) {
        let mut psk16 = [0_u8; 16];
        let mut psk32 = [0_u8; 32];
        rng.fill_bytes(&mut psk16);
        rng.fill_bytes(&mut psk32);
        println!("ss2022_128_psk  : {}", STANDARD.encode(psk16));
        println!("ss2022_256_psk  : {}", STANDARD.encode(psk32));
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Dnstt) {
        let (priv_hex, pub_hex) = zurvan_crypto::generate_noise_keypair();
        println!("dnstt_private   : {priv_hex}");
        println!("dnstt_public    : {pub_hex}");
    }
    ExitCode::SUCCESS
}

fn cmd_dns_probe(domain: &str, resolvers_csv: &str, timeout_ms: u64) -> ExitCode {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("failed to build tokio runtime");
        return ExitCode::FAILURE;
    };
    let timeout = std::time::Duration::from_millis(timeout_ms.max(200));
    let raw_list: Vec<&str> = resolvers_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if raw_list.is_empty() {
        eprintln!("no resolvers provided");
        return ExitCode::FAILURE;
    }
    let any_ok = rt.block_on(async move {
        println!(
            "Probing DNS tunnel zone '{domain}' across {} resolver(s)...",
            raw_list.len()
        );
        let mut succeeded = false;
        for raw in raw_list {
            match zurvan_transport::dns_tunnel::DnsResolverEndpoint::parse(raw) {
                Ok(ep) => {
                    let report =
                        zurvan_transport::dns_tunnel::ResolverPool::probe_resolver_capabilities(
                            &ep, domain, timeout,
                        )
                        .await;
                    if report.rtt_ms.is_some() {
                        succeeded = true;
                    }
                    let rrs: Vec<&str> = report.supported_rr.iter().map(|r| r.as_str()).collect();
                    let rtt = report
                        .rtt_ms
                        .map_or_else(|| "timeout".to_owned(), |ms| format!("{ms:.1} ms"));
                    println!(
                        "  {:<32} | rtt={:<10} | max_qname={:<3} | rr=[{}]",
                        report.endpoint,
                        rtt,
                        report.max_qname_len,
                        rrs.join(",")
                    );
                }
                Err(e) => {
                    eprintln!("  {raw:<32} | invalid resolver: {e}");
                }
            }
        }
        succeeded
    });
    if any_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
