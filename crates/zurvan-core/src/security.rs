use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Debug, Clone, Copy)]
pub struct AntiDosConfig {
    pub max_conns_per_ip: u32,

    pub max_handshakes_per_window: u32,

    pub rate_window: Duration,
}

impl Default for AntiDosConfig {
    fn default() -> Self {
        Self {
            max_conns_per_ip: 256,
            max_handshakes_per_window: 60,
            rate_window: Duration::from_secs(10),
        }
    }
}

#[derive(Debug)]
struct IpBucket {
    active_conns: AtomicU32,
    window_start: Instant,
    handshakes_in_window: u32,
}

#[derive(Debug)]
pub struct AntiDosGuard {
    config: AntiDosConfig,
    buckets: Arc<DashMap<IpAddr, IpBucket>>,
}

#[derive(Debug)]
pub struct IpConnPermit {
    ip: IpAddr,
    buckets: Arc<DashMap<IpAddr, IpBucket>>,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        if let Some(bucket) = self.buckets.get(&self.ip) {
            bucket.active_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl AntiDosGuard {
    pub fn new(config: AntiDosConfig) -> Self {
        Self {
            config,
            buckets: Arc::new(DashMap::new()),
        }
    }

    pub fn try_accept(&self, ip: IpAddr, now: Instant) -> Option<IpConnPermit> {
        let mut entry = self.buckets.entry(ip).or_insert_with(|| IpBucket {
            active_conns: AtomicU32::new(0),
            window_start: now,
            handshakes_in_window: 0,
        });

        if now.saturating_duration_since(entry.window_start) >= self.config.rate_window {
            entry.window_start = now;
            entry.handshakes_in_window = 0;
        }
        if entry.handshakes_in_window >= self.config.max_handshakes_per_window {
            return None;
        }

        loop {
            let current = entry.active_conns.load(Ordering::Acquire);
            if current >= self.config.max_conns_per_ip {
                return None;
            }
            if entry
                .active_conns
                .compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break;
            }
        }
        entry.handshakes_in_window = entry.handshakes_in_window.saturating_add(1);
        drop(entry);

        Some(IpConnPermit {
            ip,
            buckets: Arc::clone(&self.buckets),
        })
    }

    pub fn reap_idle(&self, now: Instant) -> usize {
        let before = self.buckets.len();
        self.buckets.retain(|_, b| {
            b.active_conns.load(Ordering::Acquire) > 0
                || now.saturating_duration_since(b.window_start) < self.config.rate_window
        });
        before.saturating_sub(self.buckets.len())
    }

    pub fn tracked_ips(&self) -> usize {
        self.buckets.len()
    }
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub binary_path: String,
    pub config_path: String,
    pub need_net_admin: bool,
    pub need_bind_service: bool,
    pub nofile_limit: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            binary_path: "/usr/local/bin/zurvan".to_owned(),
            config_path: "/etc/zurvan/config.toml".to_owned(),
            need_net_admin: true,
            need_bind_service: true,
            nofile_limit: 1_048_576,
        }
    }
}

pub fn generate_systemd_unit(cfg: &SandboxConfig) -> String {
    let mut caps = Vec::new();
    if cfg.need_bind_service {
        caps.push("CAP_NET_BIND_SERVICE");
    }
    if cfg.need_net_admin {
        caps.push("CAP_NET_ADMIN");
    }
    let cap_str = caps.join(" ");

    let mut out = String::new();
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(out, "Description=Zurvan High-Performance Proxy Core");
    let _ = writeln!(out, "After=network-online.target nss-lookup.target");
    let _ = writeln!(out, "Wants=network-online.target");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Service]");
    let _ = writeln!(out, "Type=simple");
    let _ = writeln!(out, "DynamicUser=yes");
    let _ = writeln!(
        out,
        "ExecStart={} run -c {}",
        cfg.binary_path, cfg.config_path
    );
    let _ = writeln!(out, "ExecReload=/bin/kill -HUP $MAINPID");
    let _ = writeln!(out, "Restart=on-failure");
    let _ = writeln!(out, "RestartSec=3s");
    let _ = writeln!(out, "LimitNOFILE={}", cfg.nofile_limit);
    if !cap_str.is_empty() {
        let _ = writeln!(out, "AmbientCapabilities={cap_str}");
        let _ = writeln!(out, "CapabilityBoundingSet={cap_str}");
    }
    let _ = writeln!(out, "NoNewPrivileges=yes");
    let _ = writeln!(out, "ProtectSystem=strict");
    let _ = writeln!(out, "ProtectHome=yes");
    let _ = writeln!(out, "PrivateTmp=yes");
    let _ = writeln!(out, "ProtectKernelTunables=yes");
    let _ = writeln!(out, "ProtectKernelModules=yes");
    let _ = writeln!(out, "ProtectControlGroups=yes");
    let _ = writeln!(out, "MemoryDenyWriteExecute=yes");
    let _ = writeln!(out, "SystemCallArchitectures=native");
    let _ = writeln!(out, "SystemCallFilter=@system-service");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Install]");
    let _ = writeln!(out, "WantedBy=multi-user.target");
    out
}
