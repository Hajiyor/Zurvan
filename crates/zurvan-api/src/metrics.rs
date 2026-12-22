use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zurvan_common::ConnectionTracker;

#[derive(Debug, Default)]
pub struct MetricsRegistry {
    pub bytes_up_total: AtomicU64,
    pub bytes_down_total: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub dns_cache_misses: AtomicU64,
    pub splice_offloads: AtomicU64,
    pub ktls_offloads: AtomicU64,
    pub replayed_packets_dropped: AtomicU64,
    pub handshake_le_5ms: AtomicU64,
    pub handshake_le_25ms: AtomicU64,
    pub handshake_le_100ms: AtomicU64,
    pub handshake_le_500ms: AtomicU64,
    pub handshake_inf: AtomicU64,
    pub handshake_sum_ms: AtomicU64,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_handshake(&self, duration: Duration) {
        let ms = duration.as_millis();
        if ms <= 5 {
            self.handshake_le_5ms.fetch_add(1, Ordering::Relaxed);
        }
        if ms <= 25 {
            self.handshake_le_25ms.fetch_add(1, Ordering::Relaxed);
        }
        if ms <= 100 {
            self.handshake_le_100ms.fetch_add(1, Ordering::Relaxed);
        }
        if ms <= 500 {
            self.handshake_le_500ms.fetch_add(1, Ordering::Relaxed);
        }
        self.handshake_inf.fetch_add(1, Ordering::Relaxed);
        let ms_u64 = u64::try_from(ms).unwrap_or(u64::MAX);
        self.handshake_sum_ms.fetch_add(ms_u64, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, tracker: &ConnectionTracker) -> String {
        let snap = tracker.snapshot();
        let (rss_bytes, open_fds) = probe_process_resources();

        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP zurvan_active_connections Active proxy sessions."
        );
        let _ = writeln!(out, "# TYPE zurvan_active_connections gauge");
        let _ = writeln!(out, "zurvan_active_connections {}", snap.active_connections);

        let _ = writeln!(
            out,
            "# HELP zurvan_total_connections Total accepted sessions."
        );
        let _ = writeln!(out, "# TYPE zurvan_total_connections counter");
        let _ = writeln!(out, "zurvan_total_connections {}", snap.total_connections);

        let _ = writeln!(
            out,
            "# HELP zurvan_bytes_up_total Total uplink bytes relayed."
        );
        let _ = writeln!(out, "# TYPE zurvan_bytes_up_total counter");
        let manual_up = self.bytes_up_total.load(Ordering::Relaxed);
        let bytes_up = if manual_up == 0 {
            snap.total_bytes_up
        } else {
            manual_up.saturating_add(snap.total_bytes_up)
        };
        let _ = writeln!(out, "zurvan_bytes_up_total {bytes_up}");

        let _ = writeln!(
            out,
            "# HELP zurvan_bytes_down_total Total downlink bytes relayed."
        );
        let _ = writeln!(out, "# TYPE zurvan_bytes_down_total counter");
        let manual_down = self.bytes_down_total.load(Ordering::Relaxed);
        let bytes_down = if manual_down == 0 {
            snap.total_bytes_down
        } else {
            manual_down.saturating_add(snap.total_bytes_down)
        };
        let _ = writeln!(out, "zurvan_bytes_down_total {bytes_down}");

        let _ = writeln!(out, "# HELP zurvan_dns_cache_hits_total DNS cache hits.");
        let _ = writeln!(out, "# TYPE zurvan_dns_cache_hits_total counter");
        let _ = writeln!(
            out,
            "zurvan_dns_cache_hits_total {}",
            self.dns_cache_hits.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_dns_cache_misses_total DNS cache misses."
        );
        let _ = writeln!(out, "# TYPE zurvan_dns_cache_misses_total counter");
        let _ = writeln!(
            out,
            "zurvan_dns_cache_misses_total {}",
            self.dns_cache_misses.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_offload_splice_total Zero-copy splice relays."
        );
        let _ = writeln!(out, "# TYPE zurvan_offload_splice_total counter");
        let _ = writeln!(
            out,
            "zurvan_offload_splice_total {}",
            self.splice_offloads.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_offload_ktls_total kTLS offloaded sessions."
        );
        let _ = writeln!(out, "# TYPE zurvan_offload_ktls_total counter");
        let _ = writeln!(
            out,
            "zurvan_offload_ktls_total {}",
            self.ktls_offloads.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_replayed_packets_dropped_total Replay-filtered packets dropped."
        );
        let _ = writeln!(out, "# TYPE zurvan_replayed_packets_dropped_total counter");
        let _ = writeln!(
            out,
            "zurvan_replayed_packets_dropped_total {}",
            self.replayed_packets_dropped.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_handshake_duration_ms Handshake latency histogram in milliseconds."
        );
        let _ = writeln!(out, "# TYPE zurvan_handshake_duration_ms histogram");
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_bucket{{le=\"5\"}} {}",
            self.handshake_le_5ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_bucket{{le=\"25\"}} {}",
            self.handshake_le_25ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_bucket{{le=\"100\"}} {}",
            self.handshake_le_100ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_bucket{{le=\"500\"}} {}",
            self.handshake_le_500ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_bucket{{le=\"+Inf\"}} {}",
            self.handshake_inf.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_sum {}",
            self.handshake_sum_ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zurvan_handshake_duration_ms_count {}",
            self.handshake_inf.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP zurvan_process_rss_bytes Resident set size in bytes."
        );
        let _ = writeln!(out, "# TYPE zurvan_process_rss_bytes gauge");
        let _ = writeln!(out, "zurvan_process_rss_bytes {rss_bytes}");

        let _ = writeln!(out, "# HELP zurvan_process_open_fds Open file descriptors.");
        let _ = writeln!(out, "# TYPE zurvan_process_open_fds gauge");
        let _ = writeln!(out, "zurvan_process_open_fds {open_fds}");

        out
    }
}

pub fn probe_process_resources() -> (u64, usize) {
    let rss_from_status = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                let rest = line.strip_prefix("VmRSS:")?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
        })
        .map(|kb| kb.saturating_mul(1024));

    let rss_bytes = rss_from_status.unwrap_or_else(|| {
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map_or(0, |pages| pages.saturating_mul(4096))
    });

    let open_fds = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);

    (rss_bytes, open_fds)
}
