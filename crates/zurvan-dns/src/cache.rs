use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use moka::future::Cache;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    pub domain: String,
    pub server_tag: String,
}

#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub ips: Vec<IpAddr>,
    pub negative: bool,
    pub fresh_until: Instant,
    pub stale_until: Instant,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh(DnsCacheEntry),

    Stale(DnsCacheEntry),

    Miss,
}

#[derive(Debug, Clone, Copy)]
pub struct DnsCacheConfig {
    pub max_capacity: u64,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub negative_ttl: Duration,
    pub stale_window: Duration,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            max_capacity: 8192,
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(3600),
            negative_ttl: Duration::from_secs(60),
            stale_window: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
}

pub struct DnsCache {
    config: DnsCacheConfig,
    inner: Cache<DnsCacheKey, DnsCacheEntry>,
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
}

impl std::fmt::Debug for DnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCache")
            .field("config", &self.config)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl DnsCache {
    pub fn new(config: DnsCacheConfig) -> Self {
        let inner = Cache::builder()
            .max_capacity(config.max_capacity)
            .time_to_live(config.max_ttl + config.stale_window)
            .build();
        Self {
            config,
            inner,
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub async fn get(&self, key: &DnsCacheKey) -> CacheLookup {
        let Some(entry) = self.inner.get(key).await else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return CacheLookup::Miss;
        };
        let now = Instant::now();
        if now <= entry.fresh_until {
            self.hits.fetch_add(1, Ordering::Relaxed);
            CacheLookup::Fresh(entry)
        } else if now <= entry.stale_until {
            self.stale_hits.fetch_add(1, Ordering::Relaxed);
            CacheLookup::Stale(entry)
        } else {
            self.inner.invalidate(key).await;
            self.misses.fetch_add(1, Ordering::Relaxed);
            CacheLookup::Miss
        }
    }

    pub async fn insert_positive(&self, key: DnsCacheKey, ips: Vec<IpAddr>, raw_ttl: Duration) {
        let min_ttl = self.config.min_ttl.min(self.config.max_ttl);
        let ttl = raw_ttl.clamp(min_ttl, self.config.max_ttl);
        let now = Instant::now();
        let entry = DnsCacheEntry {
            ips,
            negative: false,
            fresh_until: now + ttl,
            stale_until: now + ttl + self.config.stale_window,
        };
        self.inner.insert(key, entry).await;
    }

    pub async fn insert_negative(&self, key: DnsCacheKey) {
        let now = Instant::now();
        let entry = DnsCacheEntry {
            ips: Vec::new(),
            negative: true,
            fresh_until: now + self.config.negative_ttl,
            stale_until: now + self.config.negative_ttl,
        };
        self.inner.insert(key, entry).await;
    }

    pub fn stats(&self) -> DnsCacheStats {
        DnsCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
}
