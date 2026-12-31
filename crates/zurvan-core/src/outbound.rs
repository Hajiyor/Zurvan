use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use zurvan_common::{
    Address, Dialer, Outbound, PacketConn, ProxyStream, Result, SessionMeta, ZurvanError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,

    Open,

    HalfOpen,
}

#[derive(Debug, Clone, Copy)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,

    pub cooldown: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
struct CircuitInner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    ewma_latency_us: Option<u64>,
}

#[derive(Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    inner: Mutex<CircuitInner>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(CircuitInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
                ewma_latency_us: None,
            }),
        }
    }

    pub fn allow_request(&self, now: Instant) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return true;
        };
        match g.state {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open => {
                if g.opened_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= self.config.cooldown)
                {
                    g.state = CircuitState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn record_success(&self, latency: Duration) {
        if let Ok(mut g) = self.inner.lock() {
            g.state = CircuitState::Closed;
            g.consecutive_failures = 0;
            g.opened_at = None;
            let sample_us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);

            g.ewma_latency_us = Some(match g.ewma_latency_us {
                Some(prev) => (prev.saturating_mul(3).saturating_add(sample_us)) / 4,
                None => sample_us,
            });
        }
    }

    pub fn record_failure(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.consecutive_failures = g.consecutive_failures.saturating_add(1);
            if g.state == CircuitState::HalfOpen
                || g.consecutive_failures >= self.config.failure_threshold
            {
                g.state = CircuitState::Open;
                g.opened_at = Some(now);
            }
        }
    }

    pub fn state(&self) -> CircuitState {
        self.inner.lock().map_or(CircuitState::Closed, |g| g.state)
    }

    pub fn ewma_latency_us(&self) -> Option<u64> {
        self.inner.lock().ok().and_then(|g| g.ewma_latency_us)
    }
}

pub struct OutboundManager {
    outbounds: dashmap::DashMap<String, Arc<dyn Outbound>>,
    selectors: dashmap::DashMap<String, Arc<SelectorOutbound>>,
    breakers: dashmap::DashMap<String, Arc<CircuitBreaker>>,
    detours: dashmap::DashMap<String, String>,
    breaker_cfg: CircuitBreakerConfig,
}

impl std::fmt::Debug for OutboundManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tags: Vec<String> = self.outbounds.iter().map(|e| e.key().clone()).collect();
        f.debug_struct("OutboundManager")
            .field("tags", &tags)
            .finish_non_exhaustive()
    }
}

impl OutboundManager {
    pub fn new(breaker_cfg: CircuitBreakerConfig) -> Self {
        Self {
            outbounds: dashmap::DashMap::new(),
            selectors: dashmap::DashMap::new(),
            breakers: dashmap::DashMap::new(),
            detours: dashmap::DashMap::new(),
            breaker_cfg,
        }
    }

    pub fn register(&mut self, outbound: Arc<dyn Outbound>, detour: Option<String>) {
        self.register_shared(outbound, detour);
    }

    pub fn register_shared(&self, outbound: Arc<dyn Outbound>, detour: Option<String>) {
        let tag = outbound.tag().to_owned();
        self.outbounds.insert(tag.clone(), outbound);
        if tag != "direct" && tag != "block" {
            self.breakers
                .insert(tag.clone(), Arc::new(CircuitBreaker::new(self.breaker_cfg)));
        }
        if let Some(next_hop) = detour {
            self.detours.insert(tag, next_hop);
        }
    }

    pub fn register_selector(&self, selector: Arc<SelectorOutbound>, detour: Option<String>) {
        let tag = selector.tag().to_owned();
        self.selectors.insert(tag, Arc::clone(&selector));
        let ob: Arc<dyn Outbound> = selector;
        self.register_shared(ob, detour);
    }

    pub fn selectors(&self) -> Vec<(String, Arc<SelectorOutbound>)> {
        self.selectors
            .iter()
            .map(|e| (e.key().clone(), Arc::clone(e.value())))
            .collect()
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(tag).map(|e| Arc::clone(e.value()))
    }

    pub fn breaker(&self, tag: &str) -> Option<Arc<CircuitBreaker>> {
        self.breakers.get(tag).map(|e| Arc::clone(e.value()))
    }

    pub fn resolve_detour_chain(&self, tag: &str) -> Result<Vec<String>> {
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut current = tag.to_owned();
        while visited.insert(current.clone()) {
            if !self.outbounds.contains_key(&current) {
                return Err(ZurvanError::Other(format!(
                    "unknown outbound tag '{current}' in detour chain"
                )));
            }
            chain.push(current.clone());
            if let Some(next) = self.detours.get(&current) {
                current.clone_from(next.value());
            } else {
                return Ok(chain);
            }
        }
        Err(ZurvanError::Other(format!(
            "detour cycle detected involving outbound '{current}'"
        )))
    }

    pub async fn dial_tcp_checked(
        &self,
        tag: &str,
        meta: &SessionMeta,
    ) -> Result<Box<dyn ProxyStream>> {
        let ob = self
            .get(tag)
            .ok_or_else(|| ZurvanError::Other(format!("outbound '{tag}' not found")))?;
        let breaker = self.breaker(tag);
        let start = Instant::now();
        if let Some(b) = &breaker
            && !b.allow_request(start)
        {
            return Err(ZurvanError::Other(format!(
                "outbound '{tag}': circuit breaker open"
            )));
        }
        match ob.dial_tcp(meta).await {
            Ok(stream) => {
                if let Some(b) = &breaker {
                    b.record_success(start.elapsed());
                }
                Ok(stream)
            }
            Err(err) => {
                if let Some(b) = &breaker
                    && should_trip_circuit_breaker(&err)
                {
                    b.record_failure(Instant::now());
                }
                Err(err)
            }
        }
    }

    pub async fn dial_tcp_direct(
        &self,
        tag: &str,
        meta: &SessionMeta,
    ) -> Result<Box<dyn ProxyStream>> {
        let ob = self
            .get(tag)
            .ok_or_else(|| ZurvanError::Other(format!("outbound '{tag}' not found")))?;
        let breaker = self.breaker(tag);
        let start = Instant::now();
        match ob.dial_tcp(meta).await {
            Ok(stream) => {
                if let Some(b) = &breaker {
                    b.record_success(start.elapsed());
                }
                Ok(stream)
            }
            Err(err) => {
                if let Some(b) = &breaker
                    && should_trip_circuit_breaker(&err)
                {
                    b.record_failure(Instant::now());
                }
                Err(err)
            }
        }
    }
}

/// Returns `true` only when an outbound dial error indicates the upstream proxy
/// itself is unhealthy — never for unsupported UDP, client cancellations, or
/// destination-side SOCKS5 CONNECT replies (host/network unreachable, refused, etc.).
pub fn should_trip_circuit_breaker(err: &ZurvanError) -> bool {
    match err {
        ZurvanError::Cancelled | ZurvanError::Closed(_) => false,
        ZurvanError::Protocol(msg) => {
            if msg.contains("UDP ASSOCIATE rejected") {
                return false;
            }
            for code in ["0x02", "0x03", "0x04", "0x05", "0x06", "0x07", "0x08"] {
                if msg.contains("SOCKS5 CONNECT failed with reply code ") && msg.contains(code) {
                    return false;
                }
            }
            true
        }
        _ => true,
    }
}

pub struct DetourDialer {
    detour: Arc<dyn Outbound>,
}

impl std::fmt::Debug for DetourDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetourDialer")
            .field("detour_tag", &self.detour.tag())
            .finish()
    }
}

impl DetourDialer {
    pub fn new(detour: Arc<dyn Outbound>) -> Self {
        Self { detour }
    }
}

impl Dialer for DetourDialer {
    fn dial_tcp<'a>(
        &'a self,
        target: &'a Address,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Tcp,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                target.clone(),
                "detour",
            );
            self.detour.dial_tcp(&meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a Address,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Udp,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                target.clone(),
                "detour",
            );
            self.detour.dial_udp(&meta).await
        })
    }
}

pub struct SelectorOutbound {
    tag: String,
    members: Vec<String>,
    selected: ArcSwap<String>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for SelectorOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectorOutbound")
            .field("tag", &self.tag)
            .field("selected", &self.current())
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl SelectorOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        default_member: impl Into<String>,
        manager: Arc<OutboundManager>,
    ) -> Result<Self> {
        let default = default_member.into();
        if !members.contains(&default) {
            return Err(ZurvanError::Other(format!(
                "selector default '{default}' is not in members"
            )));
        }
        Ok(Self {
            tag: tag.into(),
            members,
            selected: ArcSwap::from_pointee(default),
            manager,
        })
    }

    pub fn current(&self) -> String {
        self.selected.load().as_ref().clone()
    }

    pub fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m == member) {
            return Err(ZurvanError::Other(format!(
                "member '{member}' is not in selector '{}'",
                self.tag
            )));
        }
        self.selected.store(Arc::new(member.to_owned()));
        Ok(())
    }
}

impl Outbound for SelectorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let target_tag = self.current();
            self.manager.dial_tcp_checked(&target_tag, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let target_tag = self.current();
            let ob = self
                .manager
                .get(&target_tag)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{target_tag}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

pub struct FallbackOutbound {
    tag: String,
    members: Vec<String>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for FallbackOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackOutbound")
            .field("tag", &self.tag)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl FallbackOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        manager: Arc<OutboundManager>,
    ) -> Self {
        Self {
            tag: tag.into(),
            members,
            manager,
        }
    }

    pub fn pick_member(&self, now: Instant) -> Option<&str> {
        for member in &self.members {
            let allowed = self
                .manager
                .breaker(member)
                .is_none_or(|b| b.allow_request(now));
            if allowed {
                return Some(member.as_str());
            }
        }
        self.members.first().map(String::as_str)
    }
}

impl Outbound for FallbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let mut last_err = None;
            for member in &self.members {
                match self.manager.dial_tcp_checked(member, meta).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                ZurvanError::Other(format!(
                    "outbound '{}': all fallback members failed",
                    self.tag
                ))
            }))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self.pick_member(Instant::now()).ok_or_else(|| {
                ZurvanError::Other(format!("outbound '{}': empty fallback group", self.tag))
            })?;
            let ob = self
                .manager
                .get(member)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{member}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

pub struct UrlTestOutbound {
    tag: String,
    members: Vec<String>,
    tolerance_us: u64,
    active: ArcSwap<String>,
    latencies: Mutex<HashMap<String, Option<u64>>>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for UrlTestOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlTestOutbound")
            .field("tag", &self.tag)
            .field("active", &self.active())
            .finish_non_exhaustive()
    }
}

impl UrlTestOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        tolerance: Duration,
        manager: Arc<OutboundManager>,
    ) -> Result<Self> {
        let first = members
            .first()
            .cloned()
            .ok_or_else(|| ZurvanError::Other("urltest group cannot be empty".into()))?;
        Ok(Self {
            tag: tag.into(),
            members,
            tolerance_us: u64::try_from(tolerance.as_micros()).unwrap_or(50_000),
            active: ArcSwap::from_pointee(first),
            latencies: Mutex::new(HashMap::new()),
            manager,
        })
    }

    pub fn active(&self) -> String {
        self.active.load().as_ref().clone()
    }

    pub fn record_probe(&self, member: &str, rtt: Option<Duration>) {
        if let Some(breaker) = self.manager.breaker(member) {
            match rtt {
                Some(d) => breaker.record_success(d),
                None => breaker.record_failure(Instant::now()),
            }
        }
        let Ok(mut map) = self.latencies.lock() else {
            return;
        };
        map.insert(
            member.to_owned(),
            rtt.map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX)),
        );

        let best = self
            .members
            .iter()
            .filter_map(|m| map.get(m).and_then(|v| v.map(|lat| (m, lat))))
            .min_by_key(|(_, lat)| *lat);

        if let Some((best_tag, best_lat)) = best {
            let current = self.active();
            let current_lat = map.get(&current).copied().flatten();
            let should_switch = match current_lat {
                None => true,
                Some(cur_lat) => best_lat.saturating_add(self.tolerance_us) < cur_lat,
            };
            if should_switch {
                self.active.store(Arc::new(best_tag.clone()));
            }
        }
    }
}

impl Outbound for UrlTestOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let target = self.active();
            self.manager.dial_tcp_checked(&target, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let target = self.active();
            let ob = self
                .manager
                .get(&target)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{target}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    RoundRobin,
    LeastLatency,
    ConsistentHash,
}

pub struct LoadBalanceOutbound {
    tag: String,
    members: Vec<String>,
    strategy: LoadBalanceStrategy,
    rr_counter: AtomicUsize,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for LoadBalanceOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadBalanceOutbound")
            .field("tag", &self.tag)
            .field("strategy", &self.strategy)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl LoadBalanceOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        strategy: LoadBalanceStrategy,
        manager: Arc<OutboundManager>,
    ) -> Self {
        Self {
            tag: tag.into(),
            members,
            strategy,
            rr_counter: AtomicUsize::new(0),
            manager,
        }
    }

    pub fn pick_member(&self, dest: &Address, now: Instant) -> Option<&str> {
        let healthy: Vec<&String> = self
            .members
            .iter()
            .filter(|m| self.manager.breaker(m).is_none_or(|b| b.allow_request(now)))
            .collect();
        let pool: Vec<&String> = if healthy.is_empty() {
            self.members.iter().collect()
        } else {
            healthy
        };
        if pool.is_empty() {
            return None;
        }
        match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % pool.len();
                Some(pool[idx].as_str())
            }
            LoadBalanceStrategy::LeastLatency => pool
                .iter()
                .min_by_key(|m| {
                    self.manager
                        .breaker(m)
                        .and_then(|b| b.ewma_latency_us())
                        .unwrap_or(u64::MAX)
                })
                .map(|m| m.as_str()),
            LoadBalanceStrategy::ConsistentHash => {
                let key = dest.to_string();
                let hash = blake3::hash(key.as_bytes());
                let bytes = hash.as_bytes();
                let h = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let idx = (h as usize) % pool.len();
                Some(pool[idx].as_str())
            }
        }
    }
}

impl Outbound for LoadBalanceOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self
                .pick_member(&meta.destination, Instant::now())
                .ok_or_else(|| {
                    ZurvanError::Other(format!("outbound '{}': empty load-balance group", self.tag))
                })?;
            self.manager.dial_tcp_checked(member, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self
                .pick_member(&meta.destination, Instant::now())
                .ok_or_else(|| {
                    ZurvanError::Other(format!("outbound '{}': empty load-balance group", self.tag))
                })?;
            let ob = self
                .manager
                .get(member)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{member}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

#[derive(Debug, Default)]
pub struct GenerationCounter(AtomicU64);

impl GenerationCounter {
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

pub struct MuxOutbound {
    tag: String,
    inner: Arc<dyn Outbound>,
    config: zurvan_transport::MuxConfig,
    cancel: tokio_util::sync::CancellationToken,
    session: tokio::sync::Mutex<Option<Arc<zurvan_transport::MuxSession>>>,
}

impl std::fmt::Debug for MuxOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxOutbound")
            .field("tag", &self.tag)
            .field("inner", &self.inner.tag())
            .field("stream_channel_depth", &self.config.stream_channel_depth)
            .finish_non_exhaustive()
    }
}

impl MuxOutbound {
    pub fn new(
        tag: impl Into<String>,
        inner: Arc<dyn Outbound>,
        config: zurvan_transport::MuxConfig,
    ) -> Self {
        Self {
            tag: tag.into(),
            inner,
            config,
            cancel: tokio_util::sync::CancellationToken::new(),
            session: tokio::sync::Mutex::new(None),
        }
    }

    async fn get_or_open_session(
        &self,
        meta: &SessionMeta,
    ) -> Result<Arc<zurvan_transport::MuxSession>> {
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let raw = self.inner.dial_tcp(meta).await?;
        let sess = zurvan_transport::MuxSession::new(raw, true, self.config, &self.cancel);
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }
}

impl Outbound for MuxOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let sess = self.get_or_open_session(meta).await?;
            if let Ok(stream) = sess.open_stream().await {
                Ok(Box::new(stream) as Box<dyn ProxyStream>)
            } else {
                {
                    let mut guard = self.session.lock().await;
                    *guard = None;
                }
                let fresh = self.get_or_open_session(meta).await?;
                let stream = fresh.open_stream().await?;
                Ok(Box::new(stream) as Box<dyn ProxyStream>)
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        self.inner.dial_udp(meta)
    }
}

pub struct NoResponseFallbackOutbound {
    tag: String,
    primary: Arc<dyn Outbound>,
    fallback_tag: String,
    manager: Arc<OutboundManager>,
    wait: Duration,
    max_buffer_size: usize,
}

impl std::fmt::Debug for NoResponseFallbackOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoResponseFallbackOutbound")
            .field("tag", &self.tag)
            .field("fallback_tag", &self.fallback_tag)
            .field("wait", &self.wait)
            .field("max_buffer_size", &self.max_buffer_size)
            .finish_non_exhaustive()
    }
}

impl NoResponseFallbackOutbound {
    pub fn new(
        tag: String,
        primary: Arc<dyn Outbound>,
        fallback_tag: String,
        manager: Arc<OutboundManager>,
        wait: Duration,
        max_buffer_size: usize,
    ) -> Self {
        Self {
            tag,
            primary,
            fallback_tag,
            manager,
            wait,
            max_buffer_size,
        }
    }
}

type FallbackDialFut =
    Pin<Box<dyn std::future::Future<Output = std::io::Result<Box<dyn ProxyStream>>> + Send>>;

enum FallbackStreamState {
    Probing {
        primary: Box<dyn ProxyStream>,
        deadline: Pin<Box<tokio::time::Sleep>>,
        write_buf: Vec<u8>,
    },
    Switching {
        fut: FallbackDialFut,
    },
    PrimaryConfirmed {
        primary: Box<dyn ProxyStream>,
    },
    FallbackActive {
        fallback: Box<dyn ProxyStream>,
    },
    Poisoned,
}

pub struct NoResponseFallbackStream {
    state: FallbackStreamState,
    fallback_tag: String,
    manager: Arc<OutboundManager>,
    meta: SessionMeta,
    max_buffer_size: usize,
}

impl std::fmt::Debug for NoResponseFallbackStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoResponseFallbackStream")
            .field("fallback_tag", &self.fallback_tag)
            .field("max_buffer_size", &self.max_buffer_size)
            .finish_non_exhaustive()
    }
}

impl NoResponseFallbackStream {
    fn start_switch(&mut self, replay: Vec<u8>) {
        let manager = Arc::clone(&self.manager);
        let tag = self.fallback_tag.clone();
        let meta = self.meta.clone();
        let fut: FallbackDialFut = Box::pin(async move {
            let mut stream = manager
                .dial_tcp_direct(&tag, &meta)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if !replay.is_empty() {
                use tokio::io::AsyncWriteExt as _;
                stream.write_all(&replay).await?;
                stream.flush().await?;
            }
            Ok(stream)
        });
        self.state = FallbackStreamState::Switching { fut };
    }
}

impl tokio::io::AsyncRead for NoResponseFallbackStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match &mut self.state {
                FallbackStreamState::PrimaryConfirmed { primary } => {
                    return Pin::new(primary.as_mut()).poll_read(cx, buf);
                }
                FallbackStreamState::FallbackActive { fallback } => {
                    return Pin::new(fallback.as_mut()).poll_read(cx, buf);
                }
                FallbackStreamState::Switching { fut } => match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(Ok(fallback)) => {
                        self.state = FallbackStreamState::FallbackActive { fallback };
                    }
                    std::task::Poll::Ready(Err(err)) => {
                        self.state = FallbackStreamState::Poisoned;
                        return std::task::Poll::Ready(Err(err));
                    }
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                },
                FallbackStreamState::Probing {
                    primary,
                    deadline,
                    write_buf: _,
                } => {
                    let before = buf.filled().len();
                    match Pin::new(primary.as_mut()).poll_read(cx, buf) {
                        std::task::Poll::Ready(Ok(())) if buf.filled().len() > before => {
                            let prev =
                                std::mem::replace(&mut self.state, FallbackStreamState::Poisoned);
                            if let FallbackStreamState::Probing { primary, .. } = prev {
                                self.state = FallbackStreamState::PrimaryConfirmed { primary };
                            }
                            return std::task::Poll::Ready(Ok(()));
                        }
                        std::task::Poll::Ready(Ok(()) | Err(_)) => {
                            let prev =
                                std::mem::replace(&mut self.state, FallbackStreamState::Poisoned);
                            let replay = match prev {
                                FallbackStreamState::Probing { write_buf, .. } => write_buf,
                                _ => Vec::new(),
                            };
                            self.start_switch(replay);
                        }
                        std::task::Poll::Pending => {
                            if deadline.as_mut().poll(cx).is_ready() {
                                let prev = std::mem::replace(
                                    &mut self.state,
                                    FallbackStreamState::Poisoned,
                                );
                                let replay = match prev {
                                    FallbackStreamState::Probing { write_buf, .. } => write_buf,
                                    _ => Vec::new(),
                                };
                                self.start_switch(replay);
                            } else {
                                return std::task::Poll::Pending;
                            }
                        }
                    }
                }
                FallbackStreamState::Poisoned => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "no-response fallback stream closed",
                    )));
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for NoResponseFallbackStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let max_buf = self.max_buffer_size;
        loop {
            match &mut self.state {
                FallbackStreamState::PrimaryConfirmed { primary } => {
                    return Pin::new(primary.as_mut()).poll_write(cx, buf);
                }
                FallbackStreamState::FallbackActive { fallback } => {
                    return Pin::new(fallback.as_mut()).poll_write(cx, buf);
                }
                FallbackStreamState::Switching { fut } => match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(Ok(fallback)) => {
                        self.state = FallbackStreamState::FallbackActive { fallback };
                    }
                    std::task::Poll::Ready(Err(err)) => {
                        self.state = FallbackStreamState::Poisoned;
                        return std::task::Poll::Ready(Err(err));
                    }
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                },
                FallbackStreamState::Probing {
                    primary, write_buf, ..
                } => match Pin::new(primary.as_mut()).poll_write(cx, buf) {
                    std::task::Poll::Ready(Ok(n)) => {
                        if write_buf.len().saturating_add(n) <= max_buf {
                            write_buf.extend_from_slice(&buf[..n]);
                        } else {
                            let prev =
                                std::mem::replace(&mut self.state, FallbackStreamState::Poisoned);
                            if let FallbackStreamState::Probing { primary, .. } = prev {
                                self.state = FallbackStreamState::PrimaryConfirmed { primary };
                            }
                        }
                        return std::task::Poll::Ready(Ok(n));
                    }
                    std::task::Poll::Ready(Err(_)) => {
                        let prev =
                            std::mem::replace(&mut self.state, FallbackStreamState::Poisoned);
                        let mut replay = match prev {
                            FallbackStreamState::Probing { write_buf, .. } => write_buf,
                            _ => Vec::new(),
                        };
                        if replay.len().saturating_add(buf.len()) <= max_buf {
                            replay.extend_from_slice(buf);
                            self.start_switch(replay);
                            return std::task::Poll::Ready(Ok(buf.len()));
                        }
                        self.start_switch(replay);
                    }
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                },
                FallbackStreamState::Poisoned => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "no-response fallback stream closed",
                    )));
                }
            }
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.state {
            FallbackStreamState::PrimaryConfirmed { primary }
            | FallbackStreamState::Probing { primary, .. } => {
                Pin::new(primary.as_mut()).poll_flush(cx)
            }
            FallbackStreamState::FallbackActive { fallback } => {
                Pin::new(fallback.as_mut()).poll_flush(cx)
            }
            FallbackStreamState::Switching { fut } => match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(Ok(fallback)) => {
                    self.state = FallbackStreamState::FallbackActive { fallback };
                    std::task::Poll::Ready(Ok(()))
                }
                std::task::Poll::Ready(Err(err)) => {
                    self.state = FallbackStreamState::Poisoned;
                    std::task::Poll::Ready(Err(err))
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
            FallbackStreamState::Poisoned => std::task::Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.state {
            FallbackStreamState::PrimaryConfirmed { primary }
            | FallbackStreamState::Probing { primary, .. } => {
                Pin::new(primary.as_mut()).poll_shutdown(cx)
            }
            FallbackStreamState::FallbackActive { fallback } => {
                Pin::new(fallback.as_mut()).poll_shutdown(cx)
            }
            FallbackStreamState::Switching { .. } | FallbackStreamState::Poisoned => {
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

impl ProxyStream for NoResponseFallbackStream {}

impl Outbound for NoResponseFallbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            match tokio::time::timeout(self.wait, self.primary.dial_tcp(meta)).await {
                Ok(Ok(primary)) => Ok(Box::new(NoResponseFallbackStream {
                    state: FallbackStreamState::Probing {
                        primary,
                        deadline: Box::pin(tokio::time::sleep(self.wait)),
                        write_buf: Vec::new(),
                    },
                    fallback_tag: self.fallback_tag.clone(),
                    manager: Arc::clone(&self.manager),
                    meta: meta.clone(),
                    max_buffer_size: self.max_buffer_size,
                }) as Box<dyn ProxyStream>),
                _ => self.manager.dial_tcp_direct(&self.fallback_tag, meta).await,
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(Ok(conn)) = tokio::time::timeout(self.wait, self.primary.dial_udp(meta)).await
            {
                Ok(conn)
            } else {
                let fb = self.manager.get(&self.fallback_tag).ok_or_else(|| {
                    ZurvanError::Other(format!(
                        "fallback outbound '{}' not found",
                        self.fallback_tag
                    ))
                })?;
                fb.dial_udp(meta).await
            }
        })
    }
}

pub struct FinalmaskOutbound {
    tag: String,
    inner: Arc<dyn Outbound>,
    tcp_steps: Vec<zurvan_transport::TcpFinalmaskStep>,
}

impl std::fmt::Debug for FinalmaskOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinalmaskOutbound")
            .field("tag", &self.tag)
            .field("tcp_steps", &self.tcp_steps.len())
            .finish_non_exhaustive()
    }
}

impl FinalmaskOutbound {
    pub fn new(
        tag: String,
        inner: Arc<dyn Outbound>,
        tcp_steps: Vec<zurvan_transport::TcpFinalmaskStep>,
    ) -> Self {
        Self {
            tag,
            inner,
            tcp_steps,
        }
    }
}

impl Outbound for FinalmaskOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let stream = self.inner.dial_tcp(meta).await?;
            Ok(zurvan_transport::wrap_tcp_finalmask(
                stream,
                &self.tcp_steps,
            ))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        self.inner.dial_udp(meta)
    }
}

#[cfg(test)]
mod circuit_breaker_filter_tests {
    use super::*;

    #[test]
    fn udp_associate_and_destination_socks_errors_do_not_trip_breaker() {
        assert!(!should_trip_circuit_breaker(&ZurvanError::Protocol(
            "SOCKS5 UDP ASSOCIATE rejected (REP=0x07)".into()
        )));
        assert!(!should_trip_circuit_breaker(&ZurvanError::Protocol(
            "SOCKS5 CONNECT failed with reply code 0x04".into()
        )));
        assert!(!should_trip_circuit_breaker(&ZurvanError::Protocol(
            "SOCKS5 CONNECT failed with reply code 0x05".into()
        )));
        assert!(should_trip_circuit_breaker(&ZurvanError::Protocol(
            "SOCKS5 CONNECT failed with reply code 0x01".into()
        )));
        assert!(should_trip_circuit_breaker(&ZurvanError::Other(
            "upstream proxy connection refused".into()
        )));
    }
}
