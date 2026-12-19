use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zurvan_common::{ConnectionTracker, Outbound, Result, SessionId, ZurvanError};
use zurvan_config::Config;
use zurvan_core::{SelectorOutbound, ZurvanEngine};

use crate::metrics::MetricsRegistry;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicUser {
    pub id: String,
    pub inbound_tag: String,
    pub credential: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficStat {
    pub name: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthInfo {
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub dynamic_users: usize,
    pub generation: u64,
    #[serde(default)]
    pub online_users: std::collections::BTreeMap<String, usize>,
}

#[derive(Debug, Default)]
struct AtomicPair {
    up: AtomicU64,
    down: AtomicU64,
}

impl AtomicPair {
    fn add(&self, up: u64, down: u64) {
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
    }

    fn read(&self, reset: bool) -> (u64, u64) {
        if reset {
            (
                self.up.swap(0, Ordering::AcqRel),
                self.down.swap(0, Ordering::AcqRel),
            )
        } else {
            (
                self.up.load(Ordering::Relaxed),
                self.down.load(Ordering::Relaxed),
            )
        }
    }
}

pub struct ControlPlane {
    started_at: Instant,
    auth_token: Option<String>,
    engine: Option<Arc<ZurvanEngine>>,
    tracker: Arc<ConnectionTracker>,
    metrics: Arc<MetricsRegistry>,
    users: DashMap<String, DynamicUser>,
    user_stats: DashMap<String, AtomicPair>,
    inbound_stats: DashMap<String, AtomicPair>,
    selectors: DashMap<String, Arc<SelectorOutbound>>,
}

impl std::fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlane")
            .field("has_auth_token", &self.auth_token.is_some())
            .field("dynamic_users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl ControlPlane {
    pub fn new(
        tracker: Arc<ConnectionTracker>,
        metrics: Arc<MetricsRegistry>,
        engine: Option<Arc<ZurvanEngine>>,
        auth_token: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            auth_token,
            engine,
            tracker,
            metrics,
            users: DashMap::new(),
            user_stats: DashMap::new(),
            inbound_stats: DashMap::new(),
            selectors: DashMap::new(),
        })
    }

    pub fn authorize(&self, presented: Option<&str>) -> bool {
        let Some(expected) = &self.auth_token else {
            return true;
        };
        let Some(got) = presented else {
            return false;
        };
        if expected.len() != got.len() {
            return false;
        }
        bool::from(expected.as_bytes().ct_eq(got.as_bytes()))
    }

    pub fn register_selector(&self, selector: Arc<SelectorOutbound>) {
        self.selectors.insert(selector.tag().to_owned(), selector);
    }

    pub fn switch_selector(&self, group: &str, target: &str) -> Result<()> {
        let sel = self
            .selectors
            .get(group)
            .ok_or_else(|| ZurvanError::Other(format!("selector '{group}' not found")))?;
        sel.select(target)
    }

    pub fn list_selectors(&self) -> Vec<(String, String)> {
        self.selectors
            .iter()
            .map(|e| (e.key().clone(), e.value().current()))
            .collect()
    }

    pub fn add_user(&self, user: DynamicUser) {
        if let Some(engine) = &self.engine {
            let _ = engine.add_live_user(&user.inbound_tag, &user.id, &user.credential);
        }
        let id = user.id.clone();
        self.users.insert(id.clone(), user);
        self.user_stats.entry(id).or_default();
    }

    pub fn remove_user(&self, id: &str) -> bool {
        let live_removed = self
            .engine
            .as_ref()
            .is_some_and(|engine| engine.remove_live_user(id));
        self.users.remove(id).is_some() || live_removed
    }

    pub fn list_users(&self) -> Vec<DynamicUser> {
        self.users.iter().map(|e| e.value().clone()).collect()
    }

    pub fn record_user_traffic(&self, user_id: &str, bytes_up: u64, bytes_down: u64) {
        self.user_stats
            .entry(user_id.to_owned())
            .or_default()
            .add(bytes_up, bytes_down);
    }

    pub fn record_inbound_traffic(&self, inbound_tag: &str, bytes_up: u64, bytes_down: u64) {
        self.inbound_stats
            .entry(inbound_tag.to_owned())
            .or_default()
            .add(bytes_up, bytes_down);
    }

    pub fn query_user_stats(&self, reset: bool) -> Vec<TrafficStat> {
        let mut merged: std::collections::BTreeMap<String, (u64, u64)> =
            std::collections::BTreeMap::new();
        for e in &self.user_stats {
            let (up, down) = e.value().read(reset);
            merged.insert(e.key().clone(), (up, down));
        }
        if let Some(engine) = &self.engine {
            for (name, up, down) in engine.query_user_stats(reset) {
                let entry = merged.entry(name).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(up);
                entry.1 = entry.1.saturating_add(down);
            }
        }
        merged
            .into_iter()
            .map(|(name, (bytes_up, bytes_down))| TrafficStat {
                name,
                bytes_up,
                bytes_down,
            })
            .collect()
    }

    pub fn query_inbound_stats(&self, reset: bool) -> Vec<TrafficStat> {
        let mut merged: std::collections::BTreeMap<String, (u64, u64)> =
            std::collections::BTreeMap::new();
        for e in &self.inbound_stats {
            let (up, down) = e.value().read(reset);
            merged.insert(e.key().clone(), (up, down));
        }
        if let Some(engine) = &self.engine {
            for (name, up, down) in engine.query_inbound_stats(reset) {
                let entry = merged.entry(name).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(up);
                entry.1 = entry.1.saturating_add(down);
            }
        }
        merged
            .into_iter()
            .map(|(name, (bytes_up, bytes_down))| TrafficStat {
                name,
                bytes_up,
                bytes_down,
            })
            .collect()
    }

    pub async fn trigger_reload(&self, config: Config) -> Result<()> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ZurvanError::Other("no engine attached to control plane".into()))?;
        let _diff = engine.reload(config).await?;
        Ok(())
    }

    pub fn kill_session(&self, session_id: u64) -> bool {
        self.tracker.kill_session(SessionId::from_raw(session_id))
    }

    pub fn engine(&self) -> Option<&Arc<ZurvanEngine>> {
        self.engine.as_ref()
    }

    pub fn tracker(&self) -> &Arc<ConnectionTracker> {
        &self.tracker
    }

    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    pub fn online_users(&self) -> std::collections::BTreeMap<String, usize> {
        let mut counts = std::collections::BTreeMap::new();
        for sess in self.tracker.list_sessions() {
            if let Some(uid) = sess.meta.user_id.as_deref() {
                if !uid.is_empty() {
                    *counts.entry(uid.to_owned()).or_insert(0) += 1;
                }
            }
        }
        counts
    }

    pub fn health(&self) -> HealthInfo {
        let generation = self.engine.as_ref().map_or(0, |e| e.snapshot().generation);
        HealthInfo {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_connections: self.tracker.snapshot().active_connections,
            dynamic_users: self.users.len(),
            generation,
            online_users: self.online_users(),
        }
    }
}
