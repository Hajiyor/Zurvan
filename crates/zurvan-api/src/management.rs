use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zurvan_common::{ConnectionTracker, Result, SessionId, ZurvanError};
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

#[derive(Debug)]
struct TrafficSample {
    sampled_at: Instant,
    bytes_up: u64,
    bytes_down: u64,
    up_rate: u64,
    down_rate: u64,
}

impl Default for TrafficSample {
    fn default() -> Self {
        Self {
            sampled_at: Instant::now(),
            bytes_up: 0,
            bytes_down: 0,
            up_rate: 0,
            down_rate: 0,
        }
    }
}

pub struct ControlPlane {
    started_at: Instant,
    auth_token: RwLock<Option<String>>,
    engine: Option<Arc<ZurvanEngine>>,
    tracker: Arc<ConnectionTracker>,
    metrics: Arc<MetricsRegistry>,
    users: DashMap<String, DynamicUser>,
    user_stats: DashMap<String, AtomicPair>,
    user_stat_offsets: DashMap<String, AtomicPair>,
    inbound_stats: DashMap<String, AtomicPair>,
    inbound_stat_offsets: DashMap<String, AtomicPair>,
    selectors: DashMap<String, Arc<SelectorOutbound>>,
    traffic_sample: Mutex<TrafficSample>,
}

impl std::fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_auth_token = self.auth_token.read().is_ok_and(|t| t.is_some());
        f.debug_struct("ControlPlane")
            .field("has_auth_token", &has_auth_token)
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
        let snap = tracker.snapshot();
        Arc::new(Self {
            started_at: Instant::now(),
            auth_token: RwLock::new(auth_token),
            engine,
            tracker,
            metrics,
            users: DashMap::new(),
            user_stats: DashMap::new(),
            user_stat_offsets: DashMap::new(),
            inbound_stats: DashMap::new(),
            inbound_stat_offsets: DashMap::new(),
            selectors: DashMap::new(),
            traffic_sample: Mutex::new(TrafficSample {
                sampled_at: Instant::now(),
                bytes_up: snap.total_bytes_up,
                bytes_down: snap.total_bytes_down,
                up_rate: 0,
                down_rate: 0,
            }),
        })
    }

    pub fn update_auth_token(&self, token: Option<String>) {
        if let Ok(mut guard) = self.auth_token.write() {
            *guard = token;
        }
    }

    pub fn authorize(&self, presented: Option<&str>) -> bool {
        let Ok(guard) = self.auth_token.read() else {
            return false;
        };
        let Some(expected) = guard.as_deref() else {
            return true;
        };
        let Some(got) = presented else {
            return false;
        };
        let expected_digest = blake3::hash(expected.as_bytes());
        let got_digest = blake3::hash(got.as_bytes());
        bool::from(expected_digest.as_bytes().ct_eq(got_digest.as_bytes()))
    }

    pub fn register_selector(&self, selector: Arc<SelectorOutbound>) {
        self.selectors.insert(
            zurvan_common::Outbound::tag(selector.as_ref()).to_owned(),
            selector,
        );
    }

    pub fn sync_selectors_from_list(&self, selectors: Vec<(String, Arc<SelectorOutbound>)>) {
        let incoming: BTreeSet<String> = selectors.iter().map(|(k, _)| k.clone()).collect();
        self.selectors.retain(|k, _| incoming.contains(k));
        for (tag, sel) in selectors {
            self.selectors.insert(tag, sel);
        }
    }

    pub fn sync_selectors(&self, selectors: Vec<(String, Arc<SelectorOutbound>)>) {
        self.sync_selectors_from_list(selectors);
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

    pub fn add_user(&self, user: DynamicUser) -> Result<()> {
        if let Some(engine) = &self.engine {
            engine.add_live_user(&user.inbound_tag, &user.id, &user.credential)?;
        }
        let id = user.id.clone();
        self.users.insert(id.clone(), user);
        self.user_stats.entry(id).or_default();
        Ok(())
    }

    pub fn remove_user(&self, id: &str) -> bool {
        let live_removed = self
            .engine
            .as_ref()
            .is_some_and(|engine| engine.remove_live_user(id));
        let local_removed = self.users.remove(id).is_some();
        self.user_stats.remove(id);
        self.user_stat_offsets.remove(id);
        local_removed || live_removed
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
        Self::query_stats_internal(
            &self.user_stats,
            &self.user_stat_offsets,
            self.engine.as_ref().map(|e| e.query_user_stats(reset)),
            reset,
            true,
            |_| true,
        )
    }

    pub fn query_user_stats_matching<F>(&self, reset: bool, predicate: F) -> Vec<TrafficStat>
    where
        F: Fn(&str) -> bool,
    {
        Self::query_stats_internal(
            &self.user_stats,
            &self.user_stat_offsets,
            self.engine.as_ref().map(|e| e.query_user_stats(false)),
            reset,
            false,
            predicate,
        )
    }

    pub fn query_inbound_stats(&self, reset: bool) -> Vec<TrafficStat> {
        Self::query_stats_internal(
            &self.inbound_stats,
            &self.inbound_stat_offsets,
            self.engine.as_ref().map(|e| e.query_inbound_stats(reset)),
            reset,
            true,
            |_| true,
        )
    }

    pub fn query_inbound_stats_matching<F>(&self, reset: bool, predicate: F) -> Vec<TrafficStat>
    where
        F: Fn(&str) -> bool,
    {
        Self::query_stats_internal(
            &self.inbound_stats,
            &self.inbound_stat_offsets,
            self.engine.as_ref().map(|e| e.query_inbound_stats(false)),
            reset,
            false,
            predicate,
        )
    }

    pub fn query_single_user_traffic(&self, id: &str, reset_up: bool, reset_down: bool) -> u64 {
        Self::query_single_direction(
            &self.user_stats,
            &self.user_stat_offsets,
            self.engine.as_ref().map(|e| e.query_user_stats(false)),
            id,
            reset_up,
            reset_down,
        )
    }

    pub fn query_single_inbound_traffic(&self, tag: &str, reset_up: bool, reset_down: bool) -> u64 {
        Self::query_single_direction(
            &self.inbound_stats,
            &self.inbound_stat_offsets,
            self.engine.as_ref().map(|e| e.query_inbound_stats(false)),
            tag,
            reset_up,
            reset_down,
        )
    }

    fn query_single_direction(
        local_map: &DashMap<String, AtomicPair>,
        offset_map: &DashMap<String, AtomicPair>,
        engine_stats: Option<Vec<(String, u64, u64)>>,
        target: &str,
        reset_up: bool,
        reset_down: bool,
    ) -> u64 {
        let mut val = 0_u64;
        if let Some(entry) = local_map.get(target) {
            if reset_up {
                val = entry.up.swap(0, Ordering::AcqRel);
            } else if reset_down {
                val = entry.down.swap(0, Ordering::AcqRel);
            }
        }
        if let Some(eng_list) = engine_stats
            && let Some((_, raw_up, raw_down)) = eng_list.into_iter().find(|(n, _, _)| n == target)
        {
            let entry = offset_map.entry(target.to_owned()).or_default();
            if reset_up {
                let cur_off = entry.up.load(Ordering::Relaxed);
                let eff_off = if raw_up < cur_off { 0 } else { cur_off };
                val = val.saturating_add(raw_up.saturating_sub(eff_off));
                entry.up.store(raw_up, Ordering::Relaxed);
            } else if reset_down {
                let cur_off = entry.down.load(Ordering::Relaxed);
                let eff_off = if raw_down < cur_off { 0 } else { cur_off };
                val = val.saturating_add(raw_down.saturating_sub(eff_off));
                entry.down.store(raw_down, Ordering::Relaxed);
            }
        }
        val
    }

    fn query_stats_internal<F>(
        local_map: &DashMap<String, AtomicPair>,
        offset_map: &DashMap<String, AtomicPair>,
        engine_stats: Option<Vec<(String, u64, u64)>>,
        reset: bool,
        engine_was_reset: bool,
        predicate: F,
    ) -> Vec<TrafficStat>
    where
        F: Fn(&str) -> bool,
    {
        let mut merged: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for e in local_map {
            let name = e.key();
            if !predicate(name) {
                continue;
            }
            let (up, down) = e.value().read(reset);
            merged.insert(name.clone(), (up, down));
        }
        if let Some(eng_list) = engine_stats {
            for (name, raw_up, raw_down) in eng_list {
                if !predicate(&name) {
                    continue;
                }
                let (off_up, off_down) = if engine_was_reset && reset {
                    offset_map
                        .remove(&name)
                        .map_or((0, 0), |(_, p)| p.read(false))
                } else {
                    let entry = offset_map.entry(name.clone()).or_default();
                    let (cur_off_up, cur_off_down) = entry.read(false);
                    let eff_off_up = if raw_up < cur_off_up { 0 } else { cur_off_up };
                    let eff_off_down = if raw_down < cur_off_down {
                        0
                    } else {
                        cur_off_down
                    };
                    if reset {
                        entry.up.store(raw_up, Ordering::Relaxed);
                        entry.down.store(raw_down, Ordering::Relaxed);
                    } else if eff_off_up != cur_off_up || eff_off_down != cur_off_down {
                        entry.up.store(eff_off_up, Ordering::Relaxed);
                        entry.down.store(eff_off_down, Ordering::Relaxed);
                    }
                    (eff_off_up, eff_off_down)
                };
                let adj_up = raw_up.saturating_sub(off_up);
                let adj_down = raw_down.saturating_sub(off_down);
                let entry = merged.entry(name).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(adj_up);
                entry.1 = entry.1.saturating_add(adj_down);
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

    pub fn sample_traffic_rate(&self) -> (u64, u64) {
        let snap = self.tracker.snapshot();
        let now = Instant::now();
        let Ok(mut sample) = self.traffic_sample.lock() else {
            return (0, 0);
        };
        let elapsed = now.duration_since(sample.sampled_at).as_secs_f64();
        if elapsed < 0.001 {
            return (sample.up_rate, sample.down_rate);
        }
        let delta_up = snap.total_bytes_up.saturating_sub(sample.bytes_up);
        let delta_down = snap.total_bytes_down.saturating_sub(sample.bytes_down);
        let up_rate = (delta_up as f64 / elapsed).round().max(0.0) as u64;
        let down_rate = (delta_down as f64 / elapsed).round().max(0.0) as u64;
        sample.sampled_at = now;
        sample.bytes_up = snap.total_bytes_up;
        sample.bytes_down = snap.total_bytes_down;
        sample.up_rate = up_rate;
        sample.down_rate = down_rate;
        (up_rate, down_rate)
    }

    pub async fn trigger_reload(&self, config: Config) -> Result<()> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ZurvanError::Other("no engine attached to control plane".into()))?;
        let new_secret = config
            .api
            .as_ref()
            .and_then(|a| a.secret.as_ref().map(|s| s.expose().to_owned()));
        let diff = engine.reload(config).await?;
        self.update_auth_token(new_secret);
        self.sync_selectors_from_list(engine.selectors());
        let generation = engine.snapshot().generation;
        info!(
            generation,
            added = diff.added.len(),
            removed = diff.removed.len(),
            unchanged = diff.unchanged.len(),
            "control plane reloaded engine"
        );
        for entry in &self.users {
            let user = entry.value();
            if let Err(err) = engine.add_live_user(&user.inbound_tag, &user.id, &user.credential) {
                warn!(
                    user_id = %user.id,
                    inbound = %user.inbound_tag,
                    error = %err,
                    "failed to re-apply dynamic user after reload"
                );
            }
        }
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

    pub fn online_users(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for sess in self.tracker.list_sessions() {
            if let Some(uid) = sess.meta.user_id.as_deref()
                && !uid.is_empty()
            {
                *counts.entry(uid.to_owned()).or_insert(0) += 1;
            }
        }
        counts
    }

    pub fn health(&self) -> HealthInfo {
        let snap = self.tracker.snapshot();
        let (generation, listeners_ok) = if let Some(engine) = &self.engine {
            let eng_snap = engine.snapshot();
            let ok = eng_snap.config.inbounds.is_empty() || !eng_snap.listeners.is_empty();
            (eng_snap.generation, ok)
        } else {
            (0, true)
        };
        let status = if listeners_ok && snap.available_global_permits > 0 {
            "ok"
        } else {
            "degraded"
        };
        HealthInfo {
            status,
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_connections: snap.active_connections,
            dynamic_users: self.users.len(),
            generation,
            online_users: self.online_users(),
        }
    }
}
