use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::outbound::{OutboundManager, UrlTestOutbound};
use crate::ping::{DEFAULT_PING_URL, real_delay_ping};

#[derive(Debug, Clone)]
pub struct ObservatoryGroupSpec {
    pub tag: String,
    pub members: Vec<String>,
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub group: Arc<UrlTestOutbound>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservatoryNodeStatus {
    pub tag: String,
    pub alive: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Observatory {
    manager: Arc<OutboundManager>,
    groups: Vec<ObservatoryGroupSpec>,
    statuses: Arc<DashMap<String, ObservatoryNodeStatus>>,
}

impl Observatory {
    pub fn new(manager: Arc<OutboundManager>, groups: Vec<ObservatoryGroupSpec>) -> Self {
        Self::with_statuses(manager, groups, Arc::new(DashMap::new()))
    }

    pub fn with_statuses(
        manager: Arc<OutboundManager>,
        groups: Vec<ObservatoryGroupSpec>,
        statuses: Arc<DashMap<String, ObservatoryNodeStatus>>,
    ) -> Self {
        Self {
            manager,
            groups,
            statuses,
        }
    }

    pub fn statuses(&self) -> Arc<DashMap<String, ObservatoryNodeStatus>> {
        Arc::clone(&self.statuses)
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn snapshot(&self) -> BTreeMap<String, ObservatoryNodeStatus> {
        self.statuses
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    async fn probe_group(&self, spec: &ObservatoryGroupSpec, sem: &Arc<Semaphore>) {
        let mut join_set = tokio::task::JoinSet::new();
        for member in &spec.members {
            let Some(ob) = self.manager.get(member) else {
                continue;
            };
            let member_tag = member.clone();
            let url = if spec.url.is_empty() {
                DEFAULT_PING_URL.to_owned()
            } else {
                spec.url.clone()
            };
            let timeout = spec.timeout;
            let permit_sem = Arc::clone(sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                let res = real_delay_ping(ob.as_ref(), &url, timeout).await;
                (member_tag, res)
            });
        }

        while let Some(Ok((member_tag, res))) = join_set.join_next().await {
            let rtt_dur = res.rtt_ms.map(Duration::from_millis);
            spec.group.record_probe(&member_tag, rtt_dur);
            if let Some(breaker) = self.manager.breaker(&member_tag) {
                if let Some(d) = rtt_dur {
                    breaker.record_success(d);
                } else {
                    breaker.record_failure(Instant::now());
                }
            }
            self.statuses.insert(
                member_tag.clone(),
                ObservatoryNodeStatus {
                    tag: member_tag,
                    alive: res.rtt_ms.is_some(),
                    rtt_ms: res.rtt_ms,
                    error: res.error,
                },
            );
        }
        debug!(
            group = %spec.tag,
            active = %spec.group.active(),
            "observatory updated urltest group"
        );
    }

    pub async fn probe_once(&self) {
        let sem = Arc::new(Semaphore::new(8));
        for spec in &self.groups {
            self.probe_group(spec, &sem).await;
        }
    }

    pub fn spawn(self: Arc<Self>, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        if self.groups.is_empty() {
            return tokio::spawn(async {});
        }
        let min_interval = self
            .groups
            .iter()
            .map(|g| g.interval)
            .min()
            .unwrap_or(Duration::from_secs(180))
            .max(Duration::from_secs(1));
        info!(
            groups = self.groups.len(),
            interval_secs = min_interval.as_secs(),
            "observatory background probing started"
        );
        tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(8));
            let mut last_probed: Vec<Option<Instant>> = vec![None; self.groups.len()];
            let mut ticker = tokio::time::interval(min_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let now = Instant::now();
                        for (idx, spec) in self.groups.iter().enumerate() {
                            let required = spec.interval.max(Duration::from_secs(1));
                            let due = last_probed[idx]
                                .is_none_or(|last| now.saturating_duration_since(last) >= required);
                            if due {
                                self.probe_group(spec, &sem).await;
                                last_probed[idx] = Some(Instant::now());
                            }
                        }
                    }
                }
            }
        })
    }
}
