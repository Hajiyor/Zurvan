use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalancerStrategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

#[derive(Debug, Clone)]
pub struct LeastLoadConfig {
    pub costs: HashMap<String, f64>,
    pub expected: usize,
    pub max_rtt: Duration,
    pub tolerance: f64,
}

impl Default for LeastLoadConfig {
    fn default() -> Self {
        Self {
            costs: HashMap::new(),
            expected: 2,
            max_rtt: Duration::from_secs(2),
            tolerance: 0.01,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeHealth {
    pub tag: String,
    pub alive: bool,
    pub rtt: Duration,
    pub error_rate: f64,
}

#[derive(Debug)]
pub struct BalancerGroup {
    pub tag: String,
    pub strategy: BalancerStrategy,
    pub fallback_tag: Option<String>,
    pub least_load: LeastLoadConfig,
    rr_cursor: AtomicUsize,
}

impl BalancerGroup {
    pub fn new(
        tag: impl Into<String>,
        strategy: BalancerStrategy,
        fallback_tag: Option<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            strategy,
            fallback_tag,
            least_load: LeastLoadConfig::default(),
            rr_cursor: AtomicUsize::new(0),
        }
    }

    pub fn select(&self, candidates: &[NodeHealth]) -> Option<String> {
        let alive: Vec<&NodeHealth> = candidates.iter().filter(|n| n.alive).collect();
        if alive.is_empty() {
            return self.fallback_tag.clone();
        }
        match self.strategy {
            BalancerStrategy::RoundRobin => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % alive.len();
                Some(alive[idx].tag.clone())
            }
            BalancerStrategy::Random => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos() as usize);
                let step = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                let idx = (nanos.wrapping_mul(31).wrapping_add(step)) % alive.len();
                Some(alive[idx].tag.clone())
            }
            BalancerStrategy::LeastPing => {
                alive.iter().min_by_key(|n| n.rtt).map(|n| n.tag.clone())
            }
            BalancerStrategy::LeastLoad => {
                let mut scored: Vec<(&NodeHealth, f64)> = alive
                    .iter()
                    .filter(|n| {
                        n.rtt <= self.least_load.max_rtt
                            && n.error_rate <= self.least_load.tolerance
                    })
                    .map(|&n| {
                        let weight = self.least_load.costs.get(&n.tag).copied().unwrap_or(1.0);
                        let score = (n.rtt.as_secs_f64() * 1000.0 + 1.0) * weight;
                        (n, score)
                    })
                    .collect();
                if scored.is_empty() {
                    return alive
                        .iter()
                        .min_by_key(|n| n.rtt)
                        .map(|n| n.tag.clone())
                        .or_else(|| self.fallback_tag.clone());
                }
                scored.sort_by(|a, b| a.1.total_cmp(&b.1));
                let pool_len = self.least_load.expected.max(1).min(scored.len());
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool_len;
                Some(scored[idx].0.tag.clone())
            }
        }
    }
}
