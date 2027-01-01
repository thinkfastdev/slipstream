use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub domain: String,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct EngineMetrics {
    pub passthrough_count: AtomicU64,
    pub bypassed_count: AtomicU64,
    pub quic_dropped_count: AtomicU64,
    pub auto_learned_count: AtomicU64,
    pub dns_doh_count: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub transparent_retries: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub enabled: bool,
    pub passthrough_count: u64,
    pub bypassed_count: u64,
    pub quic_dropped_count: u64,
    pub auto_learned_count: u64,
    pub learned_domains_total: usize,
    pub dns_doh_count: u64,
    pub dns_cache_hits: u64,
    pub transparent_retries: u64,
    pub active_flows: usize,
}

impl EngineMetrics {
    pub fn snapshot(
        &self,
        enabled: bool,
        learned_domains_total: usize,
        active_flows: usize,
    ) -> MetricsSnapshot {
        MetricsSnapshot {
            enabled,
            passthrough_count: self.passthrough_count.load(Ordering::Relaxed),
            bypassed_count: self.bypassed_count.load(Ordering::Relaxed),
            quic_dropped_count: self.quic_dropped_count.load(Ordering::Relaxed),
            auto_learned_count: self.auto_learned_count.load(Ordering::Relaxed),
            learned_domains_total,
            dns_doh_count: self.dns_doh_count.load(Ordering::Relaxed),
            dns_cache_hits: self.dns_cache_hits.load(Ordering::Relaxed),
            transparent_retries: self.transparent_retries.load(Ordering::Relaxed),
            active_flows,
        }
    }
}
