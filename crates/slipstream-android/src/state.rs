use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use tracing::warn;

use slipstream_core::config::{AppConfig, DesyncStrategy, IspPreset, LearnedRule};
use slipstream_core::dns::DnsResolver;
use slipstream_core::domain::{normalize_raw, DomainManager};
use slipstream_core::state::{EngineMetrics, LiveEvent, MetricsSnapshot};

const MAX_RECENT_EVENTS: usize = 120;
const IP_DOMAIN_TTL: Duration = Duration::from_secs(600);

pub type SocketProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

#[derive(Serialize)]
pub struct AndroidStatusPayload {
    pub version: &'static str,
    pub running: bool,
    pub socks_port: u16,
    pub active_doh: String,
    pub metrics: MetricsSnapshot,
    pub config: AppConfig,
    pub learned: Vec<LearnedRule>,
    pub events: Vec<LiveEvent>,
}

pub struct AndroidSharedState {
    pub config_path: PathBuf,
    pub config: RwLock<AppConfig>,
    pub enabled: AtomicBool,
    pub running: AtomicBool,
    pub shutdown: AtomicBool,
    pub socks_port: AtomicU16,
    pub domains: DomainManager,
    pub ip_to_domain: DashMap<IpAddr, (String, Instant)>,
    pub metrics: EngineMetrics,
    pub active_tcp_flows: AtomicUsize,
    pub recent_events: Mutex<VecDeque<LiveEvent>>,
    pub dns: Arc<DnsResolver>,
}

impl AndroidSharedState {
    pub fn new(data_dir: PathBuf) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&data_dir)?;
        let config_path = data_dir.join("config.toml");
        let rules_path = data_dir.join("rules.json");

        let mut config =
            AppConfig::load_or_create_with_default(&config_path, AppConfig::android_default)?;

        // Migrate v1.2.0 / v1.2.1 configs (config_version < 3) in-place so upgrading APK
        // immediately receives Selective mode + 3-record TlsRecordSplit + google.com.tr whitelist.
        if config.config_version < 3 {
            for dom in slipstream_core::config::default_android_safe_whitelist() {
                if !config.whitelist.iter().any(|d| d.eq_ignore_ascii_case(&dom)) {
                    config.whitelist.push(dom);
                }
            }
            config.bypass_mode = slipstream_core::config::BypassMode::Selective;
            config.default_strategy = DesyncStrategy::TlsRecordSplit;
            config.use_starter_list = true;
            config.block_dot_port_853 = true;
            config.config_version = 3;
            let _ = config.save(&config_path);
        }
        let enabled = config.enabled;
        let domains = DomainManager::new_with_escalation_order(
            &config,
            rules_path,
            &DesyncStrategy::ANDROID_ESCALATION_ORDER,
        );
        let dns = Arc::new(DnsResolver::new(config.active_doh_provider())?);

        Ok(Arc::new(Self {
            config_path,
            config: RwLock::new(config),
            enabled: AtomicBool::new(enabled),
            running: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            socks_port: AtomicU16::new(0),
            domains,
            ip_to_domain: DashMap::with_capacity(1024),
            metrics: EngineMetrics::default(),
            active_tcp_flows: AtomicUsize::new(0),
            recent_events: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            dns,
        }))
    }

    pub fn push_event(&self, kind: &str, domain: &str, detail: impl Into<String>) {
        let mut q = self.recent_events.lock();
        if q.len() >= MAX_RECENT_EVENTS {
            q.pop_front();
        }
        q.push_back(LiveEvent {
            timestamp: Utc::now(),
            kind: kind.to_string(),
            domain: domain.to_string(),
            detail: detail.into(),
        });
    }

    pub fn record_ip_domain(&self, ip: IpAddr, domain: String) {
        if self.ip_to_domain.len() > 4096 {
            let now = Instant::now();
            self.ip_to_domain
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < IP_DOMAIN_TTL);
        }
        self.ip_to_domain.insert(ip, (domain, Instant::now()));
    }

    pub fn lookup_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.ip_to_domain.get(&ip).and_then(|entry| {
            if entry.1.elapsed() < IP_DOMAIN_TTL {
                Some(entry.0.clone())
            } else {
                None
            }
        })
    }

    pub fn save_config(&self) {
        let cfg = self.config.read().clone();
        if let Err(e) = cfg.save(&self.config_path) {
            warn!("Failed to save Android config.toml: {}", e);
        }
    }

    pub fn apply_updated_config(&self, new_cfg: AppConfig) {
        self.enabled.store(new_cfg.enabled, Ordering::Relaxed);
        self.domains.sync_from_config(&new_cfg);
        self.dns.set_provider(new_cfg.active_doh_provider());
        *self.config.write() = new_cfg;
        self.save_config();
    }

    pub fn apply_preset(&self, preset: IspPreset) {
        let mut cfg = self.config.read().clone();
        cfg.apply_android_isp_preset(preset);
        self.apply_updated_config(cfg);
        self.dns.clear_cache();
        self.push_event("system", "ISP Preset", format!("Applied {:?}", preset));
    }

    pub fn add_whitelist(&self, domain: &str) -> bool {
        let dom = normalize_raw(domain);
        if dom.is_empty() {
            return false;
        }
        let mut cfg = self.config.read().clone();
        cfg.manual_bypass.retain(|d| d != &dom);
        if !cfg.whitelist.iter().any(|d| d == &dom) {
            cfg.whitelist.push(dom.clone());
        }
        self.domains.add_to_whitelist(&dom);
        self.apply_updated_config(cfg);
        self.push_event("whitelist", &dom, "Added to whitelist");
        true
    }

    pub fn remove_whitelist(&self, domain: &str) -> bool {
        let dom = normalize_raw(domain);
        if dom.is_empty() {
            return false;
        }
        let mut cfg = self.config.read().clone();
        let before = cfg.whitelist.len();
        cfg.whitelist.retain(|d| d != &dom);
        let removed = cfg.whitelist.len() != before;
        self.apply_updated_config(cfg);
        removed
    }

    pub fn add_bypass(&self, domain: &str, strategy: Option<DesyncStrategy>) -> bool {
        let dom = normalize_raw(domain);
        if dom.is_empty() {
            return false;
        }
        let mut cfg = self.config.read().clone();
        cfg.whitelist.retain(|d| d != &dom);
        let strat = strategy.unwrap_or(cfg.default_strategy);
        self.domains.set_domain_strategy(&dom, strat);
        self.apply_updated_config(cfg);
        self.push_event("bypass", &dom, format!("Manual bypass: {}", strat.label()));
        true
    }

    pub fn on_network_changed(&self) {
        self.dns.clear_cache();
        self.ip_to_domain.clear();
        self.push_event(
            "system",
            "Network",
            "Network changed — cleared DoH & IP-domain cache",
        );
    }

    pub fn status_payload(&self) -> AndroidStatusPayload {
        let metrics = self.metrics.snapshot(
            self.enabled.load(Ordering::Relaxed),
            self.domains.learned_count(),
            self.active_tcp_flows.load(Ordering::Relaxed),
        );
        let config = self.config.read().clone();
        let learned = self.domains.snapshot_learned();
        let events = self.recent_events.lock().iter().rev().cloned().collect();

        AndroidStatusPayload {
            version: env!("CARGO_PKG_VERSION"),
            running: self.running.load(Ordering::Relaxed),
            socks_port: self.socks_port.load(Ordering::Relaxed),
            active_doh: self.dns.active_provider().name,
            metrics,
            config,
            learned,
            events,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_state_persists_presets_whitelist_and_bypass() {
        let dir = std::env::temp_dir().join("slipstream_android_state_test_v2");
        let _ = std::fs::remove_dir_all(&dir);

        let st = AndroidSharedState::new(dir.clone()).expect("init state");
        assert_eq!(
            st.config.read().default_strategy,
            DesyncStrategy::TlsRecordSplit
        );
        assert_eq!(
            st.config.read().bypass_mode,
            slipstream_core::config::BypassMode::Selective
        );
        assert!(st
            .config
            .read()
            .whitelist
            .contains(&"google.com.tr".to_string()));
        assert!(!st.config.read().excluded_apps.is_empty());

        st.apply_preset(IspPreset::Superonline);
        assert_eq!(st.config.read().doh_provider, "adguard");
        assert_eq!(st.config.read().fake_ttl, 4);

        assert!(st.add_whitelist("example-bank.com.tr"));
        assert!(st.remove_whitelist("example-bank.com.tr"));

        assert!(st.add_bypass("discord.com", Some(DesyncStrategy::MultiSplit)));
        let status = st.status_payload();
        assert!(status
            .learned
            .iter()
            .any(|r| r.domain == "discord.com" && r.strategy == DesyncStrategy::MultiSplit));

        let json = serde_json::to_string(&status).expect("serialize status");
        assert!(json.contains("\"socks_port\""));
        assert!(json.contains("\"active_doh\""));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
