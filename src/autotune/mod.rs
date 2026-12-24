use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::Serialize;

use crate::config::{all_doh_providers, DesyncStrategy};
use crate::engine::SharedState;

#[derive(Debug, Clone, Serialize)]
pub struct DohProbeResult {
    pub name: String,
    pub label: String,
    pub success: bool,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StrategyProbeResult {
    pub strategy: DesyncStrategy,
    pub label: String,
    pub ttl_used: Option<u8>,
    pub success: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoTuneReport {
    pub test_domain: String,
    pub selected_doh: Option<String>,
    pub selected_strategy: Option<DesyncStrategy>,
    pub selected_ttl: Option<u8>,
    pub normal_site_ok: bool,
    pub normal_site_ms: Option<u64>,
    pub doh_probes: Vec<DohProbeResult>,
    pub probes: Vec<StrategyProbeResult>,
}

/// Universal ISP Auto-Tune:
/// 1. Probes all DoH providers (Cloudflare, Quad9, AdGuard, Google) and selects the fastest reachable one.
/// 2. Verifies a normal untouched site (`www.google.com`) stays fast and healthy.
/// 3. Tests desync strategies from safest to most aggressive (including a TTL sweep 3..=6 for
///    stubborn ISPs like Superonline) and saves the cleanest working configuration.
pub async fn run_auto_tune(state: Arc<SharedState>, test_domain: Option<String>) -> AutoTuneReport {
    let target_domain = test_domain
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "discord.com".to_string())
        .trim()
        .to_ascii_lowercase();

    // Flush stale OS DNS cache before probing so poisoned ISP records don't skew tests.
    crate::system::flush_windows_dns_cache();

    // 1. Find fastest working DoH provider on this ISP.
    let mut doh_probes = Vec::new();
    let mut best_doh: Option<(String, u64)> = None;
    for prov in all_doh_providers() {
        match state.dns.probe_provider(&prov).await {
            Some(ms) => {
                if best_doh.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                    best_doh = Some((prov.name.clone(), ms));
                }
                doh_probes.push(DohProbeResult {
                    name: prov.name,
                    label: prov.label,
                    success: true,
                    latency_ms: Some(ms),
                });
            }
            None => {
                doh_probes.push(DohProbeResult {
                    name: prov.name,
                    label: prov.label,
                    success: false,
                    latency_ms: None,
                });
            }
        }
    }

    let selected_doh = best_doh.map(|(n, _)| n);
    if let Some(ref doh_name) = selected_doh {
        let mut cfg = state.config.read().clone();
        cfg.doh_provider = doh_name.clone();
        state.apply_updated_config(cfg);
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .expect("reqwest client build");

    // 2. Verify normal untouched site works cleanly.
    let normal_start = Instant::now();
    let (normal_site_ok, normal_site_ms) = match client.head("https://www.google.com/").send().await {
        Ok(_) => (true, Some(normal_start.elapsed().as_millis() as u64)),
        Err(_) => (false, None),
    };

    // 3. Test strategies in order of safety (with TTL sweep for FakeTtlSplit).
    let original_default = state.config.read().default_strategy;
    let original_ttl = state.config.read().fake_ttl;
    let mut probes = Vec::new();
    let mut selected: Option<DesyncStrategy> = None;
    let mut selected_ttl: Option<u8> = None;

    for strat in DesyncStrategy::ESCALATION_ORDER {
        let uses_ttl = matches!(
            strat,
            DesyncStrategy::FakeTtlDisorder | DesyncStrategy::FakeTtlSplit
        );
        let ttl_candidates: &[u8] = if uses_ttl {
            &[4, 5, 3, 6]
        } else {
            &[original_ttl]
        };

        for &ttl in ttl_candidates {
            if uses_ttl {
                state.config.write().fake_ttl = ttl;
            }
            state.domains.set_domain_strategy(&target_domain, strat);

            let probe_client = Client::builder()
                .timeout(Duration::from_secs(4))
                .pool_max_idle_per_host(0)
                .build()
                .unwrap_or_else(|_| client.clone());

            let url = format!("https://{}/", target_domain);
            let t0 = Instant::now();
            match probe_client.head(&url).send().await {
                Ok(resp) => {
                    let ms = t0.elapsed().as_millis() as u64;
                    probes.push(StrategyProbeResult {
                        strategy: strat,
                        label: if uses_ttl {
                            format!("{} (TTL={})", strat.label(), ttl)
                        } else {
                            strat.label().to_string()
                        },
                        ttl_used: uses_ttl.then_some(ttl),
                        success: true,
                        latency_ms: Some(ms),
                        detail: format!("HTTP {} ({} ms)", resp.status().as_u16(), ms),
                    });
                    selected = Some(strat);
                    if uses_ttl {
                        selected_ttl = Some(ttl);
                    }
                    break;
                }
                Err(e) => {
                    probes.push(StrategyProbeResult {
                        strategy: strat,
                        label: if uses_ttl {
                            format!("{} (TTL={})", strat.label(), ttl)
                        } else {
                            strat.label().to_string()
                        },
                        ttl_used: uses_ttl.then_some(ttl),
                        success: false,
                        latency_ms: None,
                        detail: if e.is_timeout() {
                            "Timeout (DPI block)".into()
                        } else {
                            format!("Connection error: {}", e)
                        },
                    });
                }
            }
        }

        if selected.is_some() {
            break;
        }
    }

    if let Some(best) = selected {
        let mut cfg = state.config.read().clone();
        cfg.default_strategy = best;
        if let Some(ttl) = selected_ttl {
            cfg.fake_ttl = ttl;
        }
        state.apply_updated_config(cfg);
        state.domains.set_domain_strategy(&target_domain, best);
        state.push_event(
            "autotune",
            &target_domain,
            format!(
                "Selected safest working strategy: {}{}",
                best.label(),
                selected_ttl
                    .map(|t| format!(" (TTL={})", t))
                    .unwrap_or_default()
            ),
        );
    } else {
        state.config.write().fake_ttl = original_ttl;
        state
            .domains
            .set_domain_strategy(&target_domain, original_default);
        state.push_event(
            "autotune",
            &target_domain,
            "No working strategy found (close any conflicting DPI or VPN tool and retry)",
        );
    }

    AutoTuneReport {
        test_domain: target_domain,
        selected_doh,
        selected_strategy: selected,
        selected_ttl,
        normal_site_ok,
        normal_site_ms,
        doh_probes,
        probes,
    }
}
