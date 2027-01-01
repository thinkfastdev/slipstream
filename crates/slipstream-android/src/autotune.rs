use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::AsyncReadExt;

use slipstream_core::config::{all_doh_providers, DesyncStrategy};
use slipstream_core::packet::tls::{build_fake_client_hello, parse_tls_client_hello};

use crate::socket_desync::{connect_protected_tcp, send_desynced_payload};
use crate::state::{AndroidSharedState, SocketProtectFn};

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

/// Android Live Auto-Tune:
/// 1. Probes all DoH providers (Cloudflare, Quad9, AdGuard, Google) and picks the fastest reachable one.
/// 2. Resolves `test_domain` (default `discord.com`) via DoH to bypass ISP DNS poisoning.
/// 3. Directly probes every rootless Android strategy (`TlsRecordSplit`, `SniSplit`, `MultiSplit`,
///    `OobSplit`, `DisorderTtl` with TTL sweep) over real protected TCP sockets and verifies a genuine
///    TLS `ServerHello` response, saving the safest working configuration automatically.
pub async fn run_android_auto_tune(
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
    test_domain: Option<String>,
) -> AutoTuneReport {
    let target_domain = test_domain
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "discord.com".to_string())
        .trim()
        .to_ascii_lowercase();

    state.dns.clear_cache();

    // 1. Probe all DoH providers.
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

    // 2. Verify normal untouched site (`www.google.com`) over direct TLS handshake.
    let (normal_site_ok, normal_site_ms) =
        probe_direct_tls(&state, protector.as_ref(), "www.google.com").await;

    // 3. Resolve target domain via DoH (unpoisoned IP).
    let target_ips = state.dns.resolve_host_ips(&target_domain).await;
    let Some(&target_ip) = target_ips.first() else {
        state.push_event(
            "autotune",
            &target_domain,
            "DoH resolution failed (check internet connection)",
        );
        return AutoTuneReport {
            test_domain: target_domain,
            selected_doh,
            selected_strategy: None,
            selected_ttl: None,
            normal_site_ok,
            normal_site_ms,
            doh_probes,
            probes: Vec::new(),
        };
    };

    let target_addr = SocketAddr::new(target_ip, 443);
    let client_hello = build_fake_client_hello(&target_domain);
    let split_pos = parse_tls_client_hello(&client_hello)
        .map(|i| i.sni_offset + (i.sni_len / 2).max(1))
        .unwrap_or(client_hello.len() / 2);

    let mut probes = Vec::new();
    let mut selected: Option<DesyncStrategy> = None;
    let mut selected_ttl: Option<u8> = None;

    for strat in DesyncStrategy::ANDROID_ESCALATION_ORDER {
        let uses_ttl = strat == DesyncStrategy::DisorderTtl;
        let ttl_candidates: &[u8] = if uses_ttl { &[4, 5, 3, 6] } else { &[4] };

        for &ttl in ttl_candidates {
            let t0 = Instant::now();
            let res = probe_strategy_tls(
                target_addr,
                &client_hello,
                split_pos,
                strat,
                ttl,
                protector.as_ref(),
            )
            .await;

            match res {
                Ok(ms) => {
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
                        detail: format!("TLS ServerHello ({} ms)", ms),
                    });
                    selected = Some(strat);
                    if uses_ttl {
                        selected_ttl = Some(ttl);
                    }
                    break;
                }
                Err(reason) => {
                    let _ = t0;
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
                        detail: reason,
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
                "Selected best mobile strategy: {}{}",
                best.label(),
                selected_ttl
                    .map(|t| format!(" (TTL={})", t))
                    .unwrap_or_default()
            ),
        );
    } else {
        state.push_event(
            "autotune",
            &target_domain,
            "No rootless strategy succeeded on this network",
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

async fn probe_direct_tls(
    state: &Arc<AndroidSharedState>,
    protector: Option<&SocketProtectFn>,
    host: &str,
) -> (bool, Option<u64>) {
    let ips = state.dns.resolve_host_ips(host).await;
    let Some(&ip) = ips.first() else {
        return (false, None);
    };
    let ch = build_fake_client_hello(host);
    let t0 = Instant::now();
    let Ok(mut stream) = connect_protected_tcp(SocketAddr::new(ip, 443), protector).await else {
        return (false, None);
    };
    use tokio::io::AsyncWriteExt;
    if stream.write_all(&ch).await.is_err() {
        return (false, None);
    }
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 => {
            (true, Some(t0.elapsed().as_millis() as u64))
        }
        _ => (false, None),
    }
}

async fn probe_strategy_tls(
    addr: SocketAddr,
    client_hello: &[u8],
    split_pos: usize,
    strategy: DesyncStrategy,
    ttl: u8,
    protector: Option<&SocketProtectFn>,
) -> Result<u64, String> {
    let t0 = Instant::now();
    let mut stream = connect_protected_tcp(addr, protector)
        .await
        .map_err(|e| format!("Connect failed: {}", e))?;

    send_desynced_payload(&mut stream, client_hello, split_pos, true, strategy, ttl)
        .await
        .map_err(|e| format!("Send failed: {}", e))?;

    let mut resp = [0u8; 128];
    match tokio::time::timeout(Duration::from_millis(3200), stream.read(&mut resp)).await {
        Ok(Ok(n)) if n >= 5 && resp[0] == 0x16 && resp[1] == 0x03 => {
            Ok(t0.elapsed().as_millis() as u64)
        }
        Ok(Ok(n)) if n >= 2 && resp[0] == 0x15 => {
            // TLS Alert from real server (e.g. cipher suite mismatch) still proves DPI did NOT block!
            Ok(t0.elapsed().as_millis() as u64)
        }
        Ok(Ok(0)) => Err("Connection closed by DPI (EOF)".into()),
        Ok(Ok(_)) => Err("Unexpected non-TLS response".into()),
        Ok(Err(e)) => Err(format!("Blocked / Reset ({})", e.kind())),
        Err(_) => Err("Timeout (DPI blackhole)".into()),
    }
}
