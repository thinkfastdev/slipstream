pub mod desync;
pub mod domain;
pub mod tracker;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::config::AppConfig;
use crate::dns::DnsResolver;
use crate::packet::http::{is_dpi_http_block_response, parse_http_host};
use crate::packet::tls::{is_quic_initial, parse_tls_client_hello};
use crate::packet::{build_udp_reply, ParsedPacket, IPPROTO_TCP, IPPROTO_UDP, TCP_RST};
use crate::windivert::ffi::{WinDivertApi, WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF};
use crate::windivert::WinDivertHandle;

use self::desync::apply_desync;
use self::domain::{DomainDecision, DomainManager};
use self::tracker::{FlowKey, FlowTracker};

const MAX_RECENT_EVENTS: usize = 150;
const IP_DOMAIN_TTL: Duration = Duration::from_secs(600);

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
    pub active_flows: usize,
}

pub struct SharedState {
    pub config_path: PathBuf,
    pub config: RwLock<AppConfig>,
    pub enabled: AtomicBool,
    pub shutdown: AtomicBool,
    pub domains: DomainManager,
    pub tracker: FlowTracker,
    pub ip_to_domain: DashMap<IpAddr, (String, Instant)>,
    pub metrics: EngineMetrics,
    pub recent_events: Mutex<VecDeque<LiveEvent>>,
    pub dns: Arc<DnsResolver>,
}

impl SharedState {
    pub fn new(config: AppConfig, config_path: PathBuf, rules_path: PathBuf) -> Result<Arc<Self>> {
        let enabled = config.enabled;
        let domains = DomainManager::new(&config, rules_path);
        let dns = Arc::new(DnsResolver::new(config.active_doh_provider())?);
        Ok(Arc::new(Self {
            config_path,
            config: RwLock::new(config),
            enabled: AtomicBool::new(enabled),
            shutdown: AtomicBool::new(false),
            domains,
            tracker: FlowTracker::new(),
            ip_to_domain: DashMap::with_capacity(1024),
            metrics: EngineMetrics::default(),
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

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            enabled: self.enabled.load(Ordering::Relaxed),
            passthrough_count: self.metrics.passthrough_count.load(Ordering::Relaxed),
            bypassed_count: self.metrics.bypassed_count.load(Ordering::Relaxed),
            quic_dropped_count: self.metrics.quic_dropped_count.load(Ordering::Relaxed),
            auto_learned_count: self.metrics.auto_learned_count.load(Ordering::Relaxed),
            learned_domains_total: self.domains.learned_count(),
            dns_doh_count: self.metrics.dns_doh_count.load(Ordering::Relaxed),
            dns_cache_hits: self.metrics.dns_cache_hits.load(Ordering::Relaxed),
            active_flows: self.tracker.active_count(),
        }
    }

    pub fn save_config(&self) {
        let cfg = self.config.read().clone();
        if let Err(e) = cfg.save(&self.config_path) {
            warn!("Failed to save config.toml: {}", e);
        }
    }

    pub fn apply_updated_config(&self, new_cfg: AppConfig) {
        self.enabled.store(new_cfg.enabled, Ordering::Relaxed);
        self.domains.sync_from_config(&new_cfg);
        self.dns.set_provider(new_cfg.active_doh_provider());
        *self.config.write() = new_cfg;
        self.save_config();
    }
}

/// Active outbound filter: ONLY intercepts outbound HTTP/HTTPS payloads, QUIC/443, and UDP/53.
/// All games, high-port UDP, downloads, and LAN/loopback traffic stay 100% in kernel space.
pub const OUTBOUND_FILTER: &str = "outbound and !loopback and ((tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) and tcp.PayloadLength > 0) or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))";

/// Passive sniff-only inbound filter: NEVER delays or blocks downloads; only observes RST and
/// ServerHello/HTTP responses to feed the Auto-Hostlist DPI detector.
pub const INBOUND_SNIFF_FILTER: &str = "inbound and !loopback and tcp and (tcp.SrcPort == 443 or tcp.SrcPort == 80) and (tcp.Rst or tcp.PayloadLength > 0)";

pub struct RunningEngine {
    outbound_handle: Arc<WinDivertHandle>,
    inbound_handle: Arc<WinDivertHandle>,
    state: Arc<SharedState>,
}

impl RunningEngine {
    pub fn start(
        api: Arc<WinDivertApi>,
        state: Arc<SharedState>,
        rt_handle: tokio::runtime::Handle,
    ) -> Result<Self> {
        let outbound_handle = Arc::new(WinDivertHandle::open(
            api.clone(),
            OUTBOUND_FILTER,
            1000,
            0,
        )?);
        let inbound_handle = Arc::new(WinDivertHandle::open(
            api,
            INBOUND_SNIFF_FILTER,
            900,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )?);

        info!("WinDivert engine started (Zero-Touch Outbound + Passive Inbound Observer)");

        // Spawn outbound packet loop on dedicated OS thread for minimal latency.
        {
            let h = outbound_handle.clone();
            let s = state.clone();
            let rt = rt_handle.clone();
            std::thread::Builder::new()
                .name("tfs-outbound".into())
                .spawn(move || outbound_loop(h, s, rt))?;
        }

        // Spawn passive inbound observer loop on dedicated OS thread.
        {
            let h = inbound_handle.clone();
            let s = state.clone();
            std::thread::Builder::new()
                .name("tfs-inbound-sniff".into())
                .spawn(move || inbound_sniff_loop(h, s))?;
        }

        Ok(Self {
            outbound_handle,
            inbound_handle,
            state,
        })
    }

    pub fn stop(&self) {
        self.state.shutdown.store(true, Ordering::SeqCst);
        self.outbound_handle.shutdown();
        self.inbound_handle.shutdown();
        info!("WinDivert handles shut down cleanly");
    }
}

fn outbound_loop(
    handle: Arc<WinDivertHandle>,
    state: Arc<SharedState>,
    rt: tokio::runtime::Handle,
) {
    let mut buf = vec![0u8; 65535];
    while !state.shutdown.load(Ordering::Relaxed) {
        let (len, addr) = match handle.recv(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                if state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                warn!("Outbound recv error: {}", e);
                continue;
            }
        };

        let raw = &buf[..len];

        // If paused, immediately re-inject 100% untouched.
        if !state.enabled.load(Ordering::Relaxed) {
            let _ = handle.send(raw, &addr);
            continue;
        }

        let Some(parsed) = ParsedPacket::parse(raw) else {
            let _ = handle.send(raw, &addr);
            continue;
        };

        // 1. Plaintext UDP/53 DNS -> Built-in cached DoH (skip LAN/private queries).
        if parsed.protocol == IPPROTO_UDP && parsed.dst_port == 53 {
            let doh_on = state.config.read().doh_enabled;
            if doh_on && state.dns.should_intercept(parsed.payload(raw)) {
                let query_packet = raw.to_vec();
                let handle_clone = handle.clone();
                let state_clone = state.clone();
                rt.spawn(async move {
                    if let Some((reply_dns, resolved_domain, resolved_ips, from_cache)) =
                        state_clone.dns.resolve_wire(parsed.payload(&query_packet)).await
                    {
                        if from_cache {
                            state_clone
                                .metrics
                                .dns_cache_hits
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            state_clone
                                .metrics
                                .dns_doh_count
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(dom) = resolved_domain {
                            for ip in resolved_ips {
                                state_clone.record_ip_domain(ip, dom.clone());
                            }
                        }
                        if let Some(reply_pkt) =
                            build_udp_reply(&query_packet, &parsed, &reply_dns)
                        {
                            let mut reply_addr = addr;
                            reply_addr.set_outbound(false);
                            reply_addr.set_impostor(true);
                            reply_addr.set_ip_checksum(true);
                            reply_addr.set_udp_checksum(true);
                            let _ = handle_clone.send(&reply_pkt, &reply_addr);
                        }
                    } else {
                        // Fallback: let original DNS packet pass if DoH temporarily unreachable.
                        let _ = handle_clone.send(&query_packet, &addr);
                    }
                });
                continue;
            }
            let _ = handle.send(raw, &addr);
            continue;
        }

        // 2. Outbound UDP/443 (QUIC): drop ONLY for bypassed domains so browser falls back to TCP.
        if parsed.protocol == IPPROTO_UDP && parsed.dst_port == 443 {
            let selective_quic = state.config.read().selective_quic_drop;
            if selective_quic && is_quic_initial(parsed.payload(raw)) {
                if let Some(domain) = state.lookup_ip_domain(parsed.dst_ip) {
                    if matches!(state.domains.decide(&domain), DomainDecision::Bypass(_)) {
                        state
                            .metrics
                            .quic_dropped_count
                            .fetch_add(1, Ordering::Relaxed);
                        debug!("Selective QUIC drop for bypassed domain {}", domain);
                        // Drop silently -> browser instantly falls back to TCP 443.
                        continue;
                    }
                }
            }
            let _ = handle.send(raw, &addr);
            continue;
        }

        // 3. Outbound TCP 443 / 80: inspect ClientHello SNI or HTTP Host.
        if parsed.protocol == IPPROTO_TCP && parsed.payload_len > 0 {
            let payload = parsed.payload(raw);
            let target: Option<(String, usize)> = if parsed.dst_port == 443 {
                parse_tls_client_hello(payload).map(|info| {
                    let split = info.sni_offset + (info.sni_len / 2).max(1);
                    (info.sni, split)
                })
            } else if parsed.dst_port == 80 {
                parse_http_host(payload).map(|info| {
                    let split = info.host_offset + (info.host_len / 2).max(1);
                    (info.host, split)
                })
            } else {
                None
            };

            if let Some((domain, split_pos)) = target {
                state.record_ip_domain(parsed.dst_ip, domain.clone());

                let (auto_hostlist, fake_ttl) = {
                    let cfg = state.config.read();
                    (cfg.auto_hostlist, cfg.fake_ttl)
                };

                let flow_key = FlowKey {
                    client_ip: parsed.src_ip,
                    client_port: parsed.src_port,
                    server_ip: parsed.dst_ip,
                    server_port: parsed.dst_port,
                };

                let mut decision = state.domains.decide(&domain);

                // Check for silent blackhole retransmission on this flow.
                if auto_hostlist && decision != DomainDecision::Whitelist {
                    let used_strat = match decision {
                        DomainDecision::Bypass(s) => Some(s),
                        _ => None,
                    };
                    if let Some(det) = state.tracker.on_outbound_hello(
                        flow_key,
                        &domain,
                        parsed.tcp_seq,
                        used_strat,
                    ) {
                        if let Some((key, new_strat, was_new)) =
                            state.domains.learn_or_escalate(&det.domain, det.reason)
                        {
                            if was_new {
                                state
                                    .metrics
                                    .auto_learned_count
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            info!(
                                "Auto-Hostlist {}: {} -> {:?} ({})",
                                if was_new { "learned" } else { "escalated" },
                                key,
                                new_strat,
                                det.reason
                            );
                            state.push_event(
                                if was_new { "auto_learn" } else { "escalate" },
                                &key,
                                format!("{} → {}", det.reason, new_strat.label()),
                            );
                            decision = DomainDecision::Bypass(new_strat);
                        }
                    }
                }

                match decision {
                    DomainDecision::Bypass(strategy) => {
                        state.domains.record_hit(&domain);
                        state.metrics.bypassed_count.fetch_add(1, Ordering::Relaxed);
                        state.push_event("bypass", &domain, strategy.label());

                        let segs = apply_desync(raw, &parsed, split_pos, strategy, fake_ttl);
                        for seg in segs {
                            let mut seg_addr = addr;
                            seg_addr.set_ip_checksum(true);
                            // If preserve_tcp_checksum is true, keep TCPChecksum=1 so NIC does not repair it.
                            seg_addr.set_tcp_checksum(true);
                            let _ = handle.send(&seg.data, &seg_addr);
                        }
                        continue;
                    }
                    DomainDecision::Whitelist | DomainDecision::Passthrough => {
                        state
                            .metrics
                            .passthrough_count
                            .fetch_add(1, Ordering::Relaxed);
                        state.push_event(
                            if decision == DomainDecision::Whitelist {
                                "whitelist"
                            } else {
                                "passthrough"
                            },
                            &domain,
                            "Passed through untouched",
                        );
                        let _ = handle.send(raw, &addr);
                        continue;
                    }
                }
            }
        }

        // Everything else: 100% untouched passthrough.
        let _ = handle.send(raw, &addr);
    }
}

fn inbound_sniff_loop(handle: Arc<WinDivertHandle>, state: Arc<SharedState>) {
    let mut buf = vec![0u8; 4096];
    while !state.shutdown.load(Ordering::Relaxed) {
        let (len, _addr) = match handle.recv(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                if state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                warn!("Inbound sniff recv error: {}", e);
                continue;
            }
        };

        if !state.enabled.load(Ordering::Relaxed) || !state.config.read().auto_hostlist {
            continue;
        }

        let raw = &buf[..len];
        let Some(parsed) = ParsedPacket::parse(raw) else {
            continue;
        };
        if parsed.protocol != IPPROTO_TCP {
            continue;
        }

        // Reverse key matches the outbound connection's FlowKey.
        let rev_key = FlowKey {
            client_ip: parsed.dst_ip,
            client_port: parsed.dst_port,
            server_ip: parsed.src_ip,
            server_port: parsed.src_port,
        };

        let is_rst = (parsed.tcp_flags & TCP_RST) != 0;
        let has_payload = parsed.payload_len > 0;
        let is_http_redirect =
            has_payload && parsed.src_port == 80 && is_dpi_http_block_response(parsed.payload(raw));

        if let Some(det) = state
            .tracker
            .on_inbound_tcp(rev_key, is_rst, has_payload, is_http_redirect)
        {
            if let Some((key, new_strat, was_new)) =
                state.domains.learn_or_escalate(&det.domain, det.reason)
            {
                if was_new {
                    state
                        .metrics
                        .auto_learned_count
                        .fetch_add(1, Ordering::Relaxed);
                }
                info!(
                    "Auto-Hostlist {}: {} -> {:?} ({})",
                    if was_new { "learned" } else { "escalated" },
                    key,
                    new_strat,
                    det.reason
                );
                state.push_event(
                    if was_new { "auto_learn" } else { "escalate" },
                    &key,
                    format!("{} → {}", det.reason, new_strat.label()),
                );
            }
        }
    }
}
