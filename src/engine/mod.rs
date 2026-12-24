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

use crate::config::{AppConfig, BypassMode};
use crate::dns::DnsResolver;
use crate::packet::http::{is_dpi_http_block_response, parse_http_host};
use crate::packet::tls::{
    find_sni_in_continuation, inspect_tls_client_hello, is_quic_initial, TlsClientHelloParse,
};
use crate::packet::{build_udp_reply, ParsedPacket, IPPROTO_TCP, IPPROTO_UDP, TCP_RST};
use crate::windivert::ffi::{WinDivertApi, WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF};
use crate::windivert::WinDivertHandle;

use self::desync::{apply_desync, estimate_hops_from_inbound_ttl};
use self::domain::{DomainDecision, DomainManager};
use self::tracker::{FlowKey, FlowTracker};

const MAX_RECENT_EVENTS: usize = 150;
const IP_DOMAIN_TTL: Duration = Duration::from_secs(600);
const PQ_PENDING_TTL: Duration = Duration::from_secs(5);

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

#[derive(Debug, Clone, Copy)]
struct PendingPqHello {
    expected_seq: u32,
    started_at: Instant,
}

pub struct SharedState {
    pub config_path: PathBuf,
    pub config: RwLock<AppConfig>,
    pub enabled: AtomicBool,
    pub shutdown: AtomicBool,
    pub domains: DomainManager,
    pub tracker: FlowTracker,
    pub ip_to_domain: DashMap<IpAddr, (String, Instant)>,
    pub ip_hops: DashMap<IpAddr, (u8, Instant)>,
    pub ip_server_ttl: DashMap<IpAddr, (u8, Instant)>,
    pending_pq_hellos: DashMap<FlowKey, PendingPqHello>,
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
            ip_hops: DashMap::with_capacity(1024),
            ip_server_ttl: DashMap::with_capacity(1024),
            pending_pq_hellos: DashMap::with_capacity(256),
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

    pub fn record_ip_hops(&self, ip: IpAddr, inbound_ttl: u8) {
        let now = Instant::now();
        if self.ip_hops.len() > 4096 {
            self.ip_hops
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < IP_DOMAIN_TTL);
            self.ip_server_ttl
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < IP_DOMAIN_TTL);
        }
        let hops = estimate_hops_from_inbound_ttl(inbound_ttl);
        self.ip_hops.insert(ip, (hops, now));
        self.ip_server_ttl.insert(ip, (inbound_ttl, now));
    }

    pub fn lookup_ip_server_ttl(&self, ip: IpAddr) -> Option<u8> {
        self.ip_server_ttl.get(&ip).and_then(|entry| {
            if entry.1.elapsed() < IP_DOMAIN_TTL {
                Some(entry.0)
            } else {
                None
            }
        })
    }

    pub fn lookup_ip_hops(&self, ip: IpAddr) -> Option<u8> {
        self.ip_hops.get(&ip).and_then(|entry| {
            if entry.1.elapsed() < IP_DOMAIN_TTL {
                Some(entry.0)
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

/// Active outbound filter: HTTP/HTTPS + common Cloudflare alt-HTTPS ports, QUIC/443, and UDP/53.
/// `!impostor` guarantees injected packets never re-enter our own filter.
pub const OUTBOUND_FILTER: &str = "!impostor and !loopback and outbound and ((tcp and (tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 8443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096) and tcp.PayloadLength > 0) or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))";

/// Passive sniff-only inbound filter: observes SYN-ACK (for Auto-TTL hop distance BEFORE ClientHello!)
/// and ServerHello/HTTP redirects without ever delaying downloads.
pub const INBOUND_SNIFF_FILTER: &str = "!impostor and !loopback and inbound and tcp and (tcp.SrcPort == 443 or tcp.SrcPort == 80 or tcp.SrcPort == 8443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096) and (tcp.Syn or tcp.PayloadLength > 0)";

/// Lightweight active inbound filter ONLY for TCP RST packets (zero download overhead!).
/// Drops forged passive-DPI RST packets while letting legitimate resets through.
pub const INBOUND_RST_FILTER: &str = "!impostor and !loopback and inbound and tcp and tcp.Rst and (tcp.SrcPort == 443 or tcp.SrcPort == 80 or tcp.SrcPort == 8443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096)";

pub struct RunningEngine {
    outbound_handle: Arc<WinDivertHandle>,
    inbound_handle: Arc<WinDivertHandle>,
    rst_handle: Arc<WinDivertHandle>,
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
            api.clone(),
            INBOUND_SNIFF_FILTER,
            900,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )?);
        let rst_handle = Arc::new(WinDivertHandle::open(
            api,
            INBOUND_RST_FILTER,
            950,
            0,
        )?);

        info!("WinDivert engine started (Outbound Desync + Passive Inbound Observer + Forged-RST Guard)");

        {
            let h = outbound_handle.clone();
            let s = state.clone();
            let rt = rt_handle.clone();
            std::thread::Builder::new()
                .name("slipstream-outbound".into())
                .spawn(move || outbound_loop(h, s, rt))?;
        }

        {
            let h = inbound_handle.clone();
            let s = state.clone();
            std::thread::Builder::new()
                .name("slipstream-inbound".into())
                .spawn(move || inbound_sniff_loop(h, s))?;
        }

        {
            let h = rst_handle.clone();
            let s = state.clone();
            std::thread::Builder::new()
                .name("slipstream-rst-guard".into())
                .spawn(move || inbound_rst_loop(h, s))?;
        }

        Ok(Self {
            outbound_handle,
            inbound_handle,
            rst_handle,
            state,
        })
    }

    pub fn stop(&self) {
        self.state.shutdown.store(true, Ordering::SeqCst);
        self.outbound_handle.shutdown();
        self.inbound_handle.shutdown();
        self.rst_handle.shutdown();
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

        if !state.enabled.load(Ordering::Relaxed) {
            let _ = handle.send(raw, &addr);
            continue;
        }

        let Some(parsed) = ParsedPacket::parse(raw) else {
            let _ = handle.send(raw, &addr);
            continue;
        };

        // 1. Plaintext UDP/53 DNS -> Built-in cached DoH with automatic failover.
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
                        if let Some(mut reply_pkt) =
                            build_udp_reply(&query_packet, &parsed, &reply_dns)
                        {
                            let mut reply_addr = addr;
                            reply_addr.set_outbound(false);
                            reply_addr.set_impostor(true);
                            handle_clone.calc_checksums(&mut reply_pkt, &mut reply_addr, 0);
                            if let Err(e) = handle_clone.send(&reply_pkt, &reply_addr) {
                                warn!("Failed to inject DoH DNS reply: {}", e);
                            }
                        }
                    } else {
                        let _ = handle_clone.send(&query_packet, &addr);
                    }
                });
                continue;
            }
            let _ = handle.send(raw, &addr);
            continue;
        }

        // 2. Outbound UDP/443 (QUIC Initial):
        //    - Universal mode: drop for all non-whitelisted traffic so browsers immediately use
        //      desynced TCP/TLS 1.3 (prevents 5s QUIC hangs on Discord, 4chan, media CDNs).
        //    - Selective mode: drop ONLY for IPs mapped to bypassed domains.
        if parsed.protocol == IPPROTO_UDP && parsed.dst_port == 443 {
            let (quic_drop, mode) = {
                let cfg = state.config.read();
                (cfg.selective_quic_drop, cfg.bypass_mode)
            };
            if quic_drop && is_quic_initial(parsed.payload(raw)) {
                let known_domain = state.lookup_ip_domain(parsed.dst_ip);
                let should_drop = match (mode, known_domain.as_deref()) {
                    (_, Some(d)) => matches!(state.domains.decide(d), DomainDecision::Bypass(_)),
                    (BypassMode::Universal, None) => true,
                    (BypassMode::Selective, None) => false,
                };
                if should_drop {
                    state
                        .metrics
                        .quic_dropped_count
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(
                        "Dropped QUIC Initial for {:?} ({:?})",
                        parsed.dst_ip, known_domain
                    );
                    continue;
                }
            }
            let _ = handle.send(raw, &addr);
            continue;
        }

        // 3. Outbound TCP HTTP/HTTPS payloads (including 2-segment Post-Quantum TLS ClientHello!).
        if parsed.protocol == IPPROTO_TCP && parsed.payload_len > 0 {
            let payload = parsed.payload(raw);
            let flow_key = FlowKey {
                client_ip: parsed.src_ip,
                client_port: parsed.src_port,
                server_ip: parsed.dst_ip,
                server_port: parsed.dst_port,
            };

            // 3A. Check if this packet is Packet 2 of a Post-Quantum TLS ClientHello!
            let is_pq_continuation = state
                .pending_pq_hellos
                .get(&flow_key)
                .map(|p| {
                    p.started_at.elapsed() < PQ_PENDING_TTL
                        && (p.expected_seq == parsed.tcp_seq
                            || parsed.tcp_seq.wrapping_sub(p.expected_seq) < 4096)
                })
                .unwrap_or(false);

            if is_pq_continuation {
                state.pending_pq_hellos.remove(&flow_key);
                if let Some(info) = find_sni_in_continuation(payload) {
                    let split = info.sni_offset + (info.sni_len / 2).max(1);
                    handle_classified_outbound(
                        &handle,
                        &state,
                        raw,
                        &parsed,
                        &addr,
                        flow_key,
                        info.sni,
                        split,
                    );
                    continue;
                } else if let Some(domain) = state.lookup_ip_domain(parsed.dst_ip) {
                    // Fallback: split middle of Packet 2 when SNI is known via DoH mapping.
                    let split = (payload.len() / 2).max(2);
                    handle_classified_outbound(
                        &handle,
                        &state,
                        raw,
                        &parsed,
                        &addr,
                        flow_key,
                        domain,
                        split,
                    );
                    continue;
                }
            }

            // 3B. Inspect fresh TLS ClientHello (Port 443 / alt-HTTPS) or HTTP Host (Port 80).
            if parsed.dst_port == 80 {
                if let Some(info) = parse_http_host(payload) {
                    let split = info.host_offset + (info.host_len / 2).max(1);
                    handle_classified_outbound(
                        &handle,
                        &state,
                        raw,
                        &parsed,
                        &addr,
                        flow_key,
                        info.host,
                        split,
                    );
                    continue;
                }
            } else if let Some(tls_res) = inspect_tls_client_hello(payload) {
                match tls_res {
                    TlsClientHelloParse::Complete(info) => {
                        let split = info.sni_offset + (info.sni_len / 2).max(1);
                        handle_classified_outbound(
                            &handle,
                            &state,
                            raw,
                            &parsed,
                            &addr,
                            flow_key,
                            info.sni,
                            split,
                        );
                        continue;
                    }
                    TlsClientHelloParse::Truncated { .. } => {
                        // Post-Quantum ClientHello Packet 1 (SNI is in Packet 2!).
                        if state.pending_pq_hellos.len() > 1024 {
                            state
                                .pending_pq_hellos
                                .retain(|_, v| v.started_at.elapsed() < PQ_PENDING_TTL);
                        }
                        state.pending_pq_hellos.insert(
                            flow_key,
                            PendingPqHello {
                                expected_seq: parsed.tcp_seq.wrapping_add(parsed.payload_len as u32),
                                started_at: Instant::now(),
                            },
                        );

                        // Also split Packet 1 cleanly at byte 2 (TLS record header) if we should bypass!
                        let known_dom = state.lookup_ip_domain(parsed.dst_ip);
                        let (mode, default_strat, fake_ttl, auto_ttl) = {
                            let cfg = state.config.read();
                            (
                                cfg.bypass_mode,
                                cfg.default_strategy,
                                cfg.fake_ttl,
                                cfg.auto_ttl,
                            )
                        };
                        let p1_strategy = match known_dom.as_deref() {
                            Some(d) => match state.domains.decide(d) {
                                DomainDecision::Bypass(s) => Some(s),
                                _ => None,
                            },
                            None if mode == BypassMode::Universal => Some(default_strat),
                            None => None,
                        };
                        if let Some(strat) = p1_strategy {
                            let hops = state.lookup_ip_hops(parsed.dst_ip);
                            let segs = apply_desync(raw, &parsed, 2, strat, fake_ttl, hops, auto_ttl);
                            for seg in segs {
                                let mut seg_addr = addr;
                                seg_addr.set_ip_checksum(true);
                                seg_addr.set_tcp_checksum(true);
                                let _ = handle.send(&seg.data, &seg_addr);
                            }
                            continue;
                        }
                    }
                }
            }
        }

        let _ = handle.send(raw, &addr);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_classified_outbound(
    handle: &Arc<WinDivertHandle>,
    state: &Arc<SharedState>,
    raw: &[u8],
    parsed: &ParsedPacket,
    addr: &crate::windivert::ffi::WinDivertAddress,
    flow_key: FlowKey,
    domain: String,
    split_pos: usize,
) {
    state.record_ip_domain(parsed.dst_ip, domain.clone());

    let (auto_hostlist, fake_ttl, auto_ttl) = {
        let cfg = state.config.read();
        (cfg.auto_hostlist, cfg.fake_ttl, cfg.auto_ttl)
    };

    let mut decision = state.domains.decide(&domain);

    if auto_hostlist && decision != DomainDecision::Whitelist {
        let used_strat = match decision {
            DomainDecision::Bypass(s) => Some(s),
            _ => None,
        };
        if let Some(det) = state
            .tracker
            .on_outbound_hello(flow_key, &domain, parsed.tcp_seq, used_strat)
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
                    format!("{} -> {}", det.reason, new_strat.label()),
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

            let hops = state.lookup_ip_hops(parsed.dst_ip);
            let segs = apply_desync(raw, parsed, split_pos, strategy, fake_ttl, hops, auto_ttl);
            for seg in segs {
                let mut seg_addr = *addr;
                seg_addr.set_ip_checksum(true);
                seg_addr.set_tcp_checksum(true);
                let _ = handle.send(&seg.data, &seg_addr);
            }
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
            let _ = handle.send(raw, addr);
        }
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

        if !state.enabled.load(Ordering::Relaxed) {
            continue;
        }

        let raw = &buf[..len];
        let Some(parsed) = ParsedPacket::parse(raw) else {
            continue;
        };
        if parsed.protocol != IPPROTO_TCP {
            continue;
        }

        // Record hop distance from inbound server packets (especially SYN-ACK before ClientHello!).
        if (parsed.tcp_flags & TCP_RST) == 0 && parsed.ttl > 0 {
            state.record_ip_hops(parsed.src_ip, parsed.ttl);
        }

        if !state.config.read().auto_hostlist {
            continue;
        }

        let rev_key = FlowKey {
            client_ip: parsed.dst_ip,
            client_port: parsed.dst_port,
            server_ip: parsed.src_ip,
            server_port: parsed.src_port,
        };

        let has_payload = parsed.payload_len > 0;
        let is_http_redirect =
            has_payload && parsed.src_port == 80 && is_dpi_http_block_response(parsed.payload(raw));

        if let Some(det) = state
            .tracker
            .on_inbound_tcp(rev_key, false, has_payload, is_http_redirect)
        {
            handle_dpi_detection(&state, det.domain, det.reason);
        }
    }
}

fn inbound_rst_loop(handle: Arc<WinDivertHandle>, state: Arc<SharedState>) {
    let mut buf = vec![0u8; 2048];
    while !state.shutdown.load(Ordering::Relaxed) {
        let (len, addr) = match handle.recv(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                if state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                warn!("Inbound RST guard recv error: {}", e);
                continue;
            }
        };

        let raw = &buf[..len];
        if !state.enabled.load(Ordering::Relaxed) {
            let _ = handle.send(raw, &addr);
            continue;
        }

        let Some(parsed) = ParsedPacket::parse(raw) else {
            let _ = handle.send(raw, &addr);
            continue;
        };

        let rev_key = FlowKey {
            client_ip: parsed.dst_ip,
            client_port: parsed.dst_port,
            server_ip: parsed.src_ip,
            server_port: parsed.src_port,
        };

        let expected_ttl = state.lookup_ip_server_ttl(parsed.src_ip);
        let drop_forged = state
            .tracker
            .should_drop_forged_rst(rev_key, parsed.ttl, expected_ttl);

        if state.config.read().auto_hostlist {
            if let Some(det) = state.tracker.on_inbound_tcp(rev_key, true, false, false) {
                handle_dpi_detection(&state, det.domain, det.reason);
            }
        }

        if drop_forged {
            debug!(
                "Dropped forged DPI RST from {:?} (rst_ttl={}, expected_ttl={:?})",
                parsed.src_ip, parsed.ttl, expected_ttl
            );
            continue;
        }

        let _ = handle.send(raw, &addr);
    }
}

fn handle_dpi_detection(state: &Arc<SharedState>, domain: String, reason: &'static str) {
    if let Some((key, new_strat, was_new)) = state.domains.learn_or_escalate(&domain, reason) {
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
            reason
        );
        state.push_event(
            if was_new { "auto_learn" } else { "escalate" },
            &key,
            format!("{} -> {}", reason, new_strat.label()),
        );
    }
}
