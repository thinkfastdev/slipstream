use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::config::DesyncStrategy;

/// 4-tuple identifying an outbound TCP connection (client -> server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TrackedFlow {
    pub domain: String,
    pub hello_seq: u32,
    pub sent_at: Instant,
    pub server_responded: bool,
    pub strategy_used: Option<DesyncStrategy>,
    pub retransmit_count: u8,
    pub dpi_flagged: bool,
}

#[derive(Debug, Clone)]
pub struct DpiDetection {
    pub domain: String,
    pub reason: &'static str,
}

/// Lightweight concurrent tracker that monitors recently-started TCP connections
/// for DPI interference signatures WITHOUT false positives on normal connections.
pub struct FlowTracker {
    flows: DashMap<FlowKey, TrackedFlow>,
}

const FLOW_TTL: Duration = Duration::from_secs(12);
const FAST_RST_WINDOW: Duration = Duration::from_millis(450);
const RETRANSMIT_MIN_DELAY: Duration = Duration::from_millis(180);

impl FlowTracker {
    pub fn new() -> Self {
        Self {
            flows: DashMap::with_capacity(512),
        }
    }

    /// Register an outbound ClientHello or HTTP request.
    /// If the exact same `hello_seq` is seen again before any server response arrives,
    /// returns `Some(DpiDetection)` indicating a silent DPI blackhole retransmission.
    pub fn on_outbound_hello(
        &self,
        key: FlowKey,
        domain: &str,
        seq: u32,
        strategy_used: Option<DesyncStrategy>,
    ) -> Option<DpiDetection> {
        let now = Instant::now();
        if let Some(mut existing) = self.flows.get_mut(&key) {
            if existing.hello_seq == seq && !existing.server_responded {
                let elapsed = now.saturating_duration_since(existing.sent_at);
                if elapsed >= RETRANSMIT_MIN_DELAY {
                    existing.retransmit_count = existing.retransmit_count.saturating_add(1);
                    if !existing.dpi_flagged {
                        existing.dpi_flagged = true;
                        return Some(DpiDetection {
                            domain: existing.domain.clone(),
                            reason: "silent_blackhole_retransmit",
                        });
                    }
                }
            }
            return None;
        }

        // Opportunistic prune if table grows large.
        if self.flows.len() > 2048 {
            self.prune_expired();
        }

        self.flows.insert(
            key,
            TrackedFlow {
                domain: domain.to_string(),
                hello_seq: seq,
                sent_at: now,
                server_responded: false,
                strategy_used,
                retransmit_count: 0,
                dpi_flagged: false,
            },
        );
        None
    }

    /// Process a passively sniffed inbound TCP packet (server -> client).
    pub fn on_inbound_tcp(
        &self,
        key: FlowKey,
        is_rst: bool,
        has_payload: bool,
        is_http_block_redirect: bool,
    ) -> Option<DpiDetection> {
        let mut entry = self.flows.get_mut(&key)?;
        let now = Instant::now();

        if is_http_block_redirect && !entry.dpi_flagged {
            entry.dpi_flagged = true;
            return Some(DpiDetection {
                domain: entry.domain.clone(),
                reason: "http_dpi_redirect",
            });
        }

        if is_rst {
            let elapsed = now.saturating_duration_since(entry.sent_at);
            if !entry.server_responded && !entry.dpi_flagged && elapsed <= FAST_RST_WINDOW {
                entry.dpi_flagged = true;
                return Some(DpiDetection {
                    domain: entry.domain.clone(),
                    reason: "fast_rst_after_hello",
                });
            }
            return None;
        }

        if has_payload {
            // Real ServerHello / response arrived -> connection is healthy.
            entry.server_responded = true;
        }
        None
    }

    /// Check if an inbound TCP RST looks like a forged DPI reset on an active handshake
    /// (arrived right after ClientHello before any ServerHello/payload).
    pub fn should_drop_forged_rst(&self, key: FlowKey, rst_ttl: u8, expected_server_ttl: Option<u8>) -> bool {
        let Some(entry) = self.flows.get(&key) else {
            return false;
        };
        if entry.server_responded {
            return false;
        }
        let elapsed = Instant::now().saturating_duration_since(entry.sent_at);
        if elapsed > FAST_RST_WINDOW {
            return false;
        }
        // If we observed the real server's SYN-ACK TTL, a forged DPI RST almost always has
        // a different TTL (DPI sits closer to the user than the real server).
        if let Some(exp_ttl) = expected_server_ttl {
            if rst_ttl.abs_diff(exp_ttl) >= 2 {
                return true;
            }
        }
        // Even if TTL matches or wasn't recorded yet, a real server that just completed TCP
        // SYN/SYN-ACK/ACK does not immediately RST a valid TLS ClientHello within 450ms
        // before sending any ServerHello/TLS Alert.
        entry.strategy_used.is_some()
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        self.flows
            .retain(|_, v| now.saturating_duration_since(v.sent_at) < FLOW_TTL);
    }

    pub fn active_count(&self) -> usize {
        self.flows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_key() -> FlowKey {
        FlowKey {
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            client_port: 54000,
            server_ip: IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)),
            server_port: 443,
        }
    }

    #[test]
    fn detects_fast_rst_before_server_hello_only() {
        let tracker = FlowTracker::new();
        let k = sample_key();
        assert!(tracker.on_outbound_hello(k, "blocked.example", 100, None).is_none());

        // Fast RST with no prior ServerHello -> detected!
        let det = tracker.on_inbound_tcp(k, true, false, false).expect("must detect");
        assert_eq!(det.domain, "blocked.example");
        assert_eq!(det.reason, "fast_rst_after_hello");
    }

    #[test]
    fn ignores_rst_after_normal_server_response() {
        let tracker = FlowTracker::new();
        let k = sample_key();
        tracker.on_outbound_hello(k, "normal.bank.com.tr", 100, None);
        // ServerHello arrives
        assert!(tracker.on_inbound_tcp(k, false, true, false).is_none());
        // Subsequent RST (normal teardown) must NOT trigger DPI detection!
        assert!(tracker.on_inbound_tcp(k, true, false, false).is_none());
    }
}
