use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use parking_lot::RwLock;
use reqwest::Client;

use crate::config::{all_doh_providers, DohProvider};

const CACHE_MAX_ENTRIES: usize = 4096;
const MIN_CACHE_TTL_SECS: u64 = 30;
const MAX_CACHE_TTL_SECS: u64 = 3600;

#[derive(Clone)]
struct CachedDnsReply {
    wire_body: Vec<u8>,
    resolved_ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// High-speed cached DNS-over-HTTPS resolver with automatic multi-provider failover
/// (Cloudflare, Quad9, AdGuard, Google) and pinned bootstrap IPs so it never loops on UDP/53.
pub struct DnsResolver {
    client: Client,
    provider: RwLock<DohProvider>,
    cache: DashMap<(String, u16), CachedDnsReply>,
}

impl DnsResolver {
    pub fn new(provider: DohProvider) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_millis(1600))
            .connect_timeout(Duration::from_millis(1200))
            .pool_max_idle_per_host(8)
            .resolve(
                "cloudflare-dns.com",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            )
            .resolve(
                "dns.quad9.net",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443),
            )
            .resolve(
                "dns.adguard-dns.com",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)), 443),
            )
            .resolve(
                "dns.google",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
            )
            .build()?;

        Ok(Self {
            client,
            provider: RwLock::new(provider),
            cache: DashMap::with_capacity(512),
        })
    }

    pub fn set_provider(&self, provider: DohProvider) {
        let mut p = self.provider.write();
        if p.url != provider.url {
            *p = provider;
            self.cache.clear();
        }
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    pub fn active_provider(&self) -> DohProvider {
        self.provider.read().clone()
    }

    /// Probe all DoH providers sequentially/quickly and stick to the fastest reachable one.
    /// Useful right after VPN start or Wi-Fi <-> 4G/5G handoff so a blocked ISP primary never stalls DNS.
    pub async fn select_fastest_working(&self) -> Option<(DohProvider, u64)> {
        let providers = all_doh_providers();
        let mut best: Option<(DohProvider, u64)> = None;
        for prov in providers {
            if let Some(ms) = self.probe_provider(&prov).await {
                if best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                    best = Some((prov, ms));
                }
            }
        }
        if let Some((ref winner, _)) = best {
            let mut p = self.provider.write();
            *p = winner.clone();
        }
        best
    }

    /// Probe a specific DoH provider with a tiny `example.com` A query and return latency in ms.
    pub async fn probe_provider(&self, provider: &DohProvider) -> Option<u64> {
        let probe_query = build_minimal_dns_query("example.com");
        let t0 = Instant::now();
        let resp = self
            .client
            .post(&provider.url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(probe_query)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.bytes().await.ok()?;
        if body.len() >= 12 {
            Some(t0.elapsed().as_millis() as u64)
        } else {
            None
        }
    }

    /// Resolve a domain name to IPv4/IPv6 addresses via DoH (handy for Android Auto-Tune).
    pub async fn resolve_host_ips(&self, domain: &str) -> Vec<IpAddr> {
        let query = build_minimal_dns_query(domain);
        match self.resolve_wire(&query).await {
            Some((_, _, ips, _)) => ips,
            None => Vec::new(),
        }
    }

    pub fn should_intercept(&self, dns_wire: &[u8]) -> bool {
        let Some((qname, qtype)) = parse_dns_question(dns_wire) else {
            return false;
        };
        if !matches!(qtype, 1 | 28 | 65 | 64 | 5) {
            return false;
        }
        if !qname.contains('.') {
            return false;
        }
        let local_suffixes = [
            ".local",
            ".lan",
            ".home",
            ".home.arpa",
            ".arpa",
            ".internal",
            ".localdomain",
            ".corp",
            ".intranet",
            ".mshome.net",
        ];
        if local_suffixes.iter().any(|s| qname.ends_with(s)) {
            return false;
        }
        if matches!(
            qname.as_str(),
            "cloudflare-dns.com" | "dns.quad9.net" | "dns.adguard-dns.com" | "dns.google"
        ) {
            return false;
        }
        true
    }

    /// Resolve a raw DNS wire query via cache or RFC 8484 DoH POST with automatic failover.
    pub async fn resolve_wire(
        &self,
        query_wire: &[u8],
    ) -> Option<(Vec<u8>, Option<String>, Vec<IpAddr>, bool)> {
        if query_wire.len() < 12 {
            return None;
        }
        let txid = [query_wire[0], query_wire[1]];
        let question = parse_dns_question(query_wire);

        if let Some((ref qname, qtype)) = question {
            let cache_key = (qname.clone(), qtype);
            if let Some(cached) = self.cache.get(&cache_key) {
                if cached.expires_at > Instant::now() {
                    let mut reply = cached.wire_body.clone();
                    if reply.len() >= 2 {
                        reply[0] = txid[0];
                        reply[1] = txid[1];
                    }
                    return Some((
                        reply,
                        Some(qname.clone()),
                        cached.resolved_ips.clone(),
                        true,
                    ));
                }
            }
        }

        let primary = self.provider.read().clone();
        let mut candidates = vec![primary.clone()];
        for alt in all_doh_providers() {
            if alt.url != primary.url {
                candidates.push(alt);
            }
        }

        let mut reply_wire = None;
        let mut winning_provider: Option<DohProvider> = None;
        for cand in candidates {
            if let Ok(resp) = self
                .client
                .post(&cand.url)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(query_wire.to_vec())
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(bytes) = resp.bytes().await {
                        if bytes.len() >= 12 {
                            reply_wire = Some(bytes.to_vec());
                            winning_provider = Some(cand);
                            break;
                        }
                    }
                }
            }
        }

        // Sticky failover: if primary failed and a fallback succeeded, promote the working
        // provider immediately so subsequent DNS queries don't stall waiting on a dead primary!
        if let Some(winner) = winning_provider {
            if winner.url != primary.url {
                *self.provider.write() = winner;
            }
        }

        let mut reply_wire = reply_wire?;
        reply_wire[0] = txid[0];
        reply_wire[1] = txid[1];

        let (ips, min_ttl) = extract_dns_answers(&reply_wire);

        if let Some((ref qname, qtype)) = question {
            if self.cache.len() > CACHE_MAX_ENTRIES {
                let now = Instant::now();
                self.cache.retain(|_, v| v.expires_at > now);
            }
            let ttl_secs = (min_ttl as u64).clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
            let mut stored = reply_wire.clone();
            stored[0] = 0;
            stored[1] = 0;
            self.cache.insert(
                (qname.clone(), qtype),
                CachedDnsReply {
                    wire_body: stored,
                    resolved_ips: ips.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
            );
        }

        Some((reply_wire, question.map(|(n, _)| n), ips, false))
    }
}

pub fn build_minimal_dns_query(domain: &str) -> Vec<u8> {
    let mut msg = vec![
        0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

pub fn parse_dns_question(msg: &[u8]) -> Option<(String, u16)> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, next_pos) = read_dns_name(msg, 12, 0)?;
    if next_pos + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[next_pos], msg[next_pos + 1]]);
    Some((name.to_ascii_lowercase(), qtype))
}

pub fn extract_dns_answers(msg: &[u8]) -> (Vec<IpAddr>, u32) {
    let mut ips = Vec::new();
    let mut min_ttl = 300u32;

    if msg.len() < 12 {
        return (ips, min_ttl);
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        let Some((_, next)) = read_dns_name(msg, pos, 0) else {
            return (ips, min_ttl);
        };
        if next + 4 > msg.len() {
            return (ips, min_ttl);
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some((_, next)) = read_dns_name(msg, pos, 0) else {
            break;
        };
        if next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let ttl = u32::from_be_bytes([msg[next + 4], msg[next + 5], msg[next + 6], msg[next + 7]]);
        let rdlen = u16::from_be_bytes([msg[next + 8], msg[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > msg.len() {
            break;
        }
        if ttl > 0 && ttl < min_ttl {
            min_ttl = ttl;
        }
        match (rtype, rdlen) {
            (1, 4) => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    msg[rdata_start],
                    msg[rdata_start + 1],
                    msg[rdata_start + 2],
                    msg[rdata_start + 3],
                )));
            }
            (28, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&msg[rdata_start..rdata_end]);
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
            _ => {}
        }
        pos = rdata_end;
    }

    (ips, min_ttl)
}

fn read_dns_name(msg: &[u8], mut pos: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 8 {
        return None;
    }
    let mut labels = Vec::new();
    let jumped = false;
    let mut end_pos = pos;

    while pos < msg.len() {
        let len = msg[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Some((labels.join("."), end_pos));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
            }
            let (suffix, _) = read_dns_name(msg, ptr, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            return Some((labels.join("."), end_pos));
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos..pos + llen]).ok()?;
        labels.push(label.to_string());
        pos += llen;
        if !jumped {
            end_pos = pos;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg
    }

    #[test]
    fn parses_dns_question_and_filters_lan_names() {
        let provider = all_doh_providers().remove(0);
        let resolver = DnsResolver::new(provider).unwrap();

        let q_discord = build_dns_query("Discord.COM", 1);
        assert_eq!(
            parse_dns_question(&q_discord),
            Some(("discord.com".into(), 1))
        );
        assert!(resolver.should_intercept(&q_discord));

        assert!(!resolver.should_intercept(&build_dns_query("nas.local", 1)));
        assert!(!resolver.should_intercept(&build_dns_query("router", 1)));
        assert!(!resolver.should_intercept(&build_dns_query("cloudflare-dns.com", 1)));
        assert!(!resolver.should_intercept(&build_dns_query("dns.adguard-dns.com", 1)));
    }

    #[test]
    fn extracts_ipv4_answer_and_ttl() {
        let mut msg = build_dns_query("discord.com", 1);
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[7] = 1;
        msg.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 162, 159, 135,
            232,
        ]);
        let (ips, ttl) = extract_dns_answers(&msg);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232))]);
        assert_eq!(ttl, 120);
    }
}
