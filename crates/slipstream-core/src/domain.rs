use std::collections::HashSet;
use std::path::PathBuf;

use chrono::Utc;
use parking_lot::RwLock;

use crate::config::{
    default_starter_domains, AppConfig, BypassMode, DesyncStrategy, LearnedRule, LearnedRulesFile,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainDecision {
    /// Explicitly whitelisted — NEVER touch and NEVER auto-learn.
    Whitelist,
    /// Active bypass with specific strategy.
    Bypass(DesyncStrategy),
    /// Normal site — 100% untouched passthrough (monitored passively for DPI blocks).
    Passthrough,
}

const SHARED_HOST_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "cloudfront.net",
    "cloudflare.net",
    "cloudflare.com",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaized.net",
    "fastly.net",
    "fastlylb.net",
    "azureedge.net",
    "azurewebsites.net",
    "googleusercontent.com",
    "googleapis.com",
    "gstatic.com",
    "github.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "s3.amazonaws.com",
    "r2.dev",
    "b-cdn.net",
    "edgekey.net",
    "edgesuite.net",
];

const TWO_PART_TLDS: &[&str] = &[
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "web.tr", "biz.tr", "info.tr",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "com.br", "co.jp", "co.kr", "com.mx",
    "com.sg", "com.tw", "com.hk", "com.ua", "co.in", "co.il", "co.za", "co.nz",
];

pub struct DomainManager {
    rules_path: PathBuf,
    escalation_order: &'static [DesyncStrategy],
    inner: RwLock<DomainTables>,
}

struct DomainTables {
    whitelist: HashSet<String>,
    manual_bypass: HashSet<String>,
    starter: HashSet<String>,
    learned: LearnedRulesFile,
    bypass_mode: BypassMode,
    default_strategy: DesyncStrategy,
    use_starter_list: bool,
}

impl DomainManager {
    pub fn new(cfg: &AppConfig, rules_path: PathBuf) -> Self {
        Self::new_with_escalation_order(cfg, rules_path, &DesyncStrategy::ESCALATION_ORDER)
    }

    pub fn new_with_escalation_order(
        cfg: &AppConfig,
        rules_path: PathBuf,
        escalation_order: &'static [DesyncStrategy],
    ) -> Self {
        let learned = LearnedRulesFile::load_or_default(&rules_path);
        let tables = DomainTables {
            whitelist: cfg.whitelist.iter().map(|s| normalize_raw(s)).collect(),
            manual_bypass: cfg.manual_bypass.iter().map(|s| normalize_raw(s)).collect(),
            starter: default_starter_domains()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            learned,
            bypass_mode: cfg.bypass_mode,
            default_strategy: cfg.default_strategy,
            use_starter_list: cfg.use_starter_list,
        };
        Self {
            rules_path,
            escalation_order,
            inner: RwLock::new(tables),
        }
    }

    pub fn sync_from_config(&self, cfg: &AppConfig) {
        let mut g = self.inner.write();
        g.whitelist = cfg.whitelist.iter().map(|s| normalize_raw(s)).collect();
        g.manual_bypass = cfg.manual_bypass.iter().map(|s| normalize_raw(s)).collect();
        g.bypass_mode = cfg.bypass_mode;
        g.default_strategy = cfg.default_strategy;
        g.use_starter_list = cfg.use_starter_list;
    }

    pub fn decide(&self, host: &str) -> DomainDecision {
        let host = normalize_raw(host);
        if host.is_empty() {
            return DomainDecision::Passthrough;
        }
        let g = self.inner.read();

        // 1. Whitelist ALWAYS wins (banking, government, DoH, user exclusions).
        if matches_suffix_set(&host, &g.whitelist) {
            return DomainDecision::Whitelist;
        }

        // 2. Per-domain learned or custom strategy.
        if let Some(rule) = find_learned_rule(&host, &g.learned) {
            return DomainDecision::Bypass(rule.strategy);
        }

        // 3. Manual bypass list.
        if matches_suffix_set(&host, &g.manual_bypass) {
            return DomainDecision::Bypass(g.default_strategy);
        }

        // 4. Universal mode: apply default safe strategy to all non-whitelisted domains immediately.
        if g.bypass_mode == BypassMode::Universal {
            return DomainDecision::Bypass(g.default_strategy);
        }

        // 5. Selective mode: starter list if enabled, else untouched passthrough.
        if g.use_starter_list && matches_suffix_set(&host, &g.starter) {
            return DomainDecision::Bypass(g.default_strategy);
        }

        DomainDecision::Passthrough
    }

    pub fn record_hit(&self, host: &str) {
        let key = safe_auto_learn_key(host);
        if let Some(mut g) = self.inner.try_write() {
            if let Some(rule) = g.learned.rules.get_mut(&key) {
                rule.hits += 1;
            }
        }
    }

    /// Promote a domain into Auto-Hostlist, or escalate its strategy if it still encountered
    /// a DPI block with the current strategy.
    pub fn learn_or_escalate(
        &self,
        host: &str,
        reason: &str,
    ) -> Option<(String, DesyncStrategy, bool)> {
        let host_clean = normalize_raw(host);
        if host_clean.is_empty() {
            return None;
        }
        let mut g = self.inner.write();
        if matches_suffix_set(&host_clean, &g.whitelist) {
            return None;
        }

        let key = safe_auto_learn_key(&host_clean);
        let default_strategy = g.default_strategy;

        let (strategy, was_new) = if let Some(existing) = g.learned.rules.get_mut(&key) {
            existing.failures += 1;
            if let Some(next) = existing.strategy.next_escalation_in(self.escalation_order) {
                existing.strategy = next;
                existing.reason = format!("escalated: {}", reason);
                (next, false)
            } else {
                return None;
            }
        } else {
            let already_tried_default = g.bypass_mode == BypassMode::Universal
                || (g.use_starter_list && matches_suffix_set(&host_clean, &g.starter))
                || matches_suffix_set(&host_clean, &g.manual_bypass);

            let initial_strategy = if already_tried_default {
                default_strategy
                    .next_escalation_in(self.escalation_order)
                    .unwrap_or(default_strategy)
            } else {
                default_strategy
            };

            g.learned.rules.insert(
                key.clone(),
                LearnedRule {
                    domain: key.clone(),
                    strategy: initial_strategy,
                    reason: reason.to_string(),
                    learned_at: Utc::now(),
                    hits: 1,
                    failures: 0,
                },
            );
            (initial_strategy, true)
        };

        let _ = g.learned.save(&self.rules_path);
        Some((key, strategy, was_new))
    }

    pub fn set_domain_strategy(&self, domain: &str, strategy: DesyncStrategy) -> bool {
        let key = normalize_raw(domain);
        if key.is_empty() {
            return false;
        }
        let mut g = self.inner.write();
        g.whitelist.remove(&key);
        let entry = g
            .learned
            .rules
            .entry(key.clone())
            .or_insert_with(|| LearnedRule {
                domain: key.clone(),
                strategy,
                reason: "manual".into(),
                learned_at: Utc::now(),
                hits: 0,
                failures: 0,
            });
        entry.strategy = strategy;
        entry.reason = "manual".into();
        let _ = g.learned.save(&self.rules_path);
        true
    }

    pub fn remove_learned(&self, domain: &str) -> bool {
        let key = normalize_raw(domain);
        let mut g = self.inner.write();
        let removed = g.learned.rules.remove(&key).is_some();
        if removed {
            let _ = g.learned.save(&self.rules_path);
        }
        removed
    }

    pub fn clear_learned(&self) {
        let mut g = self.inner.write();
        g.learned.rules.clear();
        let _ = g.learned.save(&self.rules_path);
    }

    pub fn add_to_whitelist(&self, domain: &str) {
        let key = normalize_raw(domain);
        if key.is_empty() {
            return;
        }
        let mut g = self.inner.write();
        g.learned.rules.remove(&key);
        g.manual_bypass.remove(&key);
        g.whitelist.insert(key);
        let _ = g.learned.save(&self.rules_path);
    }

    pub fn snapshot_learned(&self) -> Vec<LearnedRule> {
        let g = self.inner.read();
        g.learned.rules.values().cloned().collect()
    }

    pub fn learned_count(&self) -> usize {
        self.inner.read().learned.rules.len()
    }
}

pub fn normalize_raw(s: &str) -> String {
    s.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn safe_auto_learn_key(host: &str) -> String {
    let h = normalize_raw(host);
    let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return h;
    }

    if SHARED_HOST_SUFFIXES
        .iter()
        .any(|suf| h == *suf || h.ends_with(&format!(".{}", suf)))
    {
        return h;
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if TWO_PART_TLDS.contains(&last_two.as_str()) {
        if labels.len() >= 3 {
            return format!(
                "{}.{}.{}",
                labels[labels.len() - 3],
                labels[labels.len() - 2],
                labels[labels.len() - 1]
            );
        }
        return h;
    }

    last_two
}

fn matches_suffix_set(host: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(host) {
        return true;
    }
    let mut rem = host;
    while let Some(dot) = rem.find('.') {
        rem = &rem[dot + 1..];
        if set.contains(rem) {
            return true;
        }
    }
    false
}

fn find_learned_rule<'a>(host: &str, file: &'a LearnedRulesFile) -> Option<&'a LearnedRule> {
    if file.rules.is_empty() {
        return None;
    }
    if let Some(r) = file.rules.get(host) {
        return Some(r);
    }
    let mut rem = host;
    while let Some(dot) = rem.find('.') {
        rem = &rem[dot + 1..];
        if let Some(r) = file.rules.get(rem) {
            return Some(r);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_auto_learn_respects_cdns_and_tr_tlds() {
        assert_eq!(safe_auto_learn_key("gateway.discord.gg"), "discord.gg");
        assert_eq!(
            safe_auto_learn_key("https://boards.4chan.org/g/"),
            "4chan.org"
        );
        assert_eq!(safe_auto_learn_key("sub.example.com.tr"), "example.com.tr");
        assert_eq!(safe_auto_learn_key("myblog.pages.dev"), "myblog.pages.dev");
        assert_eq!(
            safe_auto_learn_key("d12345.cloudfront.net"),
            "d12345.cloudfront.net"
        );
    }

    #[test]
    fn whitelist_always_overrides_universal_and_selective() {
        let mut cfg = AppConfig::default();
        cfg.bypass_mode = BypassMode::Universal;
        cfg.whitelist.push("ziraatbank.com.tr".into());
        cfg.manual_bypass.push("ziraatbank.com.tr".into());
        let tmp = std::env::temp_dir().join("slipstream_core_test_rules_wl.json");
        let _ = std::fs::remove_file(&tmp);

        let mgr = DomainManager::new(&cfg, tmp.clone());
        assert_eq!(
            mgr.decide("sub.ziraatbank.com.tr"),
            DomainDecision::Whitelist
        );
        assert!(mgr
            .learn_or_escalate("sub.ziraatbank.com.tr", "test")
            .is_none());
        assert_eq!(
            mgr.decide("boards.4chan.org"),
            DomainDecision::Bypass(DesyncStrategy::FakeTtlDisorder)
        );

        cfg.bypass_mode = BypassMode::Selective;
        mgr.sync_from_config(&cfg);
        assert_eq!(mgr.decide("google.com"), DomainDecision::Passthrough);
        assert_eq!(
            mgr.decide("gateway.discord.gg"),
            DomainDecision::Bypass(DesyncStrategy::FakeTtlDisorder)
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn android_escalation_order_steps_through_rootless_strategies() {
        let mut cfg = AppConfig::android_default();
        cfg.bypass_mode = BypassMode::Universal;
        let tmp = std::env::temp_dir().join("slipstream_core_test_android_esc.json");
        let _ = std::fs::remove_file(&tmp);

        let mgr = DomainManager::new_with_escalation_order(
            &cfg,
            tmp.clone(),
            &DesyncStrategy::ANDROID_ESCALATION_ORDER,
        );
        // Default is TlsRecordSplit; first escalation in Universal mode moves to DisorderTtl.
        let (_, s1, was_new) = mgr
            .learn_or_escalate("discord.com", "fast_rst")
            .expect("must escalate");
        assert!(was_new);
        assert_eq!(s1, DesyncStrategy::DisorderTtl);

        let (_, s2, was_new2) = mgr
            .learn_or_escalate("discord.com", "fast_rst")
            .expect("must escalate again");
        assert!(!was_new2);
        assert_eq!(s2, DesyncStrategy::OobSplit);

        let _ = std::fs::remove_file(&tmp);
    }
}
