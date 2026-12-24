use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassMode {
    /// Applies safe desync to all non-whitelisted HTTPS/HTTP traffic so any blocked site or CDN
    /// works on the very first click without waiting for an initial reset.
    Universal,
    /// Leaves unlisted sites completely untouched and only bypasses starter, manual, and
    /// auto-learned (Auto-Hostlist) domains.
    Selective,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesyncStrategy {
    /// Split TLS ClientHello TCP payload cleanly across the SNI hostname.
    SniSplit,
    /// Send the second TCP segment (post-SNI) before the first segment (out-of-order).
    SniDisorder,
    /// Split TLS ClientHello into 3 valid TCP segments (breaks TLS record header + SNI middle).
    MultiSplit,
    /// Send a hop-safe low-TTL fake ClientHello followed by an out-of-order split real ClientHello.
    /// Highly effective on Türk Telekom and Superonline; automatically skips fake packet on nearby servers.
    FakeTtlDisorder,
    /// Send an out-of-window fake ClientHello (bad TCP seq) followed by split real ClientHello.
    FakeBadSeqSplit,
    /// Send a bad-checksum fake ClientHello followed by split real ClientHello.
    FakeBadSumSplit,
    /// Send a low-TTL fake ClientHello followed by in-order split real ClientHello.
    FakeTtlSplit,
}

impl DesyncStrategy {
    pub const ESCALATION_ORDER: [DesyncStrategy; 7] = [
        DesyncStrategy::SniSplit,
        DesyncStrategy::SniDisorder,
        DesyncStrategy::MultiSplit,
        DesyncStrategy::FakeTtlDisorder,
        DesyncStrategy::FakeBadSeqSplit,
        DesyncStrategy::FakeBadSumSplit,
        DesyncStrategy::FakeTtlSplit,
    ];

    pub fn next_escalation(self) -> Option<DesyncStrategy> {
        let idx = Self::ESCALATION_ORDER.iter().position(|&s| s == self)?;
        Self::ESCALATION_ORDER.get(idx + 1).copied()
    }

    pub fn label(self) -> &'static str {
        match self {
            DesyncStrategy::SniSplit => "SNI Split (Safest)",
            DesyncStrategy::SniDisorder => "SNI Disorder (Out of Order)",
            DesyncStrategy::MultiSplit => "Multi Split (Header + SNI)",
            DesyncStrategy::FakeTtlDisorder => "Fake Auto-TTL + Disorder (Recommended)",
            DesyncStrategy::FakeBadSeqSplit => "Fake BadSeq + Split",
            DesyncStrategy::FakeBadSumSplit => "Fake BadSum + Split",
            DesyncStrategy::FakeTtlSplit => "Fake TTL + Split",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IspPreset {
    Auto,
    TurkTelekom,
    Superonline,
    TurkNet,
    VodafoneKablonet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohProvider {
    pub name: String,
    pub label: String,
    pub url: String,
    pub bootstrap_ip: String,
}

pub fn all_doh_providers() -> Vec<DohProvider> {
    vec![
        DohProvider {
            name: "cloudflare".into(),
            label: "Cloudflare (1.1.1.1)".into(),
            url: "https://cloudflare-dns.com/dns-query".into(),
            bootstrap_ip: "1.1.1.1".into(),
        },
        DohProvider {
            name: "quad9".into(),
            label: "Quad9 (9.9.9.9)".into(),
            url: "https://dns.quad9.net/dns-query".into(),
            bootstrap_ip: "9.9.9.9".into(),
        },
        DohProvider {
            name: "adguard".into(),
            label: "AdGuard (94.140.14.14)".into(),
            url: "https://dns.adguard-dns.com/dns-query".into(),
            bootstrap_ip: "94.140.14.14".into(),
        },
        DohProvider {
            name: "google".into(),
            label: "Google (8.8.8.8)".into(),
            url: "https://dns.google/dns-query".into(),
            bootstrap_ip: "8.8.8.8".into(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Enable/disable DPI bypass engine on startup.
    pub enabled: bool,
    /// Universal (all non-whitelisted traffic works on first click) or Selective (Auto-Hostlist only).
    pub bypass_mode: BypassMode,
    /// Active ISP preset name for display & quick setup.
    pub isp_preset: IspPreset,
    /// Automatically detect DPI blocks (fast RST / ClientHello retransmission) and learn/escalate domains.
    pub auto_hostlist: bool,
    /// Drop outbound UDP/443 QUIC Initial packets so browsers use desynced TCP/TLS cleanly.
    pub selective_quic_drop: bool,
    /// Intercept outbound plaintext UDP/53 DNS and forward over encrypted DoH.
    pub doh_enabled: bool,
    /// Preferred DoH provider name ("cloudflare", "quad9", "adguard", "google").
    pub doh_provider: String,
    /// Default strategy for newly learned, starter, or Universal-mode traffic.
    pub default_strategy: DesyncStrategy,
    /// Fallback TTL used for Fake TTL strategies when hop distance is unknown.
    pub fake_ttl: u8,
    /// Automatically compute safe per-server TTL from inbound SYN-ACK hop count so nearby servers are never polluted.
    pub auto_ttl: bool,
    /// Local dashboard listen address.
    pub dashboard_addr: String,
    /// Seed safe starter list for commonly blocked apps in Selective mode.
    pub use_starter_list: bool,
    /// Domains that must NEVER be touched (strict passthrough).
    pub whitelist: Vec<String>,
    /// Domains forced into bypass regardless of mode.
    pub manual_bypass: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bypass_mode: BypassMode::Universal,
            isp_preset: IspPreset::Auto,
            auto_hostlist: true,
            selective_quic_drop: true,
            doh_enabled: true,
            doh_provider: "cloudflare".to_string(),
            default_strategy: DesyncStrategy::FakeTtlDisorder,
            fake_ttl: 5,
            auto_ttl: true,
            dashboard_addr: "127.0.0.1:17777".to_string(),
            use_starter_list: true,
            whitelist: default_safe_whitelist(),
            manual_bypass: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.is_file() {
            let text = fs::read_to_string(path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let cfg: AppConfig = toml::from_str(&text)
                .with_context(|| format!("Invalid TOML in {}", path.display()))?;
            Ok(cfg)
        } else {
            let cfg = AppConfig::default();
            cfg.save(path)?;
            Ok(cfg)
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, text).with_context(|| format!("Failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn apply_isp_preset(&mut self, preset: IspPreset) {
        self.isp_preset = preset;
        self.auto_hostlist = true;
        self.selective_quic_drop = true;
        self.doh_enabled = true;
        self.auto_ttl = true;
        match preset {
            IspPreset::Auto | IspPreset::TurkTelekom => {
                self.default_strategy = DesyncStrategy::FakeTtlDisorder;
                self.doh_provider = "cloudflare".into();
                self.fake_ttl = 5;
            }
            IspPreset::Superonline => {
                self.default_strategy = DesyncStrategy::FakeTtlDisorder;
                self.doh_provider = "adguard".into();
                self.fake_ttl = 4;
            }
            IspPreset::TurkNet => {
                self.default_strategy = DesyncStrategy::SniDisorder;
                self.doh_provider = "cloudflare".into();
                self.fake_ttl = 5;
            }
            IspPreset::VodafoneKablonet => {
                self.default_strategy = DesyncStrategy::FakeTtlDisorder;
                self.doh_provider = "cloudflare".into();
                self.fake_ttl = 5;
            }
        }
    }

    pub fn active_doh_provider(&self) -> DohProvider {
        let name = self.doh_provider.to_lowercase();
        all_doh_providers()
            .into_iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| all_doh_providers().remove(0))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedRule {
    pub domain: String,
    pub strategy: DesyncStrategy,
    pub reason: String,
    pub learned_at: DateTime<Utc>,
    pub hits: u64,
    pub failures: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LearnedRulesFile {
    pub rules: BTreeMap<String, LearnedRule>,
}

impl LearnedRulesFile {
    pub fn load_or_default(path: &Path) -> Self {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<LearnedRulesFile>(&text) {
                return parsed;
            }
        }
        Self::default()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }
}

/// Portable base directory: always next to `Slipstream.exe` so users can move the folder anywhere.
pub fn portable_base_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub fn app_data_paths() -> (PathBuf, PathBuf, PathBuf) {
    let base = portable_base_dir();
    (
        base.join("config.toml"),
        base.join("rules.json"),
        base.join("slipstream.log"),
    )
}

/// Starter list for commonly blocked services (used in Selective mode).
pub fn default_starter_domains() -> &'static [&'static str] {
    &[
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discord.co",
        "discordcdn.com",
        "discordstatus.com",
        "dis.gd",
        "roblox.com",
        "rbxcdn.com",
        "rbx.com",
        "rbxtrk.com",
        "rbxinfra.net",
        "robloxlabs.com",
        "wattpad.com",
        "imgur.com",
        "pastebin.com",
    ]
}

/// Sensitive banking, government, and DoH endpoints that must always remain untouched.
pub fn default_safe_whitelist() -> Vec<String> {
    [
        "turkiye.gov.tr",
        "gib.gov.tr",
        "ziraatbank.com.tr",
        "isbank.com.tr",
        "garantibbva.com.tr",
        "yapikredi.com.tr",
        "akbank.com",
        "vakifbank.com.tr",
        "halkbank.com.tr",
        "enpara.com",
        "qnbfinansbank.com",
        "denizbank.com",
        "papara.com",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "dns.adguard-dns.com",
        "dns.google",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}
