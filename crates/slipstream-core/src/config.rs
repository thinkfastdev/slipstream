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
    /// Android / userspace proxy strategy: split a single TLS ClientHello record into two valid
    /// RFC-compliant TLS Handshake records right across the SNI hostname.
    TlsRecordSplit,
    /// Android / rootless socket strategy: inject 1 out-of-band urgent byte (`MSG_OOB`) inside SNI
    /// combined with TCP fragmentation.
    OobSplit,
    /// Android / rootless socket strategy: send part 1 with low `IP_TTL` so it drops before server,
    /// send part 2 with normal TTL so it arrives first, then let kernel TCP retransmit part 1.
    DisorderTtl,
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

    pub const ANDROID_ESCALATION_ORDER: [DesyncStrategy; 5] = [
        DesyncStrategy::TlsRecordSplit,
        DesyncStrategy::DisorderTtl,
        DesyncStrategy::OobSplit,
        DesyncStrategy::MultiSplit,
        DesyncStrategy::SniSplit,
    ];

    pub fn next_escalation(self) -> Option<DesyncStrategy> {
        self.next_escalation_in(&Self::ESCALATION_ORDER)
    }

    pub fn next_escalation_in(self, order: &[DesyncStrategy]) -> Option<DesyncStrategy> {
        let idx = order.iter().position(|&s| s == self)?;
        order.get(idx + 1).copied()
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
            DesyncStrategy::TlsRecordSplit => "TLS Record Split (Recommended)",
            DesyncStrategy::OobSplit => "OOB Urgent + Split",
            DesyncStrategy::DisorderTtl => "Disorder Low-TTL (Rootless)",
        }
    }

    pub fn as_id(self) -> &'static str {
        match self {
            DesyncStrategy::SniSplit => "sni_split",
            DesyncStrategy::SniDisorder => "sni_disorder",
            DesyncStrategy::MultiSplit => "multi_split",
            DesyncStrategy::FakeTtlDisorder => "fake_ttl_disorder",
            DesyncStrategy::FakeBadSeqSplit => "fake_bad_seq_split",
            DesyncStrategy::FakeBadSumSplit => "fake_bad_sum_split",
            DesyncStrategy::FakeTtlSplit => "fake_ttl_split",
            DesyncStrategy::TlsRecordSplit => "tls_record_split",
            DesyncStrategy::OobSplit => "oob_split",
            DesyncStrategy::DisorderTtl => "disorder_ttl",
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
    Turkcell,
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
    /// Fallback TTL used for Fake TTL / Disorder TTL strategies when hop distance is unknown.
    pub fake_ttl: u8,
    /// Automatically compute safe per-server TTL from inbound SYN-ACK hop count (Windows WinDivert).
    pub auto_ttl: bool,
    /// Local dashboard listen address (Windows).
    pub dashboard_addr: String,
    /// Seed safe starter list for commonly blocked apps in Selective mode.
    pub use_starter_list: bool,
    /// Domains that must NEVER be touched (strict passthrough).
    pub whitelist: Vec<String>,
    /// Domains forced into bypass regardless of mode.
    pub manual_bypass: Vec<String>,
    /// Android package names excluded from the local VPN tunnel (banking, e-Devlet, games).
    pub excluded_apps: Vec<String>,
    /// Android: block TCP/853 DoT so Android Private DNS falls back to Slipstream DoH cleanly.
    pub block_dot_port_853: bool,
    /// Schema/migration version (2 = v1.2.1 Android safe defaults).
    pub config_version: u32,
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
            excluded_apps: default_android_excluded_apps(),
            block_dot_port_853: false,
            config_version: 3,
        }
    }
}

impl AppConfig {
    pub fn android_default() -> Self {
        Self {
            bypass_mode: BypassMode::Selective,
            default_strategy: DesyncStrategy::TlsRecordSplit,
            fake_ttl: 4,
            auto_ttl: false,
            whitelist: default_android_safe_whitelist(),
            block_dot_port_853: true,
            config_version: 3,
            ..Self::default()
        }
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        Self::load_or_create_with_default(path, AppConfig::default)
    }

    pub fn load_or_create_with_default<F>(path: &Path, default_fn: F) -> Result<Self>
    where
        F: FnOnce() -> Self,
    {
        if path.is_file() {
            let text = fs::read_to_string(path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let cfg: AppConfig = toml::from_str(&text)
                .with_context(|| format!("Invalid TOML in {}", path.display()))?;
            Ok(cfg)
        } else {
            let cfg = default_fn();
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
            IspPreset::Superonline | IspPreset::Turkcell => {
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

    /// Mobile-optimized ISP presets using rootless socket-level strategies.
    pub fn apply_android_isp_preset(&mut self, preset: IspPreset) {
        self.isp_preset = preset;
        self.auto_hostlist = true;
        self.selective_quic_drop = true;
        self.doh_enabled = true;
        self.auto_ttl = false;
        match preset {
            IspPreset::Auto | IspPreset::TurkTelekom => {
                self.default_strategy = DesyncStrategy::TlsRecordSplit;
                self.doh_provider = "cloudflare".into();
                self.fake_ttl = 5;
            }
            IspPreset::Superonline | IspPreset::Turkcell => {
                self.default_strategy = DesyncStrategy::TlsRecordSplit;
                self.doh_provider = "adguard".into();
                self.fake_ttl = 4;
            }
            IspPreset::TurkNet => {
                self.default_strategy = DesyncStrategy::TlsRecordSplit;
                self.doh_provider = "cloudflare".into();
                self.fake_ttl = 5;
            }
            IspPreset::VodafoneKablonet => {
                self.default_strategy = DesyncStrategy::TlsRecordSplit;
                self.doh_provider = "adguard".into();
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
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }
}

/// Portable base directory: always next to executable so users can move the folder anywhere.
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
        "cloudflare-ech.com",
        "roblox.com",
        "rbxcdn.com",
        "rbx.com",
        "rbxtrk.com",
        "rbxinfra.net",
        "robloxlabs.com",
        "wattpad.com",
        "imgur.com",
        "i.imgur.com",
        "pastebin.com",
        "4chan.org",
        "4cdn.org",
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

/// Mobile-safe whitelist: banking, government, DoH, plus core Android/Google/messaging
/// infrastructure that should always stay untouched at 0 ms overhead.
pub fn default_android_safe_whitelist() -> Vec<String> {
    let mut list = default_safe_whitelist();
    for extra in [
        "google.com",
        "google.com.tr",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "ggpht.com",
        "gvt1.com",
        "gvt2.com",
        "android.com",
        "youtube.com",
        "googlevideo.com",
        "ytimg.com",
        "whatsapp.net",
        "whatsapp.com",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
    ] {
        list.push(extra.to_string());
    }
    list
}

/// Turkish banking, government, and payment Android package IDs excluded from VPN by default
/// so they bypass the TUN interface with 0 ms overhead and zero SSL-pinning interference.
pub fn default_android_excluded_apps() -> Vec<String> {
    [
        "tr.gov.turkiye.edevlet.kapisi",
        "com.ziraat.ziraatmobil",
        "com.pozitron.iscep",
        "com.garanti.cepsubesi",
        "com.ykb.android",
        "com.akbank.android.apps.akbank_direkt",
        "com.vakifbank.mobile",
        "com.tmobtech.halkbank",
        "com.finansbank.mobile.cepsube",
        "com.enpara.cep",
        "com.intertech.mobilemoneytransfer.activity",
        "com.mobillium.papara",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}
