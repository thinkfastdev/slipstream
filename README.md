<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="Slipstream: Adaptive DPI bypass for Windows" src="assets/banner-light.svg" width="420">
</picture>

<p>
  <a href="https://github.com/thinkfastdev/slipstream/releases/latest"><img src="https://img.shields.io/github/v/release/thinkfastdev/slipstream?style=flat-square&color=047857&label=release" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-374151?style=flat-square" alt="MIT License"></a>
</p>

A portable Windows DPI bypass tool written in Rust, built on WinDivert 2.2.

Slipstream splits outbound TLS handshakes (including two-segment Post-Quantum `ClientHello` packets), calibrates fake-packet TTL from inbound `SYN-ACK` hop counts, drops forged passive-DPI `RST` packets, and resolves plaintext UDP/53 queries over failover DoH without modifying Windows network settings. Banking, government, and DoH endpoints stay whitelisted and untouched.

## Quick start

1. Download `Slipstream-v1.1.1-win64.zip` from [Releases](https://github.com/thinkfastdev/slipstream/releases/latest) and extract it anywhere.
2. Close any other DPI tool (GoodbyeDPI, Zapret, Vol2Dpi, SplitWire) so WinDivert filters do not collide.
3. Run `Slipstream.exe` and approve the Administrator (UAC) prompt.
   - Flushes stale Windows DNS cache, sits in the system tray, and opens the local UI at `http://127.0.0.1:17777`.
   - **Universal Mode** is on by default so blocked sites, media CDNs, and desktop apps work on first visit while whitelisted domains stay untouched.
   - Use **Run Line Test (Auto-Tune)** to measure DoH latency and select a working strategy for your ISP, or pick a preset (**Auto**, **Türk Telekom**, **Superonline**, **TurkNet**, **Vodafone / Kablonet**).
   - Enable **Start automatically when Windows boots** inside the UI for silent logon startup without UAC prompts.

Running `Slipstream.exe` a second time opens the dashboard directly without prompting for UAC. Configuration (`config.toml`, `rules.json`, `slipstream.log`) lives next to the binary.

## How it works

```mermaid
flowchart LR
    App["Windows Apps"] --> Out["WinDivert Outbound"]

    Out -->|"UDP 53"| DoH["Cached Failover DoH"]
    Out -->|"UDP 443 QUIC"| Quic["Selective QUIC Drop"]
    Out -->|"TCP 80, 443, alt-HTTPS"| Tls["Single + PQ 2-Segment Parser"]

    Tls -->|"Whitelist / Selective"| Direct["Pass Untouched"]
    Tls -->|"Bypass"| Desync["Per-Domain Desync + Auto-TTL"]

    InSniff["Passive Inbound Observer"] -->|"SYN-ACK TTL"| Desync
    InSniff -->|"HTTP redirect"| AutoList["Auto-Hostlist"]
    RstGuard["Inbound RST Guard"] -->|"TTL mismatch"| DropRst["Drop Forged RST"]
    RstGuard --> AutoList
```

Slipstream opens three narrow WinDivert handles so games, voice UDP (`50000-65535`), LAN traffic, and inbound downloads stay in kernel space:

- **Outbound handle:** Inspects TCP payload packets on ports `80, 443, 8443, 2053, 2083, 2087, 2096`, UDP `443` (QUIC Initial), and UDP `53` (plaintext DNS). Handles both single-segment and two-segment Post-Quantum (`X25519MLKEM768`) `ClientHello` packets sent by Chrome, Edge, Brave, and Electron apps.
- **Passive inbound observer (`WINDIVERT_FLAG_SNIFF`):** Reads `SYN-ACK` TTLs to estimate server hop count before `ClientHello` is sent (`Auto-TTL` omits fake packets on servers `<= 4` hops away so nearby CDNs and portals never break), without holding or delaying inbound downloads.
- **Inbound `RST` guard:** Captures only inbound TCP `RST` packets on web ports and drops forged resets whose TTL diverges from the server's real `SYN-ACK` TTL.

## Strategies

Every strategy keeps the exact TCP stream byte length unchanged so OS sequence and ACK tracking never drifts. Auto-Hostlist escalates per domain if a softer strategy sees a fast `RST` or `ClientHello` retransmission.

| Strategy | Method | Notes |
| :--- | :--- | :--- |
| `sni_split` | In-order TCP split across the SNI hostname | Basic stateless DPI, highest server compatibility |
| `sni_disorder` | Post-SNI segment sent before the first segment | TurkNet, moderate stateful DPI |
| `multi_split` | 3-segment split across TLS record header and SNI | DPI inspecting the 5-byte TLS record header |
| `fake_ttl_disorder` *(default)* | Hop-safe Auto-TTL fake `ClientHello` + out-of-order split | Türk Telekom, Superonline, Vodafone, Kablonet |
| `fake_bad_seq_split` | Out-of-window fake `ClientHello` (`seq - 65536`) + split | Useful when TTL varies or NICs rewrite checksums |
| `fake_bad_sum_split` | Invalid TCP checksum fake `ClientHello` + split | Requires routers that forward bad-checksum packets |
| `fake_ttl_split` | Hop-safe low-TTL fake `ClientHello` + in-order split | Fallback where out-of-order segments are dropped |

## DNS-over-HTTPS

Plaintext UDP/53 queries are resolved over RFC 8484 DoH using pinned bootstrap IPs (no circular DNS lookups) and an in-memory TTL cache: Cloudflare (`1.1.1.1`), AdGuard (`94.140.14.14`), Quad9 (`9.9.9.9`), and Google (`8.8.8.8`). If the primary upstream fails or times out, Slipstream automatically falls back to a secondary provider. Local hostnames (`.local`, `.lan`, `.home`, `.arpa`, `.internal`, and single-label names) stay on local DNS.

## Limitations

- **Not a VPN:** Does not tunnel traffic through a remote server or hide your IP address.
- **IP blocks:** Cannot bypass strict destination IP blocks; use a WireGuard or WARP tunnel for IP-blocked hosts.
- **Kernel anti-cheat:** Loads the signed `WinDivert64.sys` driver. Some kernel anti-cheat systems (such as Riot Vanguard or FACEIT AC) flag active WinDivert drivers; exit Slipstream from the tray before launching those games if needed.

## Build from source

Requires Windows 10/11 (x64), Rust (`x86_64-pc-windows-msvc`), and PowerShell 5.1+. Optional: `windres` (MSYS2) for embedding the `.exe` icon and version metadata.

```powershell
# 1. Fetch signed WinDivert 2.2.2 binaries
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1

# 2. Run unit tests
cargo test

# 3. Build Slipstream.exe and package share\Slipstream-v1.1.1-win64.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

<details>
<summary>Configuration reference (<code>config.toml</code>)</summary>

Generated next to `Slipstream.exe` on first run and updated automatically from the local UI:

```toml
enabled = true
bypass_mode = "universal"        # "universal" or "selective"
isp_preset = "auto"              # "auto", "turk_telekom", "superonline", "turk_net", "vodafone_kablonet"
auto_hostlist = true
selective_quic_drop = true
doh_enabled = true
doh_provider = "cloudflare"      # "cloudflare", "adguard", "quad9", "google"
default_strategy = "fake_ttl_disorder"
fake_ttl = 5
auto_ttl = true
dashboard_addr = "127.0.0.1:17777"
use_starter_list = true
whitelist = ["turkiye.gov.tr", "ziraatbank.com.tr", "cloudflare-dns.com"]
manual_bypass = []
```

Learned and manual per-domain overrides are stored in `rules.json`.

</details>

<details>
<summary>Troubleshooting</summary>

- **Certificate warning or ISP block page persists after starting Slipstream:** Chromium browsers keep their own DNS cache separate from Windows. Open `chrome://net-internals/#dns` (or `brave://net-internals/#dns`), click **Clear host cache**, and hard-reload (`Ctrl + Shift + R`).
- **A site breaks in Universal Mode:** Enter its domain in **Site Not Loading?** and click **Exclude (Whitelist)**, or switch to **Selective Mode**.
- **Logs:** Written to `slipstream.log` next to `Slipstream.exe`.

</details>

## Privacy

The UI binds only to `127.0.0.1:17777`. Slipstream sends no telemetry; outbound requests go only to your chosen DoH provider and explicit Line Test probes when triggered manually. Shared cloud suffixes (`cloudfront.net`, `pages.dev`, `amazonaws.com`, `workers.dev`) are never generalized by Auto-Hostlist.

## License

MIT ([LICENSE](LICENSE)). Release archives bundle signed [WinDivert 2.2.2](https://github.com/basil00/WinDivert) binaries by Basil00 under LGPL-3.0.
