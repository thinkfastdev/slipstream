<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="Slipstream: Zero-touch adaptive DPI bypass for Windows" src="assets/banner-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/thinkfastdev/slipstream/releases/latest"><img src="https://img.shields.io/github/v/release/thinkfastdev/slipstream?style=flat-square&color=047857&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-1f2937?style=flat-square" alt="Windows 10/11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-374151?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &nbsp;/&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;/&nbsp;
  <a href="#strategies">Strategies</a> &nbsp;/&nbsp;
  <a href="#limitations">Limitations</a> &nbsp;/&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

---

Global DPI bypass tools fragment or inject fixed-TTL fake packets on every outbound HTTPS connection. That breaks nearby CDNs, banking portals, strict firewalls, and modern browsers sending multi-segment Post-Quantum TLS handshakes.

**Slipstream** is a single portable Rust binary for Windows that adapts per server and per domain: it measures destination hop distance from `SYN-ACK` packets before sending fake packets, splits both segments of Post-Quantum `ClientHello` handshakes, drops forged passive-DPI `RST` packets, resolves DNS over failover DoH without touching Windows network settings, and leaves whitelisted sites untouched.

## Quick start

1. Download **`Slipstream-v1.1.1-win64.zip`** from [**Releases**](https://github.com/thinkfastdev/slipstream/releases/latest) and extract it to any folder.
2. Close any other DPI tool (GoodbyeDPI, Zapret, Vol2Dpi, SplitWire) so WinDivert filters do not collide.
3. Double-click **`Slipstream.exe`** and accept the Administrator (UAC) prompt.
   - Slipstream flushes stale Windows DNS cache, runs quietly in the system tray, and opens the local dashboard at `http://127.0.0.1:17777`.
   - **Universal Mode** is active by default so blocked websites, media CDNs, and desktop apps work on the first click while banking, government, and DoH endpoints stay whitelisted.
   - Click **Run Line Test (Auto-Tune)** to probe DoH latency and find the cleanest strategy for your ISP, or pick a preset (**Auto**, **Türk Telekom**, **Superonline**, **TurkNet**, **Vodafone / Kablonet**).
   - Toggle **Start automatically when Windows boots** in the dashboard for silent startup without UAC prompts.

Double-clicking `Slipstream.exe` while it is already running opens the dashboard directly without prompting for UAC. All state (`config.toml`, `rules.json`, `slipstream.log`) stays portable next to the executable.

## What changes in practice

| Area | Typical global DPI scripts | Slipstream |
| :--- | :--- | :--- |
| **Post-Quantum TLS (Chrome, Edge, Discord)** | Often misses SNI when `X25519MLKEM768` pushes it into TCP Packet 2 | Tracks and desyncs both Packet 1 (TLS header) and Packet 2 (SNI continuation) |
| **Nearby servers (local CDNs, banks)** | Static fake TTL reaches real server and triggers TLS errors | `Auto-TTL` reads inbound `SYN-ACK` hop count and omits fake packets at `<= 4` hops |
| **Forged passive-DPI `RST` packets** | Reaches Windows and kills the browser tab (`ERR_CONNECTION_RESET`) | Lightweight `RST`-only inbound guard drops forged resets whose TTL diverges from `SYN-ACK` |
| **Inbound download throughput** | Full inbound traffic routed through userspace | Download payloads are never intercepted (passive `SNIFF` handle only) |
| **DNS poisoning** | Modifies OS network adapter DNS permanently | Intercepts plaintext UDP/53 in-memory with 4-provider failover DoH; leaves `.local` and LAN intact |
| **Control and recovery** | Batch files and console windows | Portable `.exe`, system tray, local web UI, one-click Whitelist and Undo |

## How it works

```mermaid
flowchart LR
    App["Windows Apps"] --> Out["WinDivert Outbound"]

    Out -->|"UDP 53"| DoH["Cached Failover DoH"]
    Out -->|"UDP 443 QUIC"| Quic["Selective QUIC Drop"]
    Out -->|"TCP 80 / 443 / alt-HTTPS"| Tls["Single + PQ 2-Segment Parser"]

    Tls -->|"Whitelist / Selective passthrough"| Direct["Pass 100% Untouched"]
    Tls -->|"Bypass"| Desync["Per-Domain Desync + Auto-TTL"]

    InSniff["Passive Inbound Observer"] -->|"SYN-ACK TTL"| Desync
    InSniff -->|"HTTP redirect"| AutoList["Auto-Hostlist & Escalation"]
    RstGuard["Inbound RST-Only Guard"] -->|"Forged TTL mismatch"| DropRst["Drop Forged RST"]
    RstGuard --> AutoList
```

Slipstream opens three narrow WinDivert handles so games, Discord voice UDP (`50000-65535`), Roblox game UDP (`49152-65535`), LAN traffic, and bulk inbound downloads never wait on userspace:

1. **Outbound handler:** Inspects TCP ports `80, 443, 8443, 2053, 2083, 2087, 2096` (payload packets only), UDP `443` (QUIC Initial), and UDP `53` (plaintext DNS).
2. **Passive inbound observer (`WINDIVERT_FLAG_SNIFF`):** Copies `SYN-ACK` packets to record each destination's exact hop count before `ClientHello` leaves the machine, and observes HTTP redirects without holding any inbound packet.
3. **Inbound `RST`-only guard:** Intercepts only inbound TCP `RST` packets on web ports to drop forged passive-DPI resets while letting legitimate resets through.

## Strategies

All strategies preserve exact TCP stream byte length so Windows sequence and ACK tracking never drifts. Auto-Hostlist escalates per domain if a softer strategy triggers a fast `RST` or `ClientHello` retransmission.

| Strategy | Mechanism | Best suited for |
| :--- | :--- | :--- |
| `sni_split` | Clean in-order TCP split across the SNI hostname | Basic stateless DPI, maximum server compatibility |
| `sni_disorder` | Sends post-SNI TCP segment before the first segment | TurkNet, moderate stateful DPI |
| `multi_split` | 3-segment split breaking the 5-byte TLS record header and SNI | DPI inspecting TLS record headers |
| `fake_ttl_disorder` *(default)* | Hop-safe Auto-TTL fake `ClientHello` + out-of-order split | Türk Telekom, Superonline, Vodafone, Kablonet |
| `fake_bad_seq_split` | Out-of-window fake `ClientHello` (`seq - 65536`) + split | Networks where TTL varies or NICs rewrite checksums |
| `fake_bad_sum_split` | Invalid TCP checksum fake `ClientHello` + split | DPI ignoring TCP checksums when router passes bad checksums |
| `fake_ttl_split` | Hop-safe low-TTL fake `ClientHello` + in-order split | Fallback when out-of-order segments are dropped |

### Built-in DNS-over-HTTPS

Plaintext UDP/53 queries are resolved via RFC 8484 DoH using pinned bootstrap IPs (preventing circular DNS lookups) and an in-memory TTL cache:

- **Cloudflare** (`1.1.1.1`)
- **AdGuard** (`94.140.14.14`)
- **Quad9** (`9.9.9.9`)
- **Google** (`8.8.8.8`)

If the selected provider times out or is throttled, Slipstream fails over to a healthy secondary provider automatically. Single-label hostnames and `.local`, `.lan`, `.home`, `.arpa`, and `.internal` queries stay on your local DNS.

## Limitations

Slipstream is designed to be straightforward about what it can and cannot solve:

- **Not a VPN:** Slipstream does not encrypt traffic through a remote relay and does not hide your IP address.
- **IP-level blocks:** If an ISP blocks a destination IP address outright rather than filtering DNS or SNI, packet-level desync cannot reach that IP. Use a WireGuard or WARP tunnel for IP-blocked services.
- **Kernel anti-cheat:** Slipstream loads the signed `WinDivert64.sys` driver. Some strict kernel anti-cheat systems (such as Riot Vanguard or FACEIT AC) may object to active WinDivert drivers; exit Slipstream from the tray before launching those games if needed.

## Build from source

Requirements: Windows 10/11 (x64), Rust (`x86_64-pc-windows-msvc`), and PowerShell 5.1+. Optional: `windres` (from MSYS2) to embed the `.exe` icon and version metadata.

```powershell
# 1. Fetch signed WinDivert 2.2.2 binaries
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1

# 2. Run unit tests (TLS/PQ parser, checksums, desync, Auto-TTL, DNS, domain rules)
cargo test

# 3. Build Slipstream.exe and package share\Slipstream-v1.1.1-win64.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

<details>
<summary><strong>Configuration reference (<code>config.toml</code>)</strong></summary>

`config.toml` is generated automatically next to `Slipstream.exe` on first launch and updated whenever you change settings in the dashboard:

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

Per-domain learned and custom strategies are persisted separately in `rules.json`.

</details>

<details>
<summary><strong>Troubleshooting</strong></summary>

- **Browser still shows a certificate error or ISP block page after starting Slipstream:** Slipstream flushes the Windows DNS cache on startup, but Chromium browsers keep their own internal DNS cache. Open `chrome://net-internals/#dns` (or `brave://net-internals/#dns`) and click **Clear host cache**, then hard-reload (`Ctrl + Shift + R`).
- **A specific site behaves strangely in Universal Mode:** Paste its domain into the **Site Not Loading?** box in the dashboard and click **Exclude (Whitelist)**, or switch to **Selective Mode**.
- **Logs:** Diagnostic output is written to `slipstream.log` in the same folder as `Slipstream.exe`.

</details>

## Privacy and security

- **Local-only UI:** The control server binds exclusively to `127.0.0.1:17777`.
- **No telemetry:** Slipstream makes no outbound network requests other than your configured DoH resolver and explicit Line Test probes when you click **Run Line Test (Auto-Tune)**.
- **Safe domain normalization:** Shared cloud and CDN suffixes (`cloudfront.net`, `pages.dev`, `amazonaws.com`, `workers.dev`, etc.) are never generalized by Auto-Hostlist, and banking, government, and DoH endpoints are pre-whitelisted.

## License

Slipstream source code is licensed under the [MIT License](LICENSE).

Release archives include signed binaries from [WinDivert 2.2.2](https://github.com/basil00/WinDivert) by Basil00, distributed under the GNU Lesser General Public License v3.0 (LGPL-3.0).
