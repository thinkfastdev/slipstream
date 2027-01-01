<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="Slipstream: Adaptive DPI bypass for Windows and Android" src="assets/banner-light.svg" width="420">
</picture>

<p>
  <a href="https://github.com/thinkfastdev/slipstream/releases/latest"><img src="https://img.shields.io/github/v/release/thinkfastdev/slipstream?style=flat-square&color=047857&label=release" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-374151?style=flat-square" alt="MIT License"></a>
</p>

An adaptive DPI bypass tool written in Rust for **Windows** (WinDivert 2.2) and **Android** (rootless `VpnService` + `hev-socks5-tunnel`).

Both platforms share [`slipstream-core`](crates/slipstream-core) for TLS/HTTP/QUIC parsing (including Post-Quantum `X25519MLKEM768` `ClientHello` and Cloudflare ECH), sticky failover DNS-over-HTTPS, ISP presets, and Auto-Hostlist escalation. Banking, government, and DoH endpoints stay whitelisted and untouched.

## Quick start

### Windows (`Slipstream.exe`)

1. Download `Slipstream-v1.1.1-win64.zip` from [Releases](https://github.com/thinkfastdev/slipstream/releases) and extract it anywhere.
2. Close any other DPI tool (GoodbyeDPI, Zapret, Vol2Dpi, SplitWire) so WinDivert filters do not collide.
3. Run `Slipstream.exe` and approve the Administrator (UAC) prompt.
   - Flushes stale Windows DNS cache, sits in the system tray, and opens the local UI at `http://127.0.0.1:17777`.
   - **Universal Mode** is on by default so blocked sites, media CDNs, and desktop apps work on first visit while whitelisted domains stay untouched.
   - Use **Run Line Test (Auto-Tune)** to measure DoH latency and select a working strategy for your ISP, or pick a preset (**Auto**, **Türk Telekom**, **Superonline**, **TurkNet**, **Vodafone / Kablonet**).
   - Enable **Start automatically when Windows boots** inside the UI for silent logon startup without UAC prompts.

Running `Slipstream.exe` a second time opens the dashboard directly without prompting for UAC. Configuration (`config.toml`, `rules.json`, `slipstream.log`) lives next to the binary.

### Android APK (Android 10+ / API 29+, no root)

1. Download `Slipstream-v1.2.2-android-release.apk` from [Releases](https://github.com/thinkfastdev/slipstream/releases/latest) and install it.
2. Open Slipstream, pick **TR / EN** in the top bar if desired, and tap **Start Slipstream** (approve the local Android VPN prompt).
   - **Selective Mode** is on by default on mobile: normal sites (`google.com`, `google.com.tr`, YouTube, Instagram, WhatsApp) and excluded apps (Turkish banking apps, e-Devlet) pass through untouched, while blocked domains and auto-detected hosts are desynced on the fly.
   - Tap **Run Test (Auto-Tune)** on the Status tab to probe DoH providers and rootless desync strategies on your active Wi-Fi or 4G/5G network.
   - Use the **Apps** tab for per-app split tunneling (excluded apps bypass the local TUN interface completely with 0 ms overhead).
   - Add the **Slipstream** Quick Settings tile from Android's notification shade for one-tap control.

## How it works

### Windows architecture (kernel packet filter)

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

### Android architecture (rootless local VPN + SOCKS5 desync)

Unrooted Android does not expose raw sockets or kernel packet filters (`NFQUEUE`). Instead, Slipstream runs entirely on-device using a two-layer local tunnel (no remote VPN server):

```mermaid
flowchart LR
    Apps["Android Apps"] -->|"Excluded Apps (Banking, e-Devlet)"| DirectNet["Direct Internet (0 ms)"]
    Apps -->|"Active Traffic (MTU 1400)"| TUN["Android VpnService TUN"]
    TUN --> Hev["hev-socks5-tunnel (lwIP)"]
    Hev -->|"127.0.0.1:10808"| Proxy["Slipstream Rust SOCKS5 Engine"]

    Proxy -->|"UDP / TCP 53"| DoH["Sticky Fast-DoH + Direct Fallback"]
    Proxy -->|"UDP 443 QUIC"| Quic["Selective QUIC Drop"]
    Proxy -->|"TCP 80, 443, alt-HTTPS"| Inspect["SNI / PQ Coalescer + DomainManager"]

    Inspect -->|"Whitelist / Normal"| Pass["Direct Protected Socket"]
    Inspect -->|"Bypass"| Desync["Socket Desync + Transparent Retry"]

    Pass --> Net["Internet (VpnService.protect)"]
    Desync --> Net
```

- **TUN to SOCKS5 (`hev-socks5-tunnel`):** Converts raw TUN packets (`MTU 1400`) to local loopback SOCKS5 TCP/UDP streams via lwIP. Inspects `ConnectivityManager.LinkProperties` before opening the TUN so IPv4-only Wi-Fi networks never get a fake IPv6 route, and automatically rebuilds the TUN when switching between Wi-Fi and 4G/5G.
- **Protected upstream sockets:** Connects to the real destination *before* returning SOCKS5 success so Chrome Happy Eyeballs works natively, and protects every outbound socket via `VpnService.protect(fd)` + self-exclusion (`addDisallowedApplication`).
- **3-record early TLS split + transparent retry:** Because the local proxy terminates the app's TCP stream, it can safely fragment a single `ClientHello` (including ~1.8 KB Chrome Post-Quantum `X25519MLKEM768` handshakes) into three RFC-compliant TLS Handshake records (a 7-byte first record before the KeyShare, plus an SNI-midpoint split). If an ISP still resets or blackholes a handshake, Slipstream escalates the domain's strategy and transparently retries on a fresh upstream socket before the app sees an error.
- **Sticky failover DoH:** Races Cloudflare, AdGuard, Quad9, and Google DoH on startup and network handoffs, locks onto the fastest reachable provider, intercepts both UDP/53 and TCP/53, and falls back to real protected DNS if DoH is unreachable.
- **Optional Proxy-Only mode:** Under **Settings → Advanced**, the local SOCKS5 server (`127.0.0.1:10808`) can run without starting a VPN tunnel for apps with built-in SOCKS5 proxy settings (such as Telegram or Firefox).

## Strategies

### Windows strategies (WinDivert raw packet)

Every Windows strategy keeps the exact TCP stream byte length unchanged so OS sequence and ACK tracking never drifts. Auto-Hostlist escalates per domain if a softer strategy sees a fast `RST` or `ClientHello` retransmission.

| Strategy | Method | Notes |
| :--- | :--- | :--- |
| `sni_split` | In-order TCP split across the SNI hostname | Basic stateless DPI, highest server compatibility |
| `sni_disorder` | Post-SNI segment sent before the first segment | TurkNet, moderate stateful DPI |
| `multi_split` | 3-segment split across TLS record header and SNI | DPI inspecting the 5-byte TLS record header |
| `fake_ttl_disorder` *(default)* | Hop-safe Auto-TTL fake `ClientHello` + out-of-order split | Türk Telekom, Superonline, Vodafone, Kablonet |
| `fake_bad_seq_split` | Out-of-window fake `ClientHello` (`seq - 65536`) + split | Useful when TTL varies or NICs rewrite checksums |
| `fake_bad_sum_split` | Invalid TCP checksum fake `ClientHello` + split | Requires routers that forward bad-checksum packets |
| `fake_ttl_split` | Hop-safe low-TTL fake `ClientHello` + in-order split | Fallback where out-of-order segments are dropped |

### Android strategies (rootless socket)

| Strategy | Method | Notes |
| :--- | :--- | :--- |
| `tls_record_split` *(default)* | 3-record RFC TLS split (7-byte record 1 + SNI midpoint split) | Works on Chrome Post-Quantum (`X25519MLKEM768`) and Android apps across Turkish ISPs |
| `disorder_ttl` | Low `IP_TTL` / `IPV6_UNICAST_HOPS` on segment 1 + normal TTL segment 2 | Kernel TCP retransmits segment 1 out-of-order without root |
| `oob_split` | 1-byte `MSG_OOB` urgent injection + TCP split across SNI | Defeats stateful DPI that reassembles urgent bytes into SNI |
| `multi_split` | 3-write TCP split (`TCP_NODELAY`) across TLS header and SNI | Lightweight multi-segment fragmentation |
| `sni_split` | 2-write TCP split across SNI hostname | Highest server compatibility |

## DNS-over-HTTPS

Plaintext DNS queries are resolved over RFC 8484 DoH using pinned bootstrap IPs (no circular DNS lookups) and an in-memory TTL cache: Cloudflare (`1.1.1.1`), AdGuard (`94.140.14.14`), Quad9 (`9.9.9.9`), and Google (`8.8.8.8`). If the primary upstream fails or times out, Slipstream automatically switches to a working secondary provider. Local hostnames (`.local`, `.lan`, `.home`, `.arpa`, `.internal`, and single-label names) stay on local DNS.

## Limitations

- **Not a VPN:** Does not tunnel traffic through a remote server or hide your IP address.
- **IP blocks:** Cannot bypass strict destination IP blocks; use a WireGuard or WARP tunnel for IP-blocked hosts.
- **Android single VPN slot:** Android allows only one active `VpnService` at a time, so Slipstream's VPN mode cannot run simultaneously with another VPN app.
- **Kernel anti-cheat (Windows):** Loads the signed `WinDivert64.sys` driver. Some kernel anti-cheat systems (such as Riot Vanguard or FACEIT AC) flag active WinDivert drivers; exit Slipstream from the tray before launching those games if needed.

## Build from source

### Workspace layout

```text
├── crates/
│   ├── slipstream-core/      # Shared Rust core (TLS/HTTP/QUIC parser, Sticky DoH, Auto-Hostlist, config)
│   └── slipstream-android/   # Android JNI cdylib (local SOCKS5 desync proxy + live Auto-Tune)
├── src/                      # Windows binary (WinDivert 2.2, system tray, local web dashboard)
└── android/                  # Kotlin + Jetpack Compose APK (VpnService, hev-socks5-tunnel, Quick Settings tile)
```

### Windows (`Slipstream.exe`)

Requires Windows 10/11 (x64), Rust (`x86_64-pc-windows-msvc`), and PowerShell 5.1+. Optional: `windres` (MSYS2) for embedding the `.exe` icon and version metadata.

```powershell
# 1. Fetch signed WinDivert 2.2.2 binaries
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1

# 2. Run unit tests
cargo test

# 3. Build Slipstream.exe and package share\Slipstream-v1.1.1-win64.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

### Android APK

Requires Android SDK (API 37.2 / Build-Tools 37), Android NDK r27c, JDK 25 (or JDK 17+ with matching Gradle), Rust Android targets (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`), and `cargo-ndk`.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-android-apk.ps1
# Output: share\Slipstream-v1.2.2-android-release.apk
```

<details>
<summary>Configuration reference (<code>config.toml</code>)</summary>

Generated next to `Slipstream.exe` on Windows (or inside app-private storage on Android) on first run and updated automatically from the UI:

```toml
enabled = true
bypass_mode = "universal"        # "universal" (Windows default) or "selective" (Android default)
isp_preset = "auto"              # "auto", "turk_telekom", "superonline", "turkcell", "turk_net", "vodafone_kablonet"
auto_hostlist = true
selective_quic_drop = true
doh_enabled = true
doh_provider = "cloudflare"      # "cloudflare", "adguard", "quad9", "google"
default_strategy = "fake_ttl_disorder" # Windows default; Android default is "tls_record_split"
fake_ttl = 5
auto_ttl = true
dashboard_addr = "127.0.0.1:17777"
use_starter_list = true
whitelist = ["turkiye.gov.tr", "ziraatbank.com.tr", "cloudflare-dns.com"]
manual_bypass = []
excluded_apps = []               # Android per-app VPN bypass package IDs
block_dot_port_853 = false       # Android: redirect opportunistic Private DNS to built-in DoH
```

Learned and manual per-domain overrides are stored in `rules.json`.

</details>

<details>
<summary>Troubleshooting</summary>

- **Certificate warning or ISP block page persists after starting Slipstream (Windows):** Chromium browsers keep their own DNS cache separate from Windows. Open `chrome://net-internals/#dns` (or `brave://net-internals/#dns`), click **Clear host cache**, and hard-reload (`Ctrl + Shift + R`).
- **A site breaks in Universal Mode:** Enter its domain in **Rules / Site Not Loading?** and add it to **Whitelist (Exclude)**, or switch to **Selective Mode**.
- **Android custom Private DNS:** If Android Private DNS is set to a custom strict hostname, Slipstream automatically leaves TCP/853 open so your resolver keeps working. Set Private DNS to **Automatic** if you prefer Slipstream's built-in failover DoH for all apps.
- **Logs:** Written to `slipstream.log` next to `Slipstream.exe` on Windows, and shown under **Settings → Live Event Stream** (and `logcat -s SlipstreamNative SlipstreamVpnService`) on Android.

</details>

## Privacy

On Windows, the UI binds only to `127.0.0.1:17777`. On Android, all packet processing and SOCKS5 desync runs locally on-device (`127.0.0.1:10808`). Slipstream sends no telemetry; outbound requests go only to your chosen DoH provider and explicit Line Test probes when triggered manually. Shared cloud suffixes (`cloudfront.net`, `pages.dev`, `amazonaws.com`, `workers.dev`) are never generalized by Auto-Hostlist.

## License

MIT ([LICENSE](LICENSE)). Windows release archives bundle signed [WinDivert 2.2.2](https://github.com/basil00/WinDivert) binaries by Basil00 under LGPL-3.0; Android builds bundle [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) under MIT.
