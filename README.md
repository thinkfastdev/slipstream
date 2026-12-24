# Slipstream

Zero-touch adaptive DPI bypass for Windows, written in Rust.

Most packet-level DPI tools fragment or inject fake packets on every outbound HTTPS connection, which breaks strict web servers, banking portals, CDNs, and online games. Slipstream leaves normal traffic untouched by default and applies desync only to domains that are actually blocked or explicitly listed.

## How Slipstream differs

| Behavior | Global packet-mangling tools | Slipstream |
| :--- | :--- | :--- |
| Normal websites (banking, CDNs, games) | Modifies all outbound TCP 443 traffic | Passed through untouched |
| Inbound downloads | Often routed through user space | Never intercepted (passive sniff only) |
| Newly blocked domains | Requires manual hostlist edits | Auto-detected via RST / retransmit tracking |
| QUIC (UDP 443) | Blocked globally or left unhandled | Dropped selectively for bypassed domains only |
| DNS poisoning | Requires manual OS DNS changes | Built-in cached DoH with automatic failover |
| Configuration | Batch files and console windows | Portable `.exe`, system tray, and local web UI |

## Architecture

```mermaid
flowchart TD
    Apps["Windows Applications"] --> WD["WinDivert 2.2 Outbound Filter"]

    WD -->|"UDP 53 (Plaintext DNS)"| DNS["Cached DoH Resolver"]
    DNS -->|"LAN / .local / single-label"| LocalDNS["Pass to local DNS"]
    DNS -->|"Public domain"| DoH["Cloudflare / AdGuard / Quad9 / Google DoH"]

    WD -->|"UDP 443 (QUIC Initial)"| QUIC["Selective QUIC Filter"]
    QUIC -->|"In bypass list"| DropQ["Drop Initial (fallback to TCP 443)"]
    QUIC -->|"Normal site"| PassQ["Pass untouched (HTTP/3)"]

    WD -->|"TCP 80 / 443 ClientHello"| Parser["Zero-Copy SNI / Host Parser"]
    Parser --> Check{"Domain rule?"}
    Check -->|"Whitelist or normal site"| Pass["Pass 100% untouched"]
    Check -->|"In bypass list"| Desync["Per-Domain Desync Strategy"]

    Sniff["WinDivert Passive Inbound Observer"] -->|"Fast RST / HTTP redirect"| Learn["Auto-Hostlist & Strategy Escalation"]
    Pass -.->|"ClientHello retransmit"| Learn
```

## Quick start (Windows 64-bit)

1. Download `Slipstream-v1.1.1-win64.zip` from the [Releases](https://github.com/thinkfastdev/slipstream/releases) page and extract it anywhere.
2. Close any other DPI tool (GoodbyeDPI, Zapret, Vol2Dpi, etc.) to avoid WinDivert conflicts.
3. Double-click `Slipstream.exe` and approve the Administrator (UAC) prompt.
   - Slipstream flushes stale OS DNS cache, runs in the system tray, and opens its local dashboard at `http://127.0.0.1:17777`.
   - **Universal Mode** is enabled by default so any blocked website, CDN, or desktop app works on the first click while banking/government sites stay untouched.
   - Click **Run Line Test (Auto-Tune)** or pick an ISP preset (**Auto / Any ISP**, **Türk Telekom**, **Superonline**, **TurkNet**, **Vodafone / Kablonet**).
   - Enable **Start automatically when Windows boots** if you want silent startup without UAC prompts.

Double-clicking `Slipstream.exe` while it is already running opens the dashboard directly without prompting for UAC again. All configuration (`config.toml`, `rules.json`, `slipstream.log`) stays portable in the same directory as `Slipstream.exe`.

## Desync strategies and Post-Quantum TLS

Modern Chromium-based browsers (Chrome, Edge, Brave) and Electron apps (such as Discord) send Post-Quantum TLS 1.3 `ClientHello` packets (`X25519MLKEM768`) larger than 1460 bytes, which Windows splits across two TCP segments with the SNI often landing in the second segment. Slipstream tracks multi-segment `ClientHello` continuations and applies desync to both the TLS header segment and the continuation SNI segment.

Slipstream measures each destination server's hop distance passively from inbound `SYN-ACK` TTL values (`Auto-TTL`), automatically skipping fake packets on nearby servers (`<= 4` hops) so local CDNs and portals are never disrupted.

Available strategies:

1. `sni_split`: Splits the TLS `ClientHello` TCP payload cleanly across the middle of the SNI hostname.
2. `sni_disorder`: Sends the post-SNI segment before the first segment (RFC-valid out-of-order TCP reassembly).
3. `multi_split`: Splits both the 5-byte TLS record header and the SNI hostname across three TCP segments.
4. `fake_ttl_disorder`: Sends a hop-safe Auto-TTL fake `ClientHello` followed by an out-of-order split real `ClientHello` (default).
5. `fake_bad_seq_split`: Sends an out-of-window fake `ClientHello` before the split real `ClientHello`.
6. `fake_bad_sum_split`: Sends a fake `ClientHello` with an intentionally invalid TCP checksum before the split real packet.
7. `fake_ttl_split`: Sends a hop-safe low-TTL fake `ClientHello` before the in-order split real packet.

All strategies preserve the exact real TCP stream byte length so Windows TCP sequence and ACK tracking never drifts.

## Built-in DNS-over-HTTPS

Outbound plaintext UDP/53 queries are resolved over RFC 8484 DoH with pinned bootstrap IPs (avoiding circular DNS loops) and an in-memory TTL cache:

- Cloudflare (`1.1.1.1`)
- AdGuard (`94.140.14.14`)
- Quad9 (`9.9.9.9`)
- Google (`8.8.8.8`)

If the active DoH upstream times out or is blocked by the ISP, Slipstream fails over to a secondary provider automatically. Local hostnames (`.local`, `.lan`, `.arpa`, single-label names) are never intercepted.

## Build from source

Requirements: Windows 10/11 (x64), Rust toolchain (`x86_64-pc-windows-msvc`), and PowerShell 5.1+.

```powershell
# 1. Download signed WinDivert 2.2.2 binaries
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1

# 2. Run unit tests
cargo test

# 3. Build release binary and portable zip package
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

The packaged folder and zip are written to `share\Slipstream-v1.1.0-win64\`.

## Privacy and security

- **Local only:** The control UI binds strictly to `127.0.0.1:17777`.
- **No telemetry:** Slipstream makes no outbound calls except your configured DoH resolver and explicit Line Test probes when you click **Run Line Test (Auto-Tune)**.
- **Safe defaults:** Banking, government, and DoH endpoints are pre-whitelisted and never modified or auto-learned. Shared cloud/CDN suffixes (such as `cloudfront.net`, `pages.dev`, `amazonaws.com`) are never generalized by Auto-Hostlist.

## License

Slipstream source code is licensed under the [MIT License](LICENSE).

Distributed release packages include signed binaries from [WinDivert 2.2.2](https://github.com/basil00/WinDivert), which is licensed under the GNU Lesser General Public License v3.0 (LGPL-3.0).
