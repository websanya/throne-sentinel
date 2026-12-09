# throne-sentinel (EN)

When Throne runs without a desktop window, a crash or late boot can leak packets outside the tunnel. throne-sentinel keeps a root macOS PF fallback anchor armed, tracks Wi-Fi and Ethernet WAN switches dynamically, and gives you a small Rust menu bar, localhost Battle-Card UI, and verified updater. Tested live on Apple Silicon against Throne 1.4.6.

## Three small binaries, clear privilege boundary

Daily tunnel controls stay unprivileged. Only the firewall daemon holds root, and every bypass, mode switch, or upgrade goes through explicit Touch ID or admin confirmation.

### `throne-sentineld` (root LaunchDaemon · ~1.0 MB)

Maintains com.apple/001.throne-sentinel-fallback behind Throne's native 000.throne-guard.* anchor and holds its own pfctl -E reference token. Tracks active physical WAN interfaces (Wi-Fi, USB-C, Thunderbolt Ethernet), runs timed captive-portal bypasses with automatic re-arm, and enforces root-only 0600 Unix socket access with getpeereid checks.

### `throne-sentinel` (CLI and updater · ~2.9 MB)

Speaks Throne API v1 directly over encrypted localhost TCP (HMAC-SHA256 + ChaCha20-Poly1305) with no thronectl dependency. Runs non-disruptive Anti-TSPU deep tests (latency, exit IP, throughput with Fake-Green stall detection), switches cleanly between GUI and headless modes, and upgrades Throne with SHA-256 checks, contract verification, and automatic .prev rollback.

### `throne-sentinel-tray` (Unprivileged UI · ~3.3 MB)

Native macOS menu-bar controller plus an embedded Battle-Card dashboard bound strictly to 127.0.0.1:9097. Protects every API call with a per-session fragment token, constant-time header checks, Host/Origin validation, strict CSP, and pure DOM rendering with zero innerHTML.

## Install on macOS

Requires macOS (Apple Silicon or Intel) and an existing Throne setup with local API enabled on 127.0.0.1:9095. Linux and Windows are not supported for live firewall enforcement yet.

### Homebrew tap

```bash
brew tap websanya/tap
brew install throne-sentinel
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Homebrew builds include the packaged feature, so throne-sentinel self-update delegates to brew upgrade instead of overwriting Cellar files.

### GitHub Releases

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.1.0/throne-sentinel-v0.1.0-macos-arm64.zip
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
xattr -dr com.apple.quarantine ./throne-sentinel*
```

Standalone archives are not signed with an Apple Developer ID yet; clear quarantine once after browser download.

### Build from source

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
sudo ~/.local/bin/throne-sentinel install --with-headless
```

Requires Rust 1.85+ (edition 2024). Logs go to /var/log/throne-sentinel/ and ~/Library/Logs/ThroneSentinel/.

## Day-to-day commands and escape hatches

You can drop to normal direct internet or unload every background service in one command whenever a captive portal or local network issue gets in the way.

```bash
throne-sentinel status                 # Throne, active WAN, PF guard, and egress IP
throne-sentinel connect best --group 1 # Connect lowest-latency profile in group
throne-sentinel test --kind deep       # Non-disruptive Anti-TSPU check (ping + IP + speed)
throne-sentinel bypass 5               # Timed 5m DIRECT bypass with auto fail-closed re-arm
throne-sentinel mode gui               # Zero-leak switch back to desktop Throne.app
sudo throne-sentinel stop              # Unload both daemons and flush PF (0 services)
sudo throne-sentinel uninstall         # Clean removal of daemons, agent, bundle, and PF
```

## Corporate VPN coexistence and layered config

System settings live in /Library/Application Support/Throne Sentinel/config.toml. Unprivileged CLI and tray runs deep-merge ~/.config/throne-sentinel/config.toml on top for preferences like default_group and egress_endpoints. Root throne-sentineld never reads user overlays.

```toml
[throne]
default_group = 1
egress_endpoints = [
  "https://1.1.1.1/cdn-cgi/trace",
  "https://api.ipify.org?format=json",
]

[firewall]
interface = "auto"
allow_cidrs = ["10.20.0.0/16"]

[firewall.coexistence]
allow_interfaces = ["wg0"]
dynamic_rules_command = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh"
```

External coexistence files and hooks must be regular non-symlink files owned by root:wheel with no group or world write bits, run without a shell under a 3-second timeout and 64 KiB stdout cap, and pass pfctl -nv validation before loading.

## Platform status and roadmap to v1.0.0

| Version | Platform and scope | Status |
|---|---|---|
| `v0.1.0` | macOS Public Beta: PF fallback anchors, pfctl -E token, Touch ID elevation, Homebrew tap, hardened Battle-Card UI | Released |
| `v0.2.0` | macOS Production: auto WAN tracking, Throne upgrade contract check, layered config isolation, default_group, dynamic inbound port, egress fallbacks, prebuilt Homebrew tap archives | In main |
| `v0.3.0` | Linux: nftables inet table throne_sentinel, systemd units, polkit elevation, .deb and .rpm packages | Planned |
| `v0.4.0` | Windows: Windows Filtering Platform callouts, Windows Service, UAC elevation, WinGet and Scoop packages | Planned |
| `v1.0.0` | Native gpui desktop window replacing the temporary localhost web UI, signed installers, full 3-OS parity | Planned |

## Explicit non-goals

- No automatic VPN profile failover. Profile switching is always manual from the CLI, menu bar, or Battle-Card UI so traffic never silently jumps to another jurisdiction.
- No writes to Throne's profile database or routing rules. Sentinel treats Throne as the source of truth and communicates only over Throne API v1.
- No unauthenticated control channel. Bypass, lock, mode switch, stop/start, uninstall, and binary upgrades require root or macOS admin confirmation.

## Frequently asked questions

### Why not rely only on Throne's built-in kill switch?

Throne's native 000.throne-guard.* anchor works while Throne is running, but if the process crashes, restarts during an update, or starts late after macOS wakes up, traffic can leave the interface unprotected. throne-sentineld keeps anchor 001.throne-sentinel-fallback armed independently and holds its own pfctl -E reference token.

### What happens when I switch between Wi-Fi and a USB-C Ethernet dock?

With firewall.interface set to auto, throne-sentineld checks macOS routing state via scutil, route, and netstat on each reconcile tick, skips virtual utun and loopback interfaces, and reloads the fallback anchor for the new physical interface automatically. During brief offline sleep/wake gaps, it keeps the last valid interface so PF stays fail closed.

### Can I switch back to the normal desktop Throne.app window?

Yes. Run throne-sentinel mode gui (or click Switch to Throne GUI in the menu bar). Sentinel stops the headless LaunchDaemon while keeping the PF fallback anchor armed, launches desktop Throne.app under your user session, and resumes your active profile without a leak window.

### How do I disable everything and get normal direct internet back?

Run sudo throne-sentinel stop to unload both daemons and flush PF anchors (zero background services), or sudo throne-sentinel unlock-direct to stay installed in indefinite direct mode. To remove every daemon, LaunchAgent, app bundle, and PF anchor cleanly, run sudo throne-sentinel uninstall.
