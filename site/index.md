# throne-sentinel (EN)

If Throne crashes, traffic can escape the tunnel. throne-sentinel keeps a fallback firewall armed through PF on macOS or nftables on Linux and tracks the active WAN interface. Use the tray or local Battle-Card to check the guard and switch profiles.

## Three small binaries, clear privilege boundary

Daily tunnel controls stay unprivileged. Only the firewall daemon holds root, and every bypass, mode switch, or upgrade requires elevation. On the desktop, the CLI uses Touch ID or an administrator prompt on macOS and polkit on Linux.

### `throne-sentineld` (Privileged daemon)

Maintains a PF fallback anchor on macOS and a dedicated nftables table with an output drop policy on Linux. Tracks the active physical WAN interface, re-arms after timed bypasses, and checks peer credentials on the root-only Unix socket.

### `throne-sentinel` (CLI and updater)

Speaks Throne API v1 directly over encrypted localhost TCP (HMAC-SHA256 + ChaCha20-Poly1305) with no thronectl dependency. Runs non-disruptive Anti-TSPU deep tests (latency, exit IP, throughput with Fake-Green stall detection), switches cleanly between GUI and headless modes, and upgrades Throne with SHA-256 checks, contract verification, and automatic .prev rollback.

### `throne-sentinel-tray` (Unprivileged UI)

Runs in the macOS menu bar or Linux system tray and serves the Battle-Card on 127.0.0.1:9097. Both views use the same action states and labels. The dashboard checks a per-session token, Host, and Origin, and enforces a strict CSP.

## Install on macOS or Linux

Use Homebrew on macOS or the .deb package on Debian and Ubuntu. Enable the Throne API on 127.0.0.1:9095. On Linux, run Throne in TUN mode and set sentinel.user and the Throne path before starting the service.

### Homebrew (macOS)

```bash
brew tap websanya/tap
brew install throne-sentinel
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Use brew upgrade websanya/tap/throne-sentinel to update the Homebrew package.

### Debian / Ubuntu (.deb)

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.3.0/throne-sentinel_0.3.0_amd64.deb &&
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.3.0/SHA256SUMS.txt &&
deb_checksum=$(awk '$2 == "throne-sentinel_0.3.0_amd64.deb"' SHA256SUMS.txt) &&
[ -n "$deb_checksum" ] && printf '%s\n' "$deb_checksum" | sha256sum -c - &&
sudo apt install ./throne-sentinel_0.3.0_amd64.deb &&
sudoedit /etc/throne-sentinel/config.toml &&
sudo systemctl enable --now throne-sentineld.service &&
throne-sentinel verify
```

The example uses amd64. On ARM, use the arm64 package. On a fresh install, start the service after editing the config.

### Standalone (macOS)

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.3.0/throne-sentinel-v0.3.0-macos-arm64.zip
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.3.0/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
xattr -dr com.apple.quarantine ./throne-sentinel*
```

After a browser download, verify the archive checksum before clearing the macOS quarantine attribute.

### Build from source (macOS)

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
sudo ~/.local/bin/throne-sentinel install --with-headless
```

Requires Rust 1.90 or later. Logs go to /var/log/throne-sentinel/ and ~/Library/Logs/ThroneSentinel/.

## Day-to-day commands and escape hatches

You can drop to normal direct internet or unload every background service in one command whenever a captive portal or local network issue gets in the way.

```bash
throne-sentinel status                 # Throne, active WAN, firewall guard, and egress IP
throne-sentinel connect best --group 1 # Connect lowest-latency profile in group
throne-sentinel test --kind deep       # Non-disruptive Anti-TSPU check (ping + IP + speed)
throne-sentinel bypass 5               # Timed 5m DIRECT bypass with auto fail-closed re-arm
throne-sentinel mode gui               # Switch back to desktop Throne
sudo throne-sentinel stop              # Stop services and remove fallback rules
sudo throne-sentinel uninstall         # Remove a standalone install
```

## Corporate VPN coexistence and layered config

System settings live in /Library/Application Support/Throne Sentinel/config.toml on macOS and /etc/throne-sentinel/config.toml on Linux. Unprivileged CLI and tray runs deep-merge ~/.config/throne-sentinel/config.toml on top for preferences like default_group and egress_endpoints. Root throne-sentineld never reads user overlays.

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

The example uses a macOS hook path. Coexistence files and hooks must be regular, root-owned files with no group or world write bits. Hooks run without a shell, with a 3-second timeout and 64 KiB output cap. The daemon checks the rules with pfctl on macOS or nft on Linux.

## Platform status and roadmap to v1.0.0

| Version | Platform and scope | Status |
|---|---|---|
| `v0.1.0` | macOS Public Beta: PF fallback anchors, pfctl -E token, Touch ID elevation, Homebrew tap, hardened Battle-Card UI | Released |
| `v0.2.0` | macOS Production: auto WAN tracking, Throne upgrade contract check, layered config isolation, default_group, dynamic inbound port, egress fallbacks, prebuilt Homebrew tap archives | Released |
| `v0.3.0` | Linux: nftables table inet throne_sentinel, systemd, polkit, .deb packages, RPM spec. Updated tray and Battle-Card controls. | Current |
| `v0.4.0` | Windows: Windows Filtering Platform callouts, Windows Service, UAC elevation, WinGet and Scoop packages | Planned |
| `v1.0.0` | Native gpui desktop window replacing the temporary localhost web UI, signed installers, full 3-OS parity | Planned |

## Explicit non-goals

- No automatic VPN profile failover. Profile switching is always manual from the CLI, menu bar, or Battle-Card UI so traffic never silently jumps to another jurisdiction.
- No writes to Throne's profile database or routing rules. Sentinel treats Throne as the source of truth and communicates only over Throne API v1.
- Bypass, lock, mode switch, stop/start, uninstall, and binary upgrades require administrator privileges.

## Frequently asked questions

### Why not rely only on Throne's built-in kill switch?

Throne's native 000.throne-guard.* anchor works while Throne is running, but if the process crashes, restarts during an update, or starts late after macOS wakes up, traffic can leave the interface unprotected. throne-sentineld keeps anchor 001.throne-sentinel-fallback armed independently and holds its own pfctl -E reference token.

### What happens when I switch between Wi-Fi and a USB-C Ethernet dock?

With firewall.interface set to auto, throne-sentineld checks macOS routing state via scutil, route, and netstat on each reconcile tick, skips virtual utun and loopback interfaces, and reloads the fallback anchor for the new physical interface automatically. During brief offline sleep/wake gaps, it keeps the last valid interface so PF stays fail closed.

### Can I switch back to the normal desktop Throne.app window?

Yes. Run throne-sentinel mode gui or choose Switch Throne to GUI in the menu bar. Sentinel stops the headless LaunchDaemon, keeps the PF fallback anchor armed, and opens Throne.app in your session.

### How do I disable everything and get normal direct internet back?

Run sudo throne-sentinel stop to stop services and remove the fallback firewall rules. Run sudo throne-sentinel unlock-direct to pause the guard indefinitely and keep the installation.
