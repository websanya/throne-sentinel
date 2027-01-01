# throne-sentinel (EN)

If Throne crashes, traffic can escape the tunnel. throne-sentinel keeps a fallback firewall armed through PF on macOS, nftables on Linux, and WFP on Windows. Use the tray or local Battle-Card to check the guard and switch profiles.

## Three small binaries, clear privilege boundary

Daily tunnel controls run without administrator privileges. Bypass, mode changes, and updates require elevation through Touch ID or an admin prompt on macOS, Polkit on Linux, or UAC on Windows.

### `throne-sentineld` (Privileged daemon)

Maintains a PF anchor on macOS, a dedicated nftables table on Linux, and persistent and boot-time WFP filters on Windows. Tracks the physical WAN interface and re-arms after timed bypasses. Privileged commands use a root-only Unix socket or an administrator-only named pipe.

### `throne-sentinel` (CLI and updater)

Speaks Throne API v1 directly over encrypted localhost TCP (HMAC-SHA256 + ChaCha20-Poly1305) with no thronectl dependency. Runs non-disruptive Anti-TSPU deep tests (latency, exit IP, throughput with Fake-Green stall detection), switches cleanly between GUI and headless modes, and verifies SHA-256 before upgrades. Platform-specific health checks can trigger rollback.

### `throne-sentinel-tray` (Unprivileged UI)

Runs in the macOS menu bar or the Linux or Windows system tray. Serves the Battle-Card on 127.0.0.1:9097. Both views use the same action states and labels. The dashboard checks a per-session token, Host, and Origin, and enforces a strict CSP.

## Install on macOS, Linux or Windows

Use Homebrew on macOS, the .deb package on Debian and Ubuntu, or Scoop or a standalone ZIP on Windows. Enable the Throne API on 127.0.0.1:9095. On Linux, run Throne in TUN mode and set sentinel.user and the Throne path before starting the service.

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
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/throne-sentinel_0.4.7_amd64.deb &&
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/SHA256SUMS.txt &&
deb_checksum=$(awk '$2 == "throne-sentinel_0.4.7_amd64.deb"' SHA256SUMS.txt) &&
[ -n "$deb_checksum" ] && printf '%s\n' "$deb_checksum" | sha256sum -c - &&
sudo apt install ./throne-sentinel_0.4.7_amd64.deb &&
sudoedit /etc/throne-sentinel/config.toml &&
sudo systemctl enable --now throne-sentineld.service &&
throne-sentinel verify
```

The example uses amd64. On ARM, use the arm64 package. On a fresh install, start the service after editing the config.

### Scoop (Windows)

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
throne-sentinel install
throne-sentinel verify
```

Run throne-sentinel install and throne-sentinel verify in an Administrator PowerShell (use --with-headless to register ThroneHeadless too). After scoop update throne-sentinel, re-run install and verify elevated so the service copy updates. Run throne-sentinel uninstall elevated before removing the package via Scoop.

### Windows (ZIP)

Download the x64 (amd64) or ARM64 ZIP and verify its SHA-256 against SHA256SUMS.txt before extracting. Start Throne with its local API enabled, then open PowerShell as administrator in the extracted directory.

[Release v0.4.7](https://github.com/websanya/throne-sentinel/releases/tag/v0.4.7) · [Windows setup guide](https://github.com/websanya/throne-sentinel/blob/main/docs/windows-wfp.md)

The Windows binaries are unsigned, so SmartScreen may prompt. Windows tests run in CI on windows-latest. Sentinel was also tested on a physical Windows 11 x64 PC with Throne 1.4.7.

```powershell
.\throne-sentinel.exe install
.\throne-sentinel.exe verify
```

### Standalone (macOS)

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/throne-sentinel-v0.4.7-macos-arm64.zip
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/SHA256SUMS.txt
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

Run service commands from an administrator PowerShell on Windows. Prefix them with sudo on macOS and Linux.

```bash
throne-sentinel status                 # Throne, active WAN, firewall guard, and egress IP
throne-sentinel connect best --group 1 # Connect lowest-latency profile in group
throne-sentinel test --kind deep       # Non-disruptive Anti-TSPU check (ping + IP + speed)
throne-sentinel bypass 5               # Timed 5m DIRECT bypass with auto fail-closed re-arm
throne-sentinel mode gui               # Switch back to desktop Throne
throne-sentinel stop                   # Stop services and remove fallback rules
throne-sentinel uninstall              # Remove a standalone install
```

## Corporate VPN coexistence and layered config

System settings live in /Library/Application Support/Throne Sentinel/config.toml on macOS and /etc/throne-sentinel/config.toml on Linux. Windows uses C:\ProgramData\Throne Sentinel\config.toml. The CLI and tray can read an overlay from ~/.config/throne-sentinel/config.toml on Unix or %APPDATA%\Throne Sentinel\config.toml on Windows. The daemon reads the system config.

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

The example uses a macOS hook path. Coexistence files and hooks must be regular, root-owned files with no group or world write bits. Hooks run without a shell, with a 3-second timeout and 64 KiB output cap. The daemon checks the rules with pfctl on macOS or nft on Linux. On Windows, use allow_interfaces and allow_cidrs for coexistence.

## Supported platforms (3/3)

| Platform | Firewall | Service manager | Privileged control |
|---|---|---|---|
| macOS 13+ | PF | launchd | Unix socket, Touch ID or admin prompt |
| Linux | nftables | systemd | Unix socket, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Windows Services | Named pipe, UAC |

## Roadmap to v1.0.0

| Version | Platform and scope | Status |
|---|---|---|
| v0.1.0 | macOS Public Beta: PF fallback anchors, pfctl -E token, Touch ID elevation, Homebrew tap, hardened Battle-Card UI | Released |
| v0.2.0 | macOS Production: auto WAN tracking, Throne upgrade contract check, layered config isolation, default_group, dynamic inbound port, egress fallbacks, prebuilt Homebrew tap archives | Released |
| v0.3.0 | Linux with nftables, systemd, Polkit, .deb packages, and an RPM spec | Released |
| v0.4.0 | Windows with WFP filters, Windows Services, named pipes, UAC, and WinGet and Scoop manifests | Released |
| v0.4.1 | Windows runtime staging, hardened Session 0 user detection, WFP AppID updates, and physical Windows 11 x64 verification | Released |
| v0.4.2 | Windows updater path pre-check, Core.exe (Throne 1.4.7) recognition, UAC result reporting, consistent egress status in the CLI updater and tray, and more reliable desktop app launch | Released |
| v0.4.3 | Fixed missing & characters in tray menus on Windows, macOS, and Linux | Released |
| v0.4.4 | Linux two-chain nftables, hardened headless systemd unit and setuid checks, atomic portable config migration, tray self-update relaunch fix, verified on Ubuntu 26.04.1 LTS | Released |
| v0.4.5 | Statically linked Windows MSVC runtime (+crt-static) and removed the Microsoft.VCRedist.2015+ WinGet dependency | Released |
| v0.4.6 | Updated tiny_http to 0.12.2 to resolve RUSTSEC-2026-0729 and RUSTSEC-2026-0730 | Released |
| v0.4.7 | Required an explicit mode flag (--service, --run-throne-service, --print-rules, or --foreground) for throne-sentineld.exe on Windows so no-arg launches do not arm persistent WFP filters | Current |
| v1.0.0 | Native gpui desktop window and signed installers | Planned |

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

Run throne-sentinel stop to stop services and remove the fallback firewall rules. Use throne-sentinel unlock-direct to pause the guard indefinitely and keep the installation. Open an administrator PowerShell on Windows or prefix either command with sudo on macOS and Linux.
