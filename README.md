# throne-sentinel

[English](README.md) | [Русский](README.ru.md) | [Website & Docs](https://websanya.github.io/throne-sentinel/)

[![CI](https://github.com/websanya/throne-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/websanya/throne-sentinel/actions/workflows/ci.yml)
[![Security](https://github.com/websanya/throne-sentinel/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/websanya/throne-sentinel/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/websanya/throne-sentinel)](https://github.com/websanya/throne-sentinel/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Fail-closed OS firewall guard, tray controller, localhost Battle-Card UI, CLI, and release updater for `Throne --headless`.

Built in Rust with no Electron runtime and no `thronectl` dependency. Version `v0.4.7` supports macOS, Linux, and Windows.

## Why this exists

Running `Throne --headless` removes the desktop GUI, which leaves three operational gaps:

1. When Throne crashes, restarts, or boots after the OS network stack, packets can leave the host outside the native kill switch.
2. There is no menu-bar status for the active profile, live egress IP, or guard state, and no fast way to switch profiles when an upstream relay stalls.
3. Updating Throne by hand means verifying the download, keeping the guard armed, and preserving permissions on the installed binaries.

`throne-sentinel` splits these duties across three small binaries (measured on macOS arm64 release builds):

- `throne-sentineld` (~1.0 MB) maintains the OS firewall guard and re-arms it after timed captive-portal bypasses. Privileged commands use a root-only Unix socket or an administrator-only Windows named pipe.
- `throne-sentinel` (~2.9 MB): CLI that speaks Throne API v1 directly over TCP (`HMAC-SHA256` + `ChaCha20-Poly1305`), checks live egress, runs Anti-TSPU latency/IP/speed diagnostics, toggles GUI vs headless mode, and upgrades Throne or itself with fail-closed SHA-256 verification and automatic rollback.
- `throne-sentinel-tray` (~3.3 MB): unprivileged menu-bar app (`tray-icon` + `muda` + `tao`) with a loopback-only Battle-Card Web UI (`127.0.0.1:9097`, per-session fragment token, strict CSP, zero `innerHTML`) and 1-click updates.

## Architecture

```mermaid
flowchart LR
    U[User / Terminal / Menu Bar] --> CLI[throne-sentinel CLI]
    U --> TRAY[throne-sentinel-tray]
    TRAY -->|127.0.0.1:9097 #token| UI[Battle-Card Web UI]
    TRAY -->|Touch ID / Admin| CLI
    CLI -->|Encrypted TCP v1| THRONE[Throne --headless 127.0.0.1:9095]
    TRAY -->|Encrypted TCP v1| THRONE
    CLI -->|Root socket 0600 + peer UID| DAEMON[throne-sentineld]
    DAEMON -->|000.coexistence + 001.fallback| PF[macOS PF]
    THRONE -->|000.throne-guard.*| PF
```

`throne-sentineld` pairs with Throne's native `000.throne-guard.*` anchor: Throne passes its own tunnel and upstream server packets at priority `000`, while `com.apple/001.throne-sentinel-fallback` blocks everything else on the active WAN interface except LAN, DHCP, and configured coexistence routes. With `firewall.interface = "auto"`, the daemon tracks Wi-Fi, USB-C, and Thunderbolt Ethernet switches dynamically while staying fail closed across sleep/wake transitions. If Throne dies, `001.throne-sentinel-fallback` stays armed until Throne recovers or you run `bypass`, `direct`, `unlock-direct`, or `stop`.

The diagram shows macOS. For privilege boundaries across platforms, the wire protocol, and updater behavior, see the [architecture guide](docs/ARCHITECTURE.md).

## Supported platforms (3/3)

| Platform | Firewall | Service manager | Privileged control |
|---|---|---|---|
| macOS 13+ | PF | `launchd` | Unix socket, Touch ID or admin prompt |
| Linux | `nftables` | `systemd` | Unix socket, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Windows Services | Named pipe, UAC |

## Roadmap to v1.0.0

| Version | Scope | Status |
|---|---|---|
| `v0.1.0` | macOS Public Beta (`PF` anchors + `pfctl -E` ref token, Touch ID / Admin elevation, Homebrew tap, hardened Battle-Card UI) | Released |
| `v0.2.0` | macOS Production (`interface = "auto"` WAN tracking, `update-throne` compatibility contract check, layered config isolation, configurable `default_group`, dynamic inbound port, egress fallbacks, prebuilt Homebrew tap packages) | Released |
| `v0.3.0` | Linux (`nftables` table `inet throne_sentinel`, `systemd`, `polkit`, `.deb` packages, RPM spec), updated tray and Battle-Card controls | Released |
| `v0.4.0` | Windows (WFP filters, Windows Services, named pipe, UAC, WinGet and Scoop manifests) | Released |
| `v0.4.1` | Windows runtime staging, hardened Session 0 user detection, WFP AppID updates, and physical Windows 11 x64 verification | Released |
| `v0.4.2` | Windows updater path pre-check, Core.exe (Throne 1.4.7) recognition, UAC result reporting, consistent egress status in the CLI updater and tray, and more reliable desktop app launch | Released |
| `v0.4.3` | Fixed missing `&` characters in tray menus on Windows, macOS, and Linux | Released |
| `v0.4.4` | Linux two-chain `nftables`, hardened `throne-headless.service` and `setuid` checks, atomic portable config migration, `self-update` tray relaunch fix, verified on Ubuntu 26.04.1 LTS | Released |
| `v0.4.6` | Updated `tiny_http` to `0.12.2` to resolve `RUSTSEC-2026-0729` and `RUSTSEC-2026-0730` | Released |
| `v0.4.5` | Statically linked Windows MSVC runtime (`+crt-static`) and removed the `Microsoft.VCRedist.2015+` WinGet dependency | Supported |
| `v0.4.7` | Required an explicit mode flag (`--service`, `--run-throne-service`, `--print-rules`, or `--foreground`) for `throne-sentineld.exe` on Windows so no-arg launches do not arm persistent WFP filters | Current |
| `v1.0.0` | Native `gpui` desktop UI and signed installers | Planned |

## Explicit non-goals

- No automatic failover between VPN profiles. Profile switching is always manual (menu bar, Battle-Card UI, or `throne-sentinel connect <target>`).
- No modification of Throne's profile database or routing rules.
- Bypass, lock, mode changes, service control, uninstall, and upgrades require administrator privileges.

## Installation (macOS)

### Homebrew (recommended)

```bash
brew tap websanya/tap
brew install throne-sentinel
```

Homebrew installs `throne-sentinel`, `throne-sentineld`, and `throne-sentinel-tray` built with the `packaged` feature, so `throne-sentinel self-update` tells you to run `brew upgrade websanya/tap/throne-sentinel` instead of overwriting Homebrew-managed files.

### GitHub Releases (standalone binaries)

Download `throne-sentinel-v0.4.7-macos-arm64.zip` (Apple Silicon) or `throne-sentinel-v0.4.7-macos-amd64.zip` (Intel) from the Releases page. Verify it against `SHA256SUMS.txt`.

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

Release archives are not signed with an Apple Developer ID certificate. If you download them through a browser, clear the macOS quarantine attribute once before running:

```bash
xattr -dr com.apple.quarantine ./throne-sentinel*
```

### Build from source

Requires Rust 1.90+ (`edition = "2024"`):

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
```

## Installation (Linux)

Download the Debian or Ubuntu package for `amd64` or `arm64` from GitHub Releases and check it against `SHA256SUMS.txt`. Use Throne in TUN mode. Set `sentinel.user` and the Throne path in the config before starting the service.

```bash
sudo apt install ./throne-sentinel_0.4.7_amd64.deb
sudoedit /etc/throne-sentinel/config.toml
sudo systemctl enable --now throne-sentineld.service
throne-sentinel verify
```

For a standalone archive, verify the checksum, extract it, and run the installer from the extracted directory.

```bash
sudo ./throne-sentinel install
```

See the [Linux setup guide](docs/linux-nftables.md) for TUN mode, systemd services, and desktop elevation.

## Installation (Windows)

Start Throne with its local API enabled on `127.0.0.1:9095`.

### Scoop

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
throne-sentinel install
throne-sentinel verify
```

Run `throne-sentinel install` and `throne-sentinel verify` in an Administrator PowerShell (use `--with-headless` to register `ThroneHeadless` too). Scoop updates only its portable folder, so after `scoop update throne-sentinel`, re-run `throne-sentinel install` and `throne-sentinel verify` elevated to update the service copy in `C:\Program Files\Throne Sentinel\bin\`. Before `scoop uninstall throne-sentinel`, run `throne-sentinel uninstall` elevated so services and WFP filters are removed cleanly.

### GitHub Releases (standalone ZIP)

Download `throne-sentinel-v0.4.7-windows-amd64.zip` (x64) or `throne-sentinel-v0.4.7-windows-arm64.zip` (ARM64). Compare the archive's SHA-256 with `SHA256SUMS.txt` before extracting it. [Release v0.4.7](https://github.com/websanya/throne-sentinel/releases/tag/v0.4.7)

Open PowerShell as administrator in the extracted directory.

```powershell
.\throne-sentinel.exe install
.\throne-sentinel.exe verify
```

Add `--with-headless` to `install` to register and start `ThroneHeadless`. If Throne lives in `%APPDATA%\Throne` or `%LOCALAPPDATA%\Programs\Throne`, `install --with-headless` can stage an allowlisted admin-owned copy into `%ProgramFiles%\Throne`. It prints SHA-256 digests and requires confirmation or `--yes`. For any other location, set `throne.app_path` in a copy of `config.toml.example` and pass `--config` before `install`. If that path is user-writable, it is staged the same way. See the [Windows setup guide](docs/windows-wfp.md).

Windows binaries are unsigned, so SmartScreen may prompt. Windows tests run in CI on `windows-latest`. This release was also tested on a physical Windows 11 x64 PC with Throne 1.4.7.

## Quick start (macOS)

Verify connectivity against an existing Throne instance (API enabled on `127.0.0.1:9095`):

```bash
throne-sentinel status
throne-sentinel profiles
throne-sentinel check-updates
```

Install the privileged PF fallback daemon. Pass `--with-headless` to hand off from desktop `Throne.app` to the background `local.throne.headless` LaunchDaemon without dropping the kill switch:

```bash
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Logs are written to `/var/log/throne-sentinel/` (system daemons) and `~/Library/Logs/ThroneSentinel/` (menu-bar tray).

To return to normal DIRECT internet at any time:

```bash
sudo throne-sentinel unlock-direct   # Pause VPN + guard indefinitely, stay installed
sudo throne-sentinel stop            # Unload all daemons and flush PF (0 background services)
sudo throne-sentinel start           # Re-enable and start daemons again
sudo throne-sentinel rollback        # Remove LaunchDaemons and flush PF
sudo throne-sentinel uninstall       # Remove daemons, LaunchAgent, app bundle, and PF anchors
```

Pass `--purge-config` to `uninstall` if you also want to delete `/Library/Application Support/Throne Sentinel/config.toml` and log directories.

## Common CLI commands

```bash
throne-sentinel status                  # Throne + guard + live egress summary (--json supported)
throne-sentinel profiles                # List profiles with active marker and latency
throne-sentinel routes                  # List Throne routing profiles
throne-sentinel connect <id|name|best>  # Switch by ID, name, substring, 'last', or 'best' (--group N)
throne-sentinel disconnect              # Disconnect active VPN profile
throne-sentinel test --kind deep        # Non-disruptive Anti-TSPU check (--group N; latency + IP + speed)
throne-sentinel ip                      # Check egress IP, country, colo, and RTT
throne-sentinel logs 40                 # Print last 40 Throne core log lines
throne-sentinel diag --copy             # Print and copy diagnostic bundle to clipboard
throne-sentinel bypass 5                # Pause guard for 5 minutes with auto re-arm (admin)
throne-sentinel direct                  # Pause VPN + guard indefinitely until 'lock' (admin)
throne-sentinel lock                    # Cancel bypass/direct and arm guard + VPN (admin)
throne-sentinel mode gui|headless       # Zero-leak switch between desktop Throne.app and headless
throne-sentinel stop                    # Unload both daemons and flush PF (pure DIRECT)
throne-sentinel start                   # Start installed daemons and arm fail-closed guard
throne-sentinel check-updates           # Check GitHub Releases for Throne and throne-sentinel
throne-sentinel update-throne           # Verify SHA-256, swap Throne.app, check health or roll back
throne-sentinel self-update             # Update standalone binaries (delegates to brew if packaged)
throne-sentinel uninstall               # Clean removal of daemons, agent, bundle, and PF anchors
```

## Configuration and corporate VPN coexistence

Copy [config.example.toml](config.example.toml) to `/Library/Application Support/Throne Sentinel/config.toml` (system config). Unprivileged CLI and tray invocations also deep-merge `~/.config/throne-sentinel/config.toml` over the system file so you can override `throne.default_group`, `throne.egress_endpoints`, or `sentinel.dashboard_addr` without repeating system settings. Root `throne-sentineld` reads only the system config (or explicit `--config`) and ignores user overlays.

Key macOS settings:

- `firewall.interface = "auto"` tracks the primary physical WAN interface (Wi-Fi, USB-C, or Thunderbolt Ethernet) via `scutil`, `route`, and `netstat`, ignoring `utun*` and `lo*` interfaces, and caches the last valid interface during brief offline sleep/wake transitions. Set an explicit name such as `"en0"` if you want static pinning.
- `throne.default_group` sets the default profile group for `connect best`, latency tests, and Anti-TSPU deep tests (overridable per command with `--group`).
- `throne.egress_endpoints` defines the ordered HTTPS fallback chain (Cloudflare trace and JSON IP endpoints). Live `inbound` host/port reported by Throne `/v1/status` takes precedence over static `throne.proxy_addr`.

If you run a corporate or split-tunnel VPN (Check Point, Cisco AnyConnect, GlobalProtect, WireGuard, Tailscale) alongside Throne, configure `[firewall]` and `[firewall.coexistence]` so its traffic is evaluated in `com.apple/000.throne-sentinel-coexistence` before the fallback drop anchor:

1. Static subnets or fixed tunnel interfaces:

```toml
[firewall]
allow_cidrs = ["10.20.0.0/16"]

[firewall.coexistence]
allow_interfaces = ["wg0"]
```

2. Static root-owned PF rules file (`0600 root:wheel`):

```toml
[firewall.coexistence]
extra_rules_file = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn.pf"
```

3. Dynamic root-owned hook script (`0700 root:wheel`) for clients that allocate dynamic `utunX` interfaces and host routes on connect:

```toml
[firewall.coexistence]
dynamic_rules_command = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh"
```

`throne-sentineld` verifies with `lstat` that the file or script is not a symlink, checks that both the file and its parent directory are owned by `root` and not group- or world-writable, runs the script directly without a shell under a 3-second timeout and 64 KiB stdout cap, validates rules via `pfctl -nv -o none`, and loads them atomically. Empty stdout or a non-zero exit flushes the coexistence anchor.

## Security

See [SECURITY.md](SECURITY.md) ([Russian version](SECURITY.ru.md)) for the threat model, localhost UI hardening details, and how to report vulnerabilities privately.

---

[Support development of throne-sentinel on Boosty](https://boosty.to/websanya)

## License

MIT. See [LICENSE](LICENSE).
