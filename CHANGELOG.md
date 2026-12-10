# Changelog

All notable changes to `throne-sentinel` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-10

Linux gains a fail-closed firewall and packaged installs, and the tray and Battle-Card now share action states and labels.

### Added

- Linux `nftables` fallback guard in `table inet throne_sentinel`. The output chain keeps `policy drop` after `flush chain`, and the daemon recreates a missing table on its next reconcile tick. Ruleset changes use `nft -c -f` preflight validation and atomic `add table` + `flush table` reloads. UFW, Docker, and firewalld keep their own tables.
- Dynamic Linux WAN interface tracking (`firewall.interface = "auto"`) via `ip -4/-6 route show default` and `ip -o link show up` fallback, ignoring virtual/tunnel/container interfaces and retaining the last valid WAN interface across brief offline gaps.
- Linux `systemd` service lifecycle (`install [--with-headless]`, `rollback`, `unlock-direct`, `mode gui|headless`, `stop`, `start`, `uninstall [--purge-config]`), hardened `throne-sentineld.service` and `throne-headless.service` units, and Polkit (`pkexec`) desktop privilege elevation policy.
- Linux configuration template `packaging/linux/config.linux.toml` with the Throne path set to `/opt/Throne`.
- Linux `update-throne` compatibility contract verification with `.prev` auto-rollback, Linux `self-update` daemon ping health check, and `notify-send` tray notifications.
- Linux `.deb` package builder (`packaging/linux/build-deb.sh`), RPM spec (`packaging/linux/throne-sentinel.spec`), real `nft -c -f` CI validation on `ubuntu-24.04`, Linux `amd64`/`arm64` release artifacts, and a Linux setup guide in [English](docs/linux-nftables.md) and [Russian](docs/linux-nftables.ru.md).

### Changed

- The tray menu has nine groups with separators. The menu and Battle-Card use the shared `UiControls` state matrix, paired action labels, and consistent `· Touch ID` or `· Admin` suffixes. Actions that are already active or would have no effect are disabled.
- The tray opens the Battle-Card with `open::that_detached`, copies diagnostics with `wl-copy` on Wayland when available, and forwards `--config` to CLI actions.
- The minimum Rust version is 1.90, as required by `tray-icon` and `muda`.

## [0.2.0] - 2026-12-09

macOS production release with dynamic WAN interface tracking, Throne upgrade contract verification, layered config isolation, prebuilt Homebrew tap packages, and bilingual documentation.

### Added

- Dynamic macOS WAN interface tracking (`firewall.interface = "auto"`) via `scutil`, `route`, and `netstat` with virtual tunnel filtering, automatic PF anchor reload on Wi-Fi / USB-C / Thunderbolt Ethernet switches, fail-closed sleep/wake caching, and `active_interface` reporting in CLI, menu bar, and dashboard.
- Post-upgrade Throne compatibility contract check inside `update-throne` (`capabilities.headless`, active tunnel recovery, `kill_switch == "armed"`, `000.throne-guard.*` PF anchor, and live egress) with automatic `.prev` rollback on regression.
- Layered TOML configuration loading (`~/.config/throne-sentinel/config.toml` deep-merged over system config for unprivileged CLI and tray) with strict root daemon isolation (`SentinelConfig::load_for_daemon`).
- Configurable `throne.default_group` (default `1`) and `--group` CLI flag for `connect best` and `test`, wired across CLI, menu bar, and dashboard.
- Dynamic `inbound` proxy address resolution from `/v1/status` and ordered HTTPS `throne.egress_endpoints` fallback probing (Cloudflare trace and JSON IP responses).
- Prebuilt `--features packaged` Homebrew macOS release tarballs (`*-brew.tar.gz`) and deterministic formula renderer (`scripts/render-homebrew-formula.py`) in the release workflow.
- Bilingual `ARCHITECTURE.md` / `ARCHITECTURE.ru.md` documentation and static EN/RU GitHub Pages landing site (`site/`, `scripts/build-site.py`, `llms.txt`, Markdown mirrors, JSON-LD).

## [0.1.0] - 2026-12-09

Initial macOS Public Beta release.

### Added

- `throne-sentineld`: privileged fail-closed PF fallback guard daemon (`com.apple/001.throne-sentinel-fallback`), `pfctl -E` reference token tracking, corporate VPN coexistence (`allow_interfaces`, `extra_rules_file`, and `dynamic_rules_command`), timed bypass with automatic re-arm, indefinite DIRECT pause, and root-only Unix control socket (`0600` + `getpeereid`/`SO_PEERCRED` peer UID verification).
- `throne-sentinel`: native Rust Throne API v1 client (`HMAC-SHA256` + `ChaCha20-Poly1305`), profile/route switching, Anti-TSPU deep testing (`latency` + `ip` + `speed` with Fake-Green stall detection), live egress probing, clipboard diagnostic bundle, zero-leak `mode gui|headless` switching, `stop`/`start`, `unlock-direct`, `install`/`verify`/`rollback`, and clean `uninstall [--purge-config]`.
- `throne-sentinel-tray`: native macOS menu-bar controller (`tray-icon` + `muda` + `tao`) and loopback-only Battle-Card Web UI (`127.0.0.1:9097`) with fragment-passed session token, constant-time `X-Sentinel-Token` verification, `Host`/`Origin` checks, 64 KiB request body limit, strict CSP, and pure DOM rendering without `innerHTML`.
- Fail-closed release updaters (`update-throne` and package-manager-aware `self-update`) with mandatory SHA-256 verification (GitHub digest or `SHA256SUMS.txt`), bounded download/extraction limits, symlink and zip-slip rejection, `setuid` preservation on `ThroneCore`, private `0700` staging, and automatic health-check rollback.
- macOS distribution via `websanya/homebrew-tap` (built with `--features packaged`) and GitHub Releases (`macos-arm64`, `macos-amd64`, `SHA256SUMS.txt`, CycloneDX SBOM, and SLSA build provenance).
- CI and security pipelines: 40-char SHA-pinned GitHub Actions, `BetterLeaks`, `cargo-audit`, `cargo-deny`, `OSV-Scanner`, `CodeQL`, `Semgrep OSS`, `actionlint`, `shellcheck`, and cross-OS compilation checks (`macOS`, `Linux`, `Windows`).
