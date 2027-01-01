# Changelog

All notable changes to `throne-sentinel` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.7] - 2027-01-01

Windows daemon launches now require an explicit execution-mode flag so accidental console runs do not arm persistent WFP filters.

### Fixed

- Required an explicit mode flag (`--service`, `--run-throne-service`, `--print-rules`, or `--foreground`) when starting `throne-sentineld.exe` on Windows; zero-argument runs print mode guidance to stdout and exit 0 without touching WFP filters, while passing `--config` without a mode flag returns a nonzero error with guidance on stderr. Unix keeps its default foreground loop (#48).

## [0.4.6] - 2026-12-31

Security update for the `tiny_http` dependency.

### Security

- Updated `tiny_http` from 0.12.0 to 0.12.2 to resolve RUSTSEC-2026-0729 and RUSTSEC-2026-0730 reported by `cargo-audit`.

## [0.4.5] - 2026-12-27

Windows release binaries now statically link the MSVC C runtime, removing the `Microsoft.VCRedist.2015+` runtime dependency from WinGet manifests.

### Changed

- Enabled `+crt-static` for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` in `.cargo/config.toml` (#42).
- Removed `Microsoft.VCRedist.2015+` `PackageDependencies` from `scripts/render-windows-manifests.py` (#42).
- Added a PE import-table check in `.github/workflows/release.yml` verifying no Windows release binary dynamically imports `vcruntime*.dll` (#42).

## [0.4.4] - 2026-12-27

Linux `nftables`, systemd headless, updater, and tray relaunch hardening verified live on Ubuntu 26.04.1 LTS (kernel 7.0.0-48-generic, GNOME 50 Wayland, `nftables` v1.1.6, Throne 1.4.6 and 1.4.7).

### Fixed

- Removed `AmbientCapabilities=` and `CapabilityBoundingSet=` from `throne-headless.service` rendering and the example unit so `setuid` `ThroneCore` (`04755 root:root`) retains the capabilities needed for TUN and `table inet throne-guard-<pid>`, and refreshed existing units automatically in `mode headless`, `start`, and `update-throne` (#39).
- Switched `table inet throne_sentinel` to a two-chain layout (`chain output` accepting DNATed loopback and `meta mark 0x00002023` preroute traffic while excluding `0x00002023` from `sentinel-vpn-marked`; `chain postrouting` allowing `0x00002023` only on `lo`, DHCP/NDP, active VPN TUN prefixes, and coexistence interfaces before `sentinel-drop-orphan-singbox`). Keeps live VPN ICMP and UDP working without `fib daddr oifname` (unsupported in `inet` output on kernel 7.0.0) and blocks leaks after `SIGKILL` of `ThroneCore` (#39, #40).
- Added orphan `table inet sing-box` cleanup gated by `has_live_singbox_owner_process()` with a `/proc/<pid>/comm` fallback on `PermissionDenied` so reduced-capability `throne-sentineld.service` preserves live `sing-box` tables while `unlock-direct` clears orphaned ones (#39).
- Hardened `ensure_linux_throne_core_setuid()` with ancestor directory checks up to `/`, `lstat`/`fstat` `(dev, ino)` verification, and fd-based `chmod 04755` before `ldd` and service teardown (#39).
- Replaced recursive portable `config/` copying in `upgrade_throne_linux()` with atomic `std::fs::rename()`, keeping the `.prev` backup on symlink, non-directory, conflict, or error, and moving a previous `.prev` containing `config` to `<app_path>.prev.<unix_now>` instead of deleting it (#39, #40).
- Fixed Linux `self-update` tray relaunch to match `throne-sentinel-tray.prev (deleted)` in `/proc/<pid>/exe`, gated `.prev` cleanup on root or inactive `throne-sentineld.service`, and detached the relaunch subshell with null stdio (#39).
- Passed `-appdata` in `mode gui` and restored `throne-headless.service` on launch failure; preflighted `setuid` before arming `throne-sentineld.service` in `start` and added `disarm_after_headless_failure()` to disarm both units and flush `nftables` when headless fails to start or dies during warmup (#39, #40).
- Stopped `throne-headless.service` before terminating Throne in `unlock-direct`, polled every 200 ms for up to 4 s for native and `sing-box` tables to disappear, checked unit existence before removal in `rollback`, and replaced `pgrep`/`pkill` in `terminate_throne_linux()` with `/proc/<pid>/exe` plus `/proc/<pid>/comm` fallback (#39, #40).
- Tightened Unix `is_safe_iface_name()` maximum length from 32 to 15 bytes (`IFNAMSIZ` - 1) (#40).

### Changed

- Updated `docs/linux-nftables.md` and `docs/linux-nftables.ru.md` for the two-chain `nftables` layout and noted `CAP_NET_RAW` (since Linux 5.17) alongside `CAP_NET_ADMIN` for `SO_MARK` (#39).

## [0.4.3] - 2026-12-26

Tray menus now show the & character correctly in labels and in profile and group names on Windows, macOS, and Linux.

### Fixed

- Escaped `&` in every muda tray menu label, covering static items such as Deep Test (Ping, IP & Speed), Pause Guard & VPN, and Resume Guard & VPN, and dynamic profile and group names, on Windows (Win32), macOS, and Linux (GTK) (#37).

## [0.4.2] - 2026-12-26

Windows updater pre-checks, `Core.exe` AppID recognition, UAC result reporting, and desktop process launch hardening, verified on a physical Windows 11 x64 PC with Throne 1.4.6 and 1.4.7. Also includes dashboard and egress routing fixes for all platforms.

### Fixed

- Fixed Windows `update-throne` to check that `Throne.exe` exists at `throne.app_path` before downloading or extracting, rejecting per-user GUI-only installs upfront with an actionable message pointing to `install --with-headless` (#35).
- Made `wait_for_throne_exit`, `terminate_updated_throne`, and `windows_wfp` recognize `Core.exe` (Throne 1.4.7) alongside `ThroneCore.exe`, validating image paths as a sibling `Throne.exe`, `core\`, or `<ProgramFiles>\Throne Core\` so unrelated binaries such as Adobe `CoreSync.exe` never match (#35).
- Elevated UAC actions now report their actual errors and non-fatal notices back to the caller instead of failing silently under `SW_HIDE`, using an internal correlation ID (`--result-id`) and a protected result file in `C:\ProgramData\Throne Sentinel\logs` (#35).
- Made Windows `stop` remove `status.json` only after `flush_firewall()` succeeds and path validation passes, and return any wait timeout error (#35).
- Made headless startup retry Throne API `409` responses while Throne finishes starting or stopping, emit a non-fatal notice instead of rolling back a healthy install when post-install resume fails, and made `mode gui` wait up to 12s for a local API, restore `ThroneHeadless` on launch failure, and emit a notice when the GUI stays alive without a local API (#35).
- Reset the disabled state of top-bar action buttons (Refresh, Check Public IP, Check for Updates, Copy Diagnostics) in the `doAction` `finally` block of the Battle-Card dashboard (`dashboard.js`) (#35).

### Changed

- Cleaned up `.prev.<PID>` backups after a successful upgrade or self-update, falling back to `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` when Windows holds a lock on the running binary (#35).
- Made the CLI updater and tray state share `sentinel_core::ipc::classify_egress_routing`, checking `DaemonStatus.at` freshness (`<= 120s`) and failing closed on unknown state, with direct checks running only when bypass or direct mode is fresh or the daemon is confirmed stopped with the kill switch disarmed (#35).
- Ran Windows tray notifications through a detached `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` WinRT toast (#35).
- Made Windows `launch_desktop_process` add `TOKEN_ADJUST_DEFAULT` and `TOKEN_ADJUST_SESSIONID`, enable `SeIncreaseQuotaPrivilege` and `SeImpersonatePrivilege` best-effort, set `lpCurrentDirectory` to the executable directory, and group `explorer.exe` by `(session_id, user_sid)` (#35).

## [0.4.1] - 2026-12-25

Windows headless installs from per-user Throne paths and SSH Session 0 are supported, and WFP AppID resolution is hardened based on physical Windows 11 x64 testing. Dependencies and CI workflows are refreshed.

### Added

- Added allowlisted runtime staging in Windows `install --with-headless` to copy Throne from user-writable `%APPDATA%\Throne`, `%LOCALAPPDATA%\Programs\Throne`, or a custom `throne.app_path` into `%ProgramFiles%\Throne`. Staging copies executables, DLLs, `core\`, `rule-sets\`, and Qt plugin DLLs (excluding `config\`, `*.pdb`, and installers), pins ancestor and leaf directories with `FILE_LIST_DIRECTORY` and no `FILE_SHARE_DELETE`, verifies `GetFinalPathNameByHandleW` on every copied file, stages atomically via `Throne.staging-<pid>` and `MoveFileExW(..., 0)` under RAII `StagedRuntime`, prints SHA-256 digests for all staged executables and DLLs before promotion, and requires confirmation (`[y/N]` on an interactive TTY for the same account, or `--yes` for cross-account and non-interactive runs). The `mode headless` command does not stage automatically; it refuses a missing or user-writable `throne.app_path` and directs users to run `install --with-headless` first (#31).
- Added `Core.exe` and trusted `%ProgramFiles%\Throne Core\<hex8>\ThroneCore.exe` (`CoreElevation`) AppID support to `windows-wfp`, plus a narrowed user-profile GUI fallback for `Throne.exe`, `ThroneCore.exe`, `Core.exe`, and `core\ThroneCore.exe` (excluding `sing-box.exe` and `xray.exe`) with a one-time notice (#31).

### Changed

- Hardened Windows Session 0 desktop user detection. An explicit `sentinel.user` in `--config` takes priority and rejects invalid values; the fallback after the desktop shell window checks the `%SystemRoot%\explorer.exe` full image path and fails closed on unreadable processes or multiple signed-in desktop users; service SID checks use `IsWellKnownSid` instead of localized names; `ProfileList` lookups format binary SIDs in safe Rust; and `allow_user_data_access` pins ancestors and verifies final handle paths before applying `TRUSTEE_IS_SID` grants (#31).
- Made per-candidate `windows-wfp` AppID lookup errors non-fatal with rate-limited warnings so bad or deny-SYSTEM files cannot block kill-switch re-arming, and wired `update_sentinel_user` on config reload (#31).
- Upgraded `windows-sys` to `0.101` (#20), `toml` to `1.2` (#22), and `rand` to `0.10` and `base64` to `0.23` without `simd-unsafe` (#27).
- Sped up Rust CI, switched Security CodeQL to diff-aware runs, muted noisy Semgrep `unsafe-usage` FFI notes, and bumped GitHub Actions dependencies (#24, #25, #26, #29).
- Refreshed documentation, Windows WFP guides, and GitHub Pages metadata for `v0.4.1`, recording physical Windows 11 x64 verification with Throne 1.4.7 (#31, #32).

### Fixed

- Fixed Windows `run_install` rollback ordering so `config.toml` bytes are restored (or newly created config is removed), `InstallRollback` is created before stopping services or GUI, and `app_guard` and `config_guard` release before removing staged runtime directories or restoring `config.toml` (#31).
- Retried `ETXTBSY` when spawning firewall coexistence hooks and serialized hook unit tests (#28).

## [0.4.0] - 2026-12-10

Windows joins macOS and Linux. The fallback guard runs as a Windows service and keeps its WFP policy armed across Throne restarts.

### Added

- The `windows-wfp` backend uses `windows-sys` 0.61 directly, without shell commands. It registers a persistent WFP provider and sublayer and installs persistent and boot-time filters at `ALE_AUTH_CONNECT_V4` and `ALE_AUTH_CONNECT_V6`. The persistent rules descend from weight 15 to 1. They permit loopback, DHCP, IGMP, NDP, Throne AppIDs, Wintun and coexistence interface LUIDs, and `allow_cidrs`. The DNS rule blocks TCP and UDP ports 53 and 853, including Smart Multi-Homed Name Resolution traffic from `Dnscache`, before the LAN CIDR permits. The last rules block the active WAN adapter and deny all remaining traffic. The daemon reconnects to BFE and repairs missing or modified filters.
- `firewall.interface = "auto"` tracks the physical WAN adapter via IP Helper (`GetIfTable2` and `GetIpForwardTable2`). The egress probe reports Windows offline when it finds no active default route.
- `ThroneSentinel` depends on BFE. The optional `ThroneHeadless` service depends on `ThroneSentinel` and `Tcpip`. The SCM wrapper runs Throne in a Job Object with `KILL_ON_JOB_CLOSE`. The local control pipe `\\.\pipe\throne-sentineld` grants access to LocalSystem and built-in administrators with `D:P(A;;GA;;;SY)(A;;GA;;;BA)` and rejects remote clients with `PIPE_REJECT_REMOTE_CLIENTS`. Desktop actions elevate through `ShellExecuteExW` with `runas`, strip the verbatim disk prefix from the executable path, and quote arguments for `CommandLineToArgvW` parsing.
- The Windows CLI supports `install [--with-headless]`, `verify`, `rollback`, `unlock-direct`, `mode gui|headless`, `stop`, `start`, and `uninstall [--purge-config]`.
- The release workflow builds Windows ZIPs for `amd64` on `windows-latest` and `arm64` on `windows-11-arm`. Each includes the template from `packaging/windows/config.windows.toml`. The deterministic `scripts/render-windows-manifests.py` renderer generates WinGet 1.9.0 schema and Scoop manifests for those archives. See the Windows setup guides in [English](docs/windows-wfp.md) and [Russian](docs/windows-wfp.ru.md).

### Changed

- On Windows, `self-update` atomically renames each installed executable to a `.prev.<PID>` backup. `update-throne` renames the entire Throne directory to a `.prev.<PID>` backup before swapping in the staged tree. Both check ACL trust and attempt rollback if the update fails. ZIP extraction rejects Windows device names and alternate data stream paths.
- The Windows tray uses `windows_subsystem = "windows"`, updates its hover tooltip from live status, queries services through read-only SCM handles, and starts CLI actions with `CREATE_NO_WINDOW`.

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
