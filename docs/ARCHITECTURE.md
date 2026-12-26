# Architecture

`throne-sentinel` runs as a split-privilege control plane around `Throne --headless`. It keeps the network kill switch fail closed even if Throne crashes, restarts, or boots after the OS network stack, while keeping day-to-day UI and CLI operations unprivileged.

Version `v0.4.3` supports all three platforms (3/3).

| Platform | Firewall | Service manager | Privileged control |
|---|---|---|---|
| macOS 13+ | PF | `launchd` | Unix socket, Touch ID or admin prompt |
| Linux | `nftables` | `systemd` | Unix socket, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Windows Services | Named pipe, UAC |

On Linux, the daemon applies `table inet throne_sentinel` with an output policy of `drop`. See the [Linux setup and firewall guide](linux-nftables.md).

## Workspace layout

The Rust workspace (`edition = "2024"`, MSRV `1.90`) is split into three libraries and three binaries:

- `crates/sentinel-core` defines configuration, layered TOML loading, input validation, SemVer comparison, and shared IPC types (`DaemonStatus`, `ControlRequest`, `ControlResponse`).
- `crates/sentinel-api`: native Throne API v1 encrypted TCP client, live `inbound` proxy address resolution, ordered HTTPS egress prober, and fail-closed GitHub release downloader with SHA-256 verification and zip safety checks.
- `crates/sentinel-fw` defines `FirewallBackend` and provides `MacosPfBackend`, `LinuxNftBackend` (`linux-nftables`), and `WindowsWfpBackend` (`windows-wfp`).
- `crates/sentinel-daemon` (`throne-sentineld`) reconciles firewall rules every `poll_interval_secs`, manages timed bypasses and indefinite DIRECT pauses, and serves privileged requests over a Unix socket or Windows named pipe.
- `crates/sentinel-cli` (`throne-sentinel`) handles operator commands, desktop elevation (`--gui-auth`), service installation, mode switching, and updates.
- `crates/sentinel-tray` (`throne-sentinel-tray`) runs unprivileged in the macOS menu bar or the Linux or Windows system tray and serves the loopback Battle-Card Web UI (`tiny_http`).

## macOS process and privilege boundaries

```mermaid
flowchart TB
    subgraph Unprivileged["Unprivileged user session"]
        CLI["throne-sentinel CLI"]
        TRAY["throne-sentinel-tray (LaunchAgent)"]
        UI["Battle-Card Web UI (127.0.0.1:9097)"]
        TRAY --> UI
        TRAY -->|Touch ID / osascript elevation| CLI
    end

    subgraph ThroneProc["Throne process (user + setuid ThroneCore)"]
        API["Throne API v1 (127.0.0.1:9095)"]
        CORE["ThroneCore (TUN + native PF guard)"]
        API --> CORE
    end

    subgraph Root["Privileged root LaunchDaemon"]
        DAEMON["throne-sentineld"]
        SOCK["/var/run/throne-sentineld.sock (0600, uid 0)"]
        STATUS["/var/run/throne-sentinel.status.json (0644)"]
        DAEMON --- SOCK
        DAEMON --> STATUS
    end

    subgraph Kernel["macOS Packet Filter (com.apple/*)"]
        G0["000.throne-guard.* (Throne native)"]
        C0["000.throne-sentinel-coexistence"]
        F1["001.throne-sentinel-fallback"]
    end

    CLI -->|Encrypted TCP v1| API
    TRAY -->|Encrypted TCP v1| API
    CLI -->|Elevated root IPC| SOCK
    TRAY -.->|Read-only status| STATUS
    CORE --> G0
    DAEMON --> C0
    DAEMON --> F1
```

Two separation rules apply at every boundary:

1. `throne-sentinel-tray` never holds root privileges and never talks directly to `/sbin/pfctl` or `/var/run/throne-sentineld.sock`. Any state-changing privileged action (`bypass`, `lock`, `unlock-direct`, `mode`, `stop`, `start`, `restart-throne`, `update-throne`) spawns `throne-sentinel --gui-auth`, which triggers the native macOS Touch ID / Administrator dialog.
2. `throne-sentineld` loads configuration strictly via `SentinelConfig::load_for_daemon`, which reads only the explicit `--config` path or `/Library/Application Support/Throne Sentinel/config.toml`. It never merges `~/.config/throne-sentinel/config.toml`, preventing an unprivileged user from injecting `dynamic_rules_command` or loosening firewall rules. Unprivileged CLI and tray invocations deep-merge `~/.config/throne-sentinel/config.toml` over the system config so user preferences (`default_group`, `egress_endpoints`, `dashboard_addr`) work without duplicating system settings.

## macOS PF anchor stack and auto WAN tracking

macOS evaluates sub-anchors inside `com.apple/*` in lexicographical order:

1. `com.apple/000.throne-guard.*` (managed by Throne): passes outbound packets inside the VPN TUN interface and packets addressed to the active upstream proxy endpoint.
2. `com.apple/000.throne-sentinel-coexistence` (managed by `throne-sentineld`): optional rules for corporate or split-tunnel VPNs (`allow_interfaces`, static `extra_rules_file`, and dynamic `dynamic_rules_command`).
3. `com.apple/001.throne-sentinel-fallback` (managed by `throne-sentineld`): allows loopback (`lo0`), DHCP/DHCPv6, NDP/ICMPv6, IGMP, configured `allow_cidrs`, and local LAN traffic on the active WAN interface; blocks DNS leaks on TCP/UDP `53` and `853`; blocks all non-LAN outbound traffic on the WAN interface; and finishes with `block drop out quick all`.

Because `001.throne-sentinel-fallback` sits after `000.throne-guard.*`, normal VPN traffic passes at priority `000`. If Throne crashes, hangs, or restarts during boot or upgrade, `000.throne-guard.*` disappears or stops updating while `001.throne-sentinel-fallback` remains armed and drops every packet bound for the public internet.

To keep macOS PF enabled even if Throne releases its own PF reference, `throne-sentineld` acquires an independent `pfctl -E` reference token and records it in `/var/run/throne-sentinel.pfref`. On each reconcile cycle (default 3 seconds), the daemon normalizes the rendered ruleset with `pfctl -nv -o none`, compares it with live anchor state, and reloads only when rules drift or the WAN interface changes.

### Dynamic WAN resolution (`firewall.interface = "auto"`)

When `firewall.interface` is set to `"auto"`, `MacosPfBackend` resolves the active physical WAN interface on every reconcile tick in order:

1. `scutil` query `State:/Network/Global/IPv4` (`PrimaryInterface`), then `IPv6`.
2. `scutil --nwi` (`Network interfaces:`).
3. `/sbin/route -n get default` (`interface:`).
4. `/usr/sbin/netstat -rn -f inet` (default route `Netif` column).

Virtual and tunnel prefixes (`lo*`, `utun*`, `tun*`, `tap*`, `wg*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, `awdl*`, `llw*`, `anpi*`, `vmenet*`, `feth*`) are rejected so an active Throne `utun` interface is never mistaken for the physical WAN adapter. When you plug in or unplug a USB-C or Thunderbolt Ethernet adapter (`en0` <-> `en5`), the daemon detects the switch on the next tick and reloads `001.throne-sentinel-fallback`. During brief offline gaps (sleep/wake or Wi-Fi roaming), `MacosPfBackend` retains the last valid physical interface (defaulting to `en0` if none was seen yet) so PF never transitions to fail open.

### Corporate VPN coexistence hook safety

Before reading `extra_rules_file` or executing `dynamic_rules_command`, `throne-sentineld` runs `lstat` on both the target file and its parent directory to verify:

- The target is a regular file, not a symlink.
- Both file and parent directory are owned by UID `0` (`root`).
- Neither file nor parent directory is group- or world-writable (`mode & 0o022 == 0`).
- For `dynamic_rules_command`, the owner execute bit is set (`0o100`).

The command runs directly via `Command::new(path)` with no shell, a 3-second wall-clock timeout (process killed on expiry), and a 64 KiB stdout cap. Printed rules are syntax-checked with `pfctl -nv -o none` before loading. Any validation error, timeout, oversized output, non-zero exit, or empty stdout flushes `000.throne-sentinel-coexistence` rather than leaving stale exceptions behind.

## Windows services, firewall, and control pipe

The Service Control Manager (SCM) starts `ThroneSentinel` after BFE. The optional `ThroneHeadless` service depends on `ThroneSentinel` and `Tcpip`. It runs `Throne.exe --headless` as LocalSystem inside a Job Object with `KILL_ON_JOB_CLOSE`.

`WindowsWfpBackend` calls WFP through `windows-sys` 0.101. It uses persistent filters in a dedicated sublayer on `ALE_AUTH_CONNECT_V4/V6`, with default deny at weight 1. Separate boot-time filters guard traffic until BFE starts. The daemon reconnects to BFE and repairs missing or modified rules in a transaction. With `firewall.interface = "auto"`, IP Helper tracks the physical WAN interface.

The control pipe `\\.\pipe\throne-sentineld` grants access to LocalSystem and built-in administrators through the protected DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. `PIPE_REJECT_REMOTE_CLIENTS` limits the pipe to local clients. Privileged tray actions invoke the CLI with `--gui-auth`. The CLI calls `ShellExecuteExW` with `runas` to prompt for UAC. It strips the verbatim disk prefix from the executable path and quotes arguments for `CommandLineToArgvW` parsing. The elevated CLI sends guard control requests over the pipe and manages services through SCM.

For installation, filter ordering, and recovery commands, see the [Windows setup guide](windows-wfp.md).

## Unix control socket and lock ordering

`throne-sentineld` listens on `/var/run/throne-sentineld.sock` (`0600`). For each connection, it verifies peer UID `0` via `getpeereid` on macOS/BSD (`SO_PEERCRED` on Linux), caps concurrent handlers at 16, and caps request lines at 8 KiB.

Bypass and lock transitions deliberately release the state mutex before calling Throne API v1 over TCP. While `disarm_for_bypass` or `rearm_after_bypass` waits on Throne, `Ping` and `Status` requests continue responding without blocking, and PF fallback is armed before Throne re-arming during `Lock` so there is no leak window.

## Throne API v1 wire protocol and egress probing

`sentinel-api` implements Throne's encrypted localhost protocol directly:

1. Client connects to `127.0.0.1:9095` and sends `0x01 || c_rand(16)`.
2. Server replies with `s_rand(16)`.
3. Both sides derive directional 32-byte keys using `HMAC-SHA256`:
   - `k_c2s = HMAC(api_key, "c2s" || s_rand || c_rand)`
   - `k_s2c = HMAC(api_key, "s2c" || c_rand || s_rand)`
4. Each JSON frame is encrypted with `ChaCha20-Poly1305`, a big-endian 12-byte counter nonce (`4 zero bytes || u64 counter`), and the 4-byte big-endian ciphertext length prefix as AAD.

For egress checks and GitHub API calls, `effective_proxy_addr` prefers the live `inbound.address` and `inbound.port` returned by `/v1/status` (normalizing `0.0.0.0` or `::` to `127.0.0.1`), falling back to `throne.proxy_addr`. `probe_egress_with_endpoints` checks for a default OS route first (reporting `offline: true` when disconnected so tray status stays gray instead of false red), then iterates through `throne.egress_endpoints` (Cloudflare trace endpoints plus `https://api.ipify.org?format=json`) and validates that the parsed IP address is a real IPv4/IPv6 literal.

## Battle-Card Web UI security model

`throne-sentinel-tray` binds `tiny_http` strictly to loopback (`127.0.0.1:9097` by default; non-loopback bind addresses are refused). Every tray launch generates a 128-bit random session token passed to the browser in the URL fragment (`/#token=<hex>`). `dashboard.js` moves the token into `sessionStorage`, strips the fragment via `history.replaceState`, and sends it on `/api/*` requests via the `X-Sentinel-Token` header.

The server enforces:

- Constant-time token verification (`subtle::ConstantTimeEq`).
- `Host` allowlist (`127.0.0.1`, `localhost`, `[::1]`) against DNS rebinding.
- `Origin` allowlist on `POST /api/action` against cross-site requests.
- 64 KiB body cap (`413` on overflow) and 16 concurrent request cap (`503` on saturation).
- Strict response headers (`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
- Pure DOM node construction with zero `innerHTML` or `outerHTML` (enforced in CI).

## Atomic updater and compatibility contract

Both `update-throne` and `self-update` require HTTPS downloads and a matching SHA-256 from the GitHub release digest or `SHA256SUMS.txt`. They enforce download and ZIP expansion limits and reject zip-slip paths and symlinks. On Unix they use private staging directories. On Windows they check path and ACL trust and reject device names and alternate data streams in ZIP entries.

During `update-throne` on macOS:

1. Pre-upgrade session state (`was_running`, active profile ID, `tun`) is recorded while `001.throne-sentinel-fallback` stays armed.
2. `Throne.app` is moved to `Throne.app.prev`, the extracted bundle is installed with quarantine removed and `ThroneCore` set to `4755 root:wheel`, and Throne is restarted.
3. Before accepting the upgrade, `evaluate_upgrade_contract` verifies non-empty version, `capabilities.headless == true` (when running as LaunchDaemon), active tunnel recovery (`state == "running"` and `core == true`), `kill_switch == "armed"`, presence of the `000.throne-guard.*` PF anchor, and healthy live egress (skipped only when offline).
4. If any contract check fails within the deadline, `Throne.app.prev` is restored and restarted automatically.

When `throne-sentinel` is compiled with `--features packaged` (used by Homebrew) or runs from a package manager prefix (`/opt/homebrew/`, `/usr/local/Cellar/`, `/usr/bin/`), `self-update` refuses to overwrite managed files and prints the package manager upgrade command instead.

On Windows, `self-update` renames installed executables to `.prev.<PID>` before replacement. `update-throne` stages and swaps the Throne directory. Both attempt to restore the previous installation if the swap or subsequent verification fails.

## Roadmap

Version `v1.0.0` is planned to replace the localhost Battle-Card with a native `gpui` window and ship signed installers.
