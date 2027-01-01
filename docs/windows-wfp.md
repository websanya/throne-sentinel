# Windows WFP guard and service setup

[На русском](windows-wfp.ru.md)

`throne-sentineld` uses Windows Filtering Platform (WFP) to block outbound connections that would otherwise fall back to the physical network when Throne's tunnel goes down.

## How the WFP guard works

Sentinel registers a dedicated WFP provider and sublayer named Throne Sentinel. Its persistent filters sit at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6`. WFP checks the highest matching weight in the sublayer first. Across sublayers, a `BLOCK` can override a `PERMIT`. For example, Windows Defender Firewall can still block a connection that Sentinel permits. [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)

| Weight | Persistent rule |
| --- | --- |
| 15 | Permit loopback, DHCP, IPv4 IGMP multicast, and IPv6 link-local and link-local multicast ICMPv6. |
| 14 | Permit AppIDs for the executables under `throne.app_path`, the trusted `%ProgramFiles%\Throne Core\<hex8>\ThroneCore.exe` (`CoreElevation`), and, when `throne.app_path` is `%ProgramFiles%\Throne` and `Throne.exe` is absent there, only `Throne.exe`, `ThroneCore.exe`, `Core.exe`, and `core\ThroneCore.exe` in the configured user's `%APPDATA%\Throne` or `%LOCALAPPDATA%\Programs\Throne` directory (the user-writable fallback excludes `sing-box.exe` and `xray.exe`, and Sentinel logs a one-time notice when the fallback is active). |
| 13 | Permit recognized active tunnel adapters and adapters listed in `firewall.coexistence.allow_interfaces`. |
| 12 | Permit destinations in `firewall.allow_cidrs`. |
| 10 | Block TCP and UDP to remote ports 53 and 853 when `firewall.block_dns_leaks` is enabled. |
| 8 | Permit configured LAN destinations. |
| 2 | Block connections on the selected WAN adapter. |
| 1 | Block all other connections, even when WAN detection finds no adapter. |

The weight 10 rule also catches DNS sent by the Windows DNS Client service (`Dnscache`) under Smart Multi-Homed Name Resolution. Higher weight permits still apply. The rule matches ports, so DNS over HTTPS on port 443 is subject to the rest of the policy. [Windows DNS Client policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution)

While the user-writable profile fallback in weight 14 is active, any process running as the configured user could place a binary matching any of the four permitted filenames (`Throne.exe`, `ThroneCore.exe`, `Core.exe`, or `core\ThroneCore.exe`) in `%APPDATA%\Throne` or `%LOCALAPPDATA%\Programs\Throne` to match that permit until Throne is installed in `%ProgramFiles%\Throne`.

Separate `BOOTTIME` filters in the universal sublayer permit loopback at weight 15 and block the rest at weight 0. When the Base Filtering Engine (BFE) starts, WFP switches to the `PERSISTENT` filters. While the guard is armed, the daemon checks for missing or changed filters every `poll_interval_secs` (3 seconds by default) and repairs the policy in one WFP transaction. [WFP at boot](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)

## Auto WAN detection

With `firewall.interface = "auto"`, Sentinel picks the lowest-metric default route on an active physical adapter across IPv4 and IPv6. It skips loopback, tunnels, and virtual adapters such as Hyper-V, WSL, WireGuard, and Tailscale. If no eligible default route remains, Sentinel tries an active physical Ethernet or Wi-Fi adapter.

If neither lookup returns a candidate during sleep or a DHCP renewal, the daemon keeps the last detected adapter until it finds another. To pin an adapter, set `firewall.interface` to its alias or name, such as `"Ethernet 2"`.

## Coexistence with other firewalls and tunnels

Windows Defender Firewall keeps its own rules. Use `Get-NetAdapter` to find the alias for a WireGuard, Tailscale, Hyper-V, or WSL adapter, and add the alias to `firewall.coexistence.allow_interfaces` to allow host connections through that adapter. When a VPN needs to reach a peer or relay over the physical network, add the destination address or range to `firewall.allow_cidrs`.

Use narrow destination ranges. Interface and CIDR permits take precedence over Sentinel's DNS block. `extra_rules_file` and `dynamic_rules_command` are Unix-only. The Windows backend logs a warning if either value is set and ignores both.

## Install from a standalone ZIP

Download the Windows ZIP for x64 (`amd64`) or Arm64 from the [GitHub releases](https://github.com/websanya/throne-sentinel/releases). Compare the archive's SHA-256 with `SHA256SUMS.txt` before extracting it. The binaries are unsigned, so SmartScreen may show a warning. [SmartScreen reputation](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)

Keep the three executables together. Open an elevated PowerShell in the extracted directory and run the installer.

```powershell
.\throne-sentinel.exe install
```

To install and start the headless Throne service as well, run `.\throne-sentinel.exe install --with-headless`. Only `install --with-headless`, not `mode headless`, copies an allowlisted admin-owned runtime (executables, DLLs, `core\`, `rule-sets\`, and Qt plugin DLLs, without `config\`, `*.pdb`, or installers) from `%APPDATA%\Throne`, `%LOCALAPPDATA%\Programs\Throne`, or a custom writable `throne.app_path` into `%ProgramFiles%\Throne`. It stages the copy atomically through a protected sibling directory, prints SHA-256 digests for all staged executables and DLLs before moving them into `%ProgramFiles%\Throne` (without authenticating them against a signed manifest), and updates `throne.app_path` in the system `config.toml` while keeping profiles in `%APPDATA%\Throne\config`.

Promoting any user-writable source requires confirmation (an interactive `[y/N]` prompt when the caller matches `sentinel.user`, or `--yes` for cross-account and non-interactive runs). The `mode headless` command refuses to start when `throne.app_path` is missing or user-writable, so run `throne-sentinel install --with-headless` first.

On first install in Session 0 (over SSH), an explicit `sentinel.user` in `--config` takes priority. Otherwise Sentinel checks the interactive desktop shell window, then the unique signed-in user running `%SystemRoot%\explorer.exe`, and finally the elevated caller token. It stops with an error if multiple interactive desktop users are signed in or only `LocalSystem` is present.

If Throne lives outside `%ProgramFiles%\Throne`, `%APPDATA%\Throne`, and `%LOCALAPPDATA%\Programs\Throne`, edit a copy of `config.toml.example` from the release ZIP (or `packaging/windows/config.windows.toml` in a source checkout) and pass it with the global `--config` flag before `install` on the first install. For an existing installation, edit the system config.

The installer copies the executables to `C:\Program Files\Throne Sentinel\bin\` and adds the directory to the machine `PATH`. It registers `ThroneSentinelTray` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` to launch the tray at sign-in.

The system config and status file are `C:\ProgramData\Throne Sentinel\config.toml` and `C:\ProgramData\Throne Sentinel\status.json`. The installer records the desktop account in `sentinel.user` when it creates the config. The non-elevated CLI and tray can use an overlay at `%APPDATA%\Throne Sentinel\config.toml`. The service reads the system config.

The release workflow renders a Scoop manifest for the same ZIPs. Add the Scoop bucket and install the portable binaries:

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
```

After installing, run `throne-sentinel install` and `throne-sentinel verify` from an elevated PowerShell window to register and start the services.

Updating through Scoop replaces only the portable folder, so re-run `throne-sentinel install` and `throne-sentinel verify` elevated afterwards to update the service copy in `C:\Program Files\Throne Sentinel\bin\`:

```powershell
scoop update throne-sentinel
```

Before removing the package with `scoop uninstall throne-sentinel`, run `throne-sentinel uninstall` from an elevated PowerShell window so services, startup entries, and WFP filters are removed cleanly.

The release also renders WinGet `1.28.0` manifests for portable installs, though the package is not published in `microsoft/winget-pkgs` yet.

## Services, control pipe, and UAC

`ThroneSentinel` depends on `BFE` and runs the guard. The optional `ThroneHeadless` depends on `ThroneSentinel` and `Tcpip`. Its Service Control Manager (SCM) wrapper starts `Throne.exe --headless` in a Job Object that terminates the child processes when the job closes.

The local control pipe is `\\.\pipe\throne-sentineld`. Its protected DACL, `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, grants access to LocalSystem and built-in administrators. `PIPE_REJECT_REMOTE_CLIENTS` rejects remote clients. The tray uses UAC for privileged actions via `ShellExecuteExW` with the `runas` verb. Use an elevated terminal for `install`, `verify`, and `rollback`.

`ThroneHeadless` runs as `LocalSystem`. The service checks that the Throne executable tree is protected against unprivileged writes. When switching back with `throne-sentinel mode gui`, Sentinel stops the headless service and, where needed, grants the configured desktop account access to the shared Throne `config` directory before starting the GUI. It then waits up to 12 seconds for a local API, restores `ThroneHeadless` if the desktop GUI fails to launch, and emits a non-fatal notice if the GUI stays alive without a local API.

## Updates

`self-update` and `update-throne` verify release checksums and require trusted paths and ACLs for the installation. `update-throne` stages a replacement directory next to the installed Throne directory, renames the old directory to a `.prev.<PID>` backup, then renames the staged directory into place. It attempts to restore the previous installation if startup or verification fails. Once `throne.app_path` points to `%ProgramFiles%\Throne`, `throne-sentinel update-throne` updates that protected copy, and changes made directly in `%APPDATA%\Throne` do not propagate automatically.

`self-update` renames each existing binary to `.prev.<PID>` and writes its replacement with a protected ACL. If the swap or service restart fails, the updater attempts to restore the backups. Each rename is atomic. The full update spans multiple filesystem operations.

`update-throne` checks that `Throne.exe` exists at `throne.app_path` before downloading or extracting, so a per-user GUI-only install is rejected upfront with a message pointing to `install --with-headless`. After a successful upgrade or self-update, `.prev.<PID>` backups are removed. If Windows still holds a backup locked, it is deleted at the next reboot.

## Recovery and removal

From an elevated PowerShell, inspect status, check the services and the control pipe, and export the live WFP filters.

```powershell
throne-sentinel status
throne-sentinel verify
netsh wfp show filters
```

Find the Throne Sentinel provider or sublayer in the filter export. `throne-sentineld --print-rules` prints the planned rules from configuration. On Windows, `throne-sentineld.exe` runs under SCM with `--service`, uses `--run-throne-service` as the internal SCM mode for `ThroneHeadless`, previews planned filters with `--print-rules`, and requires `--foreground` for interactive console execution. Launching it with no arguments prints guidance and exits 0 without arming persistent WFP filters, while passing `--config` without a mode flag exits with an error instead of starting the guard. After a `--foreground` run exits, persistent WFP filters stay armed until `throne-sentinel unlock-direct` or `throne-sentinel stop` runs.

- Run `throne-sentinel unlock-direct` to pause the guard for direct access. If the control pipe is unavailable, the command stops the services and clears the WFP rules directly.
- Run `throne-sentinel stop` to stop both installed services, set them to manual startup, and clear the guard. `throne-sentinel start` re-enables them.
- Run `throne-sentinel rollback` to stop the services and clear the guard without changing their startup settings.

Run `throne-sentinel uninstall` to clear the guard and remove the services, installed binaries, machine `PATH` entry, and tray autostart. Sentinel is removed, while Throne (the `%ProgramFiles%\Throne` copy when it is staged) and `%APPDATA%\Throne\config` stay intact. Windows can defer deletion of running binaries until restart. Add `--purge-config` to remove `C:\ProgramData\Throne Sentinel\`, including the config and logs.
