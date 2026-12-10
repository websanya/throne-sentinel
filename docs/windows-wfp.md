# Windows WFP guard and service setup

[На русском](windows-wfp.ru.md)

`throne-sentineld` uses Windows Filtering Platform (WFP) to block outbound connections that would otherwise fall back to the physical network when Throne's tunnel goes down.

## How the WFP guard works

Sentinel registers a dedicated WFP provider and sublayer named Throne Sentinel. Its persistent filters sit at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6`. WFP checks the highest matching weight in the sublayer first. Across sublayers, a `BLOCK` can override a `PERMIT`. For example, Windows Defender Firewall can still block a connection that Sentinel permits. [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)

| Weight | Persistent rule |
| --- | --- |
| 15 | Permit loopback, DHCP, IPv4 IGMP multicast, and IPv6 link-local and link-local multicast ICMPv6. |
| 14 | Permit AppIDs for the Throne executables found under `throne.app_path`. |
| 13 | Permit recognized active tunnel adapters and adapters listed in `firewall.coexistence.allow_interfaces`. |
| 12 | Permit destinations in `firewall.allow_cidrs`. |
| 10 | Block TCP and UDP to remote ports 53 and 853 when `firewall.block_dns_leaks` is enabled. |
| 8 | Permit configured LAN destinations. |
| 2 | Block connections on the selected WAN adapter. |
| 1 | Block all other connections, even when WAN detection finds no adapter. |

The weight 10 rule also catches DNS sent by the Windows DNS Client service (`Dnscache`) under Smart Multi-Homed Name Resolution. Higher weight permits still apply. The rule matches ports, so DNS over HTTPS on port 443 is subject to the rest of the policy. [Windows DNS Client policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution)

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

To install and start the headless Throne service as well, use `.\throne-sentinel.exe install --with-headless`. Headless mode requires an existing Throne installation in a directory with trusted ACLs. If Throne is outside `C:\Program Files\Throne`, edit a copy of the bundled `config.toml.example` and pass it with the global `--config` flag before `install` on the first install. For an existing installation, edit the system config.

The installer copies the executables to `C:\Program Files\Throne Sentinel\bin\` and adds the directory to the machine `PATH`. It registers `ThroneSentinelTray` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` to launch the tray at sign-in.

The system config and status file are `C:\ProgramData\Throne Sentinel\config.toml` and `C:\ProgramData\Throne Sentinel\status.json`. The installer records the desktop account in `sentinel.user` when it creates the config. The non-elevated CLI and tray can use an overlay at `%APPDATA%\Throne Sentinel\config.toml`. The service reads the system config.

The release workflow generates WinGet and Scoop manifests for the same ZIPs. These are portable packages. Run `throne-sentinel install` from an elevated terminal to register and start the services.

## Services, control pipe, and UAC

`ThroneSentinel` depends on `BFE` and runs the guard. The optional `ThroneHeadless` depends on `ThroneSentinel` and `Tcpip`. Its Service Control Manager (SCM) wrapper starts `Throne.exe --headless` in a Job Object that terminates the child processes when the job closes.

The local control pipe is `\\.\pipe\throne-sentineld`. Its protected DACL, `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, grants access to LocalSystem and built-in administrators. `PIPE_REJECT_REMOTE_CLIENTS` rejects remote clients. The tray uses UAC for privileged actions via `ShellExecuteExW` with the `runas` verb. Use an elevated terminal for `install`, `verify`, and `rollback`.

`ThroneHeadless` runs as `LocalSystem`. The service checks that the Throne executable tree is protected against unprivileged writes. When switching back with `throne-sentinel mode gui`, Sentinel stops the headless service and, where needed, grants the configured desktop account access to the shared Throne `config` directory before starting the GUI.

## Updates

`self-update` and `update-throne` verify release checksums and require trusted paths and ACLs for the installation. `update-throne` stages a replacement directory next to the installed Throne directory, renames the old directory to a `.prev.<PID>` backup, then renames the staged directory into place. It attempts to restore the previous installation if startup or verification fails.

`self-update` renames each existing binary to `.prev.<PID>` and writes its replacement with a protected ACL. If the swap or service restart fails, the updater attempts to restore the backups. Each rename is atomic. The full update spans multiple filesystem operations.

## Recovery and removal

From an elevated PowerShell, inspect status, check the services and the control pipe, and export the live WFP filters.

```powershell
throne-sentinel status
throne-sentinel verify
netsh wfp show filters
```

Find the Throne Sentinel provider or sublayer in the filter export. `throne-sentineld --print-rules` prints the planned rules from configuration.

- Run `throne-sentinel unlock-direct` to pause the guard for direct access. If the control pipe is unavailable, the command stops the services and clears the WFP rules directly.
- Run `throne-sentinel stop` to stop both installed services, set them to manual startup, and clear the guard. `throne-sentinel start` re-enables them.
- Run `throne-sentinel rollback` to stop the services and clear the guard without changing their startup settings.

Run `throne-sentinel uninstall` to clear the guard and remove the services, installed binaries, machine `PATH` entry, and tray autostart. Windows can defer deletion of running binaries until restart. Add `--purge-config` to remove `C:\ProgramData\Throne Sentinel\`, including the config and logs.
