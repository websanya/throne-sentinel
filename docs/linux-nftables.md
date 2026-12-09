# Linux nftables guard and systemd setup

`throne-sentineld` enforces a fail-closed fallback firewall on Linux through a dedicated `table inet throne_sentinel` with `policy drop` on the `output` hook. It never modifies or flushes foreign tables owned by UFW, Docker, firewalld, or Throne itself.

## How table inet throne_sentinel works

Netfilter evaluates every base chain attached to `hook output` in priority order. A `drop` in any table drops the packet immediately, while an `accept` only exits that chain and hands the packet to the next table. Because of that, `throne-sentineld` keeps its own table self-contained and atomic:

```nft
add table inet throne_sentinel
flush table inet throne_sentinel
table inet throne_sentinel {
    set sentinel_lan4 { ... }
    set sentinel_lan6 { ... }
    chain output {
        type filter hook output priority filter + 10; policy drop;
        ...
    }
}
```

Every reload runs `nft -c -f -` first and commits `add table` + `flush table` + new rules in a single kernel transaction. On first boot, there is no error for a missing table, and during reload there is no leak window.

Packets pass `table inet throne_sentinel` only when they match one of these rules:

- Loopback (`oifname "lo"`), DHCPv4/DHCPv6, ICMPv6 neighbor discovery (NDP/MLD), and IGMP.
- Active VPN TUN interfaces (`tun*`, `utun*`, `throne*`, `nekoray*`, `singbox*`), which the kernel destroys immediately if Throne or `sing-box` exits.
- Upstream proxy sockets tagged with a non-zero kernel mark (`meta mark != 0`). Setting `SO_MARK` on Linux requires `CAP_NET_ADMIN`, so unprivileged apps cannot bypass the guard.
- Configured coexistence interfaces (`firewall.coexistence.allow_interfaces`), root-owned `extra_rules_file` statements, and `dynamic_rules_command` output.
- Explicit `firewall.allow_cidrs` entries.
- Local LAN ranges (`@sentinel_lan4` and `@sentinel_lan6`) after the optional plaintext DNS leak drop on ports `53` and `853`.

Everything else hits `policy drop`. If Throne crashes or drops its TUN device while `throne-sentineld` is armed, ordinary application traffic cannot fall back to the physical WAN interface.

## Auto WAN detection

With `firewall.interface = "auto"` (the Linux default), `throne-sentineld` inspects `ip -4 route show default` and `ip -6 route show default`, picks the lowest-metric physical interface, and ignores virtual or container prefixes (`lo`, `tun*`, `wg*`, `tailscale*`, `docker*`, `br-*`, `veth*`, `virbr*`, `podman*`, `throne*`, `nekoray*`, `singbox*`). If a VPN hijacks the main default route, the daemon falls back to `ip -o link show up` and prefers interfaces in `state UP`.

Across brief DHCP renewals or suspend/resume cycles, the daemon keeps the last valid WAN interface instead of dropping back to an unconfigured state.

## Coexistence with Docker, UFW, firewalld, WireGuard, and Tailscale

- Docker container forwarding runs on `hook forward` and `nat`, outside `chain output`. Host-to-container RFC1918 traffic passes through `@sentinel_lan4`. For non-RFC1918 container bridges, add the bridge name to `firewall.coexistence.allow_interfaces`.
- UFW and firewalld live in their own tables (`inet filter`, `ip filter`, `inet firewalld`). `throne-sentineld` only creates, flushes, or deletes `inet throne_sentinel`.
- WireGuard (`wg0`) and Tailscale (`tailscale0`) work side by side when listed in `firewall.coexistence.allow_interfaces`.

Coexistence files (`extra_rules_file`) and dynamic hooks (`dynamic_rules_command`) must be regular, root-owned files (`uid=0`), non-symlinks, and not group- or world-writable (including their parent directory). Dynamic hooks are killed after 3 seconds and capped at 64 KiB of stdout. If coexistence rules fail `nft -c -f -`, the daemon logs the error and loads the core fail-closed ruleset without coexistence.

## Installing on Debian/Ubuntu (.deb) or standalone

From a GitHub Release `.deb` package (built with `--features packaged`):

```bash
sudo apt install ./throne-sentinel_<version>_amd64.deb
sudoedit /etc/throne-sentinel/config.toml
sudo systemctl enable --now throne-sentineld.service
throne-sentinel verify
```

The `.deb` post-install script intentionally does not start `throne-sentineld.service` automatically, so installing the package over SSH cannot lock you out before you review `/etc/throne-sentinel/config.toml` and verify `sentinel.user`. Removing the package stops the service and deletes `table inet throne_sentinel`.

From a standalone release archive (`.zip` or `.tar.gz`):

```bash
sudo ./throne-sentinel install
# Or manage Throne headless via systemd too:
sudo ./throne-sentinel install --with-headless
```

`install` places binaries in `/usr/local/lib/throne-sentinel/bin/`, writes `/etc/systemd/system/throne-sentineld.service` and the Polkit policy `/usr/share/polkit-1/actions/io.github.websanya.throne-sentinel.policy`, starts the daemon, and runs `verify`.

## Hardening, desktop GUI, and Polkit elevation

`throne-sentineld.service` starts `Before=network-pre.target` with `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `LogsDirectory=throne-sentinel`, and `CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE`.

When `--with-headless` is enabled, `throne-headless.service` runs `Throne --headless` as `sentinel.user` with `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW`. Keeping file ownership on the desktop user avoids permission conflicts when switching between `throne-sentinel mode gui` and `throne-sentinel mode headless`.

Desktop tray actions (`bypass`, `direct`, `lock`, `mode`, `stop`, `start`) elevate via `/usr/bin/pkexec` using the installed Polkit policy. On headless servers without Polkit, run the same CLI commands under `sudo`.

Known Linux desktop and networking caveats:

- Vanilla GNOME hides AppIndicator tray icons until `gnome-shell-extension-appindicator` is enabled. On KDE Plasma, XFCE, Cinnamon, and MATE the tray icon appears out of the box once `libayatana-appindicator3-1` (recommended by the `.deb`) is installed.
- Minimal tiling window managers (Sway, i3, Hyprland) require a running Polkit authentication agent for `--gui-auth` buttons in the tray; without one, `pkexec` exits with a missing-agent error and privileged commands should be run via `sudo` in a terminal.
- On pure Wayland sessions without XWayland, install `wl-clipboard` (`wl-copy`) so the tray's copy-diagnostics action works reliably.
- Because Netfilter evaluates every `output` base chain regardless of earlier `accept` verdicts, Throne must run in TUN mode (routing via `tun*`/`throne*`/`singbox*` with `SO_MARK != 0` on upstream sockets). System-proxy-only mode without TUN requires explicit `allow_cidrs`, `coexistence`, or `bypass`.
- If a system `nftables.service` script runs `flush ruleset` after `throne-sentineld.service` starts at boot, `throne-sentineld` re-creates `table inet throne_sentinel` on its next reconcile tick (`poll_interval_secs`, default 3 seconds).

## Recovery and clean removal

Inspect live rules without changing anything:

```bash
sudo nft list table inet throne_sentinel
throne-sentinel status
```

Emergency unlock to direct internet (works even if `throne-sentineld` is stopped):

```bash
sudo throne-sentinel unlock-direct
```

Full removal of systemd units, Polkit policy, installed binaries, and `table inet throne_sentinel`:

```bash
sudo throne-sentinel uninstall
# Add --purge-config to delete /etc/throne-sentinel and /var/log/throne-sentinel
```
