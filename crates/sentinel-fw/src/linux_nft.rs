use crate::unix_hooks::{run_hook_with_timeout, verify_root_owned_safe};
use crate::{FirewallBackend, GuardSnapshot};
use anyhow::{Context, Result, bail};
use sentinel_core::{CoexistenceConfig, FirewallConfig, config::is_safe_iface_name};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const NFT_TABLE_FAMILY: &str = "inet";
pub const NFT_TABLE_NAME: &str = "throne_sentinel";
const FALLBACK_DEFAULT_IFACE: &str = "eth0";

/// Returns true for loopback, TUN/TAP, WireGuard, container bridges, and other virtual Linux
/// interfaces that must never be selected as the physical WAN interface in `interface = "auto"` mode.
pub fn is_linux_virtual_iface(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || !is_safe_iface_name(trimmed) {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "lo",
        "tun",
        "tap",
        "utun",
        "wg",
        "tailscale",
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "podman",
        "sit",
        "gre",
        "ip6tnl",
        "ipip",
        "dummy",
        "zt",
        "nebula",
        "throne",
        "nekoray",
        "singbox",
        "kube-",
        "cali",
        "cilium",
        "lxcbr",
        "incusbr",
        "vboxnet",
        "vmnet",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn accept_physical_linux_iface(raw: &str) -> Option<String> {
    let candidate = raw.trim().trim_end_matches(':');
    // Strip VLAN/peer suffix such as `eth0@if12` returned by `ip -o link`
    let base = candidate.split('@').next().unwrap_or(candidate);
    if base.is_empty() || !is_safe_iface_name(base) || is_linux_virtual_iface(base) {
        return None;
    }
    Some(base.to_string())
}

/// Parses the lowest-metric physical default-route interface from `ip -4/-6 route show default`.
pub fn parse_ip_route_default_interface(stdout: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().copied() != Some("default") {
            continue;
        }
        let mut dev: Option<String> = None;
        let mut metric: u32 = u32::MAX;
        let mut i = 1;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "dev" => {
                    dev = accept_physical_linux_iface(tokens[i + 1]);
                    i += 2;
                }
                "metric" => {
                    if let Ok(m) = tokens[i + 1].parse::<u32>() {
                        metric = m;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let Some(iface) = dev {
            let replace = match &best {
                Some((best_metric, _)) => metric < *best_metric,
                None => true,
            };
            if replace {
                best = Some((metric, iface));
            }
        }
    }
    best.map(|(_, iface)| iface)
}

/// Fallback parser for `ip -o link show up` when the main default route is temporarily replaced
/// by a TUN interface or between DHCP renewals. Prefers interfaces in `state UP`.
pub fn parse_ip_link_physical_interface(stdout: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let _idx = parts.next();
        let Some(raw_iface) = parts.next() else {
            continue;
        };
        let Some(iface) = accept_physical_linux_iface(raw_iface) else {
            continue;
        };
        if line.contains("state UP") {
            return Some(iface);
        }
        if fallback.is_none() {
            fallback = Some(iface);
        }
    }
    fallback
}

/// Parses `nft list tables` output and returns `(family, table_name)` entries belonging to
/// Throne's native Linux kill switch (never our own `throne_sentinel` table or foreign tables
/// such as UFW, Docker, or firewalld).
pub fn parse_native_guard_tables(nft_list_tables: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in nft_list_tables.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "table" {
            let family = cols[1];
            let name = cols[2];
            if name == NFT_TABLE_NAME {
                continue;
            }
            let is_throne_native = name.starts_with("throne-guard")
                || name.starts_with("throne_guard")
                || name == "throne"
                || name.starts_with("nekoray")
                || name.starts_with("singbox_guard")
                || name.starts_with("sing-box-guard");
            if is_throne_native {
                out.push((family.to_string(), name.to_string()));
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn find_ip_bin() -> &'static str {
    for p in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"] {
        if Path::new(p).is_file() {
            return p;
        }
    }
    "ip"
}

fn find_nft_bin() -> &'static str {
    for p in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
        if Path::new(p).is_file() {
            return p;
        }
    }
    "nft"
}

/// Dynamically detects the active physical WAN interface on Linux (Ethernet, Wi-Fi, USB tethering),
/// ignoring VPN `tun*`/`wg*`, loopback, and container bridges.
pub fn detect_primary_wan_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let ip_bin = find_ip_bin();
        for args in [
            ["-4", "route", "show", "default"].as_slice(),
            ["-6", "route", "show", "default"].as_slice(),
        ] {
            if let Ok(out) = Command::new(ip_bin).args(args).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    if let Some(iface) = parse_ip_route_default_interface(&text) {
                        return Some(iface);
                    }
                }
            }
        }
        if let Ok(out) = Command::new(ip_bin)
            .args(["-o", "link", "show", "up"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(iface) = parse_ip_link_physical_interface(&text) {
                    return Some(iface);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn collect_coexistence_statements(coex: &CoexistenceConfig) -> Option<Vec<String>> {
    let mut rules = Vec::new();

    for iface in &coex.allow_interfaces {
        rules.push(format!(
            "oifname \"{iface}\" accept comment \"sentinel-coexistence-iface\""
        ));
    }

    let file_str = coex.extra_rules_file.trim();
    if !file_str.is_empty() {
        let p = Path::new(file_str);
        match verify_root_owned_safe(p, false) {
            Ok(()) => {
                if let Ok(content) = std::fs::read_to_string(p) {
                    for line in content.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() && !trimmed.starts_with('#') {
                            rules.push(trimmed.to_string());
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("[sentineld] {e}");
                return None;
            }
        }
    }

    let cmd_str = coex.dynamic_rules_command.trim();
    if !cmd_str.is_empty() {
        let p = Path::new(cmd_str);
        match verify_root_owned_safe(p, true) {
            Ok(()) => match run_hook_with_timeout(p) {
                Ok(stdout) => {
                    for line in stdout.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() && !trimmed.starts_with('#') {
                            rules.push(trimmed.to_string());
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[sentineld] {e}");
                    return None;
                }
            },
            Err(e) => {
                eprintln!("[sentineld] {e}");
                return None;
            }
        }
    }

    Some(rules)
}

pub struct LinuxNftBackend {
    last_rules_text: String,
    last_resolved_iface: Option<String>,
}

impl LinuxNftBackend {
    pub fn new() -> Self {
        Self {
            last_rules_text: String::new(),
            last_resolved_iface: None,
        }
    }

    pub fn resolve_interface(&mut self, configured: &str) -> String {
        if !configured.eq_ignore_ascii_case("auto") {
            return configured.to_string();
        }
        if let Some(detected) = detect_primary_wan_interface() {
            if self.last_resolved_iface.as_deref() != Some(detected.as_str()) {
                eprintln!(
                    "[sentineld] WAN interface auto-resolved: {:?} -> {detected}",
                    self.last_resolved_iface
                );
                self.last_resolved_iface = Some(detected.clone());
            }
            return detected;
        }
        // Fail-closed across brief offline / resume transitions: retain last valid WAN interface
        self.last_resolved_iface
            .clone()
            .unwrap_or_else(|| FALLBACK_DEFAULT_IFACE.to_string())
    }

    /// Renders an atomic, idempotent `nftables` transaction strictly scoped to
    /// `table inet throne_sentinel` without disturbing UFW, Docker, firewalld, or Throne tables.
    pub fn render_rules_for_iface(
        &self,
        cfg: &FirewallConfig,
        iface: &str,
        bypass_active: bool,
        coexistence_stmts: &[String],
    ) -> String {
        if bypass_active {
            return "# throne-sentinel: temporary timed bypass active\n".to_string();
        }

        let mut s = String::new();
        s.push_str("# Managed by throne-sentineld (fail-closed fallback guard)\n");
        s.push_str(&format!("add table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n"));
        s.push_str(&format!(
            "flush table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n"
        ));
        s.push_str(&format!("table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{\n"));

        if !cfg.lan_v4.is_empty() {
            s.push_str("    set sentinel_lan4 {\n");
            s.push_str("        type ipv4_addr\n");
            s.push_str("        flags interval\n");
            s.push_str("        auto-merge\n");
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                cfg.lan_v4.join(", ")
            ));
            s.push_str("    }\n");
        }
        if !cfg.lan_v6.is_empty() {
            s.push_str("    set sentinel_lan6 {\n");
            s.push_str("        type ipv6_addr\n");
            s.push_str("        flags interval\n");
            s.push_str("        auto-merge\n");
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                cfg.lan_v6.join(", ")
            ));
            s.push_str("    }\n");
        }

        s.push_str("    chain output {\n");
        s.push_str("        type filter hook output priority filter + 10; policy drop;\n");
        s.push_str("        oifname \"lo\" accept comment \"sentinel-loopback\"\n");
        s.push_str("        udp sport 68 udp dport 67 accept comment \"sentinel-dhcp4\"\n");
        s.push_str("        udp sport 546 udp dport 547 accept comment \"sentinel-dhcp6\"\n");
        s.push_str("        meta l4proto ipv6-icmp icmpv6 type { 130, 131, 132, 133, 134, 135, 136, 137, 143 } accept comment \"sentinel-ndp\"\n");
        s.push_str(
            "        ip protocol igmp ip daddr 224.0.0.0/4 accept comment \"sentinel-igmp\"\n",
        );

        // Allow traffic routed into active VPN TUN devices (these vanish immediately if Throne crashes)
        for tun_pat in ["tun*", "utun*", "throne*", "nekoray*", "singbox*"] {
            s.push_str(&format!(
                "        oifname \"{tun_pat}\" accept comment \"sentinel-vpn-tun\"\n"
            ));
        }
        // Allow CAP_NET_ADMIN-marked upstream proxy sockets (sing-box/Throne policy routing fwmark)
        s.push_str("        meta mark != 0 accept comment \"sentinel-vpn-marked\"\n");

        for stmt in coexistence_stmts {
            s.push_str(&format!("        {stmt}\n"));
        }

        for cidr in &cfg.allow_cidrs {
            if cidr.contains(':') {
                s.push_str(&format!(
                    "        ip6 daddr {cidr} accept comment \"sentinel-allow-cidr\"\n"
                ));
            } else {
                s.push_str(&format!(
                    "        ip daddr {cidr} accept comment \"sentinel-allow-cidr\"\n"
                ));
            }
        }

        if cfg.block_dns_leaks {
            s.push_str("        udp dport { 53, 853 } drop comment \"sentinel-block-dns-udp\"\n");
            s.push_str("        tcp dport { 53, 853 } drop comment \"sentinel-block-dns-tcp\"\n");
        }

        if !cfg.lan_v4.is_empty() {
            s.push_str("        ip daddr @sentinel_lan4 accept comment \"sentinel-lan4\"\n");
            s.push_str(&format!(
                "        oifname \"{iface}\" ip daddr != @sentinel_lan4 drop comment \"sentinel-fallback-wan-ipv4\"\n"
            ));
        }
        if !cfg.lan_v6.is_empty() {
            s.push_str("        ip6 daddr @sentinel_lan6 accept comment \"sentinel-lan6\"\n");
            s.push_str(&format!(
                "        oifname \"{iface}\" ip6 daddr != @sentinel_lan6 drop comment \"sentinel-fallback-wan-ipv6\"\n"
            ));
        }

        s.push_str("    }\n}\n");
        s
    }

    pub fn render_nft_rules(cfg: &FirewallConfig, bypass_active: bool) -> String {
        let fw = Self::new();
        fw.render_rules(cfg, bypass_active)
    }

    fn run_nft(args: &[&str], stdin_data: Option<&str>) -> Result<String> {
        let nft = find_nft_bin();
        let mut cmd = Command::new(nft);
        cmd.args(args);
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {nft} {:?}", args))?;
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data.as_bytes())?;
            }
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            bail!("nft {:?} failed: {}", args, err.trim());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn table_is_loaded() -> bool {
        Self::run_nft(&["list", "table", NFT_TABLE_FAMILY, NFT_TABLE_NAME], None)
            .map(|out| {
                out.contains("chain output")
                    && out.contains("policy drop")
                    && out.contains("sentinel-loopback")
            })
            .unwrap_or(false)
    }

    fn delete_sentinel_table() -> Result<()> {
        let script = format!(
            "add table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\ndelete table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME}\n"
        );
        Self::run_nft(&["-f", "-"], Some(&script))?;
        Ok(())
    }

    pub fn detect_native_guard() -> Option<bool> {
        let tables_out = Self::run_nft(&["list", "tables"], None).ok()?;
        let native_tables = parse_native_guard_tables(&tables_out);
        for (family, name) in native_tables {
            if let Ok(rules) = Self::run_nft(&["list", "table", &family, &name], None) {
                if rules.contains("chain ") {
                    return Some(true);
                }
            }
        }
        Some(false)
    }
}

impl Default for LinuxNftBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for LinuxNftBackend {
    fn backend_name(&self) -> &'static str {
        "linux-nftables"
    }

    fn render_rules(&self, cfg: &FirewallConfig, bypass_active: bool) -> String {
        let iface = if cfg.interface.eq_ignore_ascii_case("auto") {
            self.last_resolved_iface
                .clone()
                .or_else(detect_primary_wan_interface)
                .unwrap_or_else(|| FALLBACK_DEFAULT_IFACE.to_string())
        } else {
            cfg.interface.clone()
        };
        let coex_stmts: Vec<String> = cfg
            .coexistence
            .allow_interfaces
            .iter()
            .map(|i| format!("oifname \"{i}\" accept comment \"sentinel-coexistence-iface\""))
            .collect();
        self.render_rules_for_iface(cfg, &iface, bypass_active, &coex_stmts)
    }

    fn ensure_guard(&mut self, cfg: &FirewallConfig, bypass_active: bool) -> Result<GuardSnapshot> {
        let active_iface = self.resolve_interface(&cfg.interface);

        if bypass_active {
            Self::delete_sentinel_table()?;
            self.last_rules_text.clear();
            let native_guard = Self::detect_native_guard();
            return Ok(GuardSnapshot {
                fallback_active: false,
                native_guard,
                coexistence_active: false,
                coexistence_rules: 0,
                active_interface: Some(active_iface),
            });
        }

        let (mut coex_stmts, mut coex_active) = if cfg.coexistence.is_configured() {
            match collect_coexistence_statements(&cfg.coexistence) {
                Some(stmts) => {
                    let active = !stmts.is_empty();
                    (stmts, active)
                }
                None => (Vec::new(), false),
            }
        } else {
            (Vec::new(), false)
        };

        let mut desired = self.render_rules_for_iface(cfg, &active_iface, false, &coex_stmts);

        // Preflight syntax check; if coexistence rules caused a syntax error, fall back to core
        // fail-closed rules without coexistence rather than dropping protection.
        if desired != self.last_rules_text {
            if let Err(e) = Self::run_nft(&["-c", "-f", "-"], Some(&desired)) {
                if !coex_stmts.is_empty() {
                    eprintln!(
                        "[sentineld] invalid coexistence nftables rules (falling back to core guard): {e}"
                    );
                    coex_stmts.clear();
                    coex_active = false;
                    desired = self.render_rules_for_iface(cfg, &active_iface, false, &[]);
                    Self::run_nft(&["-c", "-f", "-"], Some(&desired))?;
                } else {
                    return Err(e);
                }
            }
        }

        if desired != self.last_rules_text || !Self::table_is_loaded() {
            Self::run_nft(&["-f", "-"], Some(&desired))?;
            self.last_rules_text = desired;
        }

        let fallback_active = Self::table_is_loaded();
        let native_guard = Self::detect_native_guard();

        Ok(GuardSnapshot {
            fallback_active,
            native_guard,
            coexistence_active: coex_active,
            coexistence_rules: coex_stmts.len(),
            active_interface: Some(active_iface),
        })
    }

    fn flush_all(&mut self) -> Result<()> {
        Self::delete_sentinel_table()?;
        self.last_rules_text.clear();
        Ok(())
    }

    fn flush_native_guards(&mut self) -> Result<()> {
        if let Ok(tables_out) = Self::run_nft(&["list", "tables"], None) {
            for (family, name) in parse_native_guard_tables(&tables_out) {
                let _ = Self::run_nft(&["delete", "table", &family, &name], None);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_linux_interfaces_and_accepts_physical() {
        for virt in [
            "lo",
            "tun0",
            "utun4",
            "wg0",
            "tailscale0",
            "docker0",
            "br-9c4f1a2b3c4d",
            "veth1a2b3c",
            "virbr0",
            "podman0",
            "throne-tun",
            "nekoray-tun",
            "singbox_tun",
        ] {
            assert!(
                is_linux_virtual_iface(virt),
                "expected {virt} to be treated as virtual"
            );
        }
        for phys in [
            "eth0", "enp0s3", "ens33", "eno1", "wlan0", "wlp2s0", "wlo1", "bond0", "usb0",
        ] {
            assert!(
                !is_linux_virtual_iface(phys),
                "expected {phys} to be treated as physical"
            );
        }
    }

    #[test]
    fn parses_ip_route_default_and_picks_lowest_metric_physical() {
        let route_out = "\
default dev tun0 scope link metric 10
default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.50 metric 600
default via 10.0.0.1 dev enp3s0 proto dhcp src 10.0.0.22 metric 100
";
        assert_eq!(
            parse_ip_route_default_interface(route_out).as_deref(),
            Some("enp3s0")
        );

        let only_tun = "default dev nekoray-tun scope link\n";
        assert_eq!(parse_ip_route_default_interface(only_tun), None);

        let v6_out = "default via fe80::1 dev wlan0 proto ra metric 600 pref medium\n";
        assert_eq!(
            parse_ip_route_default_interface(v6_out).as_deref(),
            Some("wlan0")
        );
    }

    #[test]
    fn parses_ip_link_fallback_preferring_state_up_physical() {
        let link_out = "\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT
2: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN
3: enp4s0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN
4: wlp0s20f3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
5: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 9000 state UNKNOWN
";
        assert_eq!(
            parse_ip_link_physical_interface(link_out).as_deref(),
            Some("wlp0s20f3")
        );
    }

    #[test]
    fn parses_native_guard_tables_without_touching_foreign_tables() {
        let tables = "\
table inet filter
table ip nat
table ip docker
table inet ufw
table inet firewalld
table inet throne_sentinel
table inet throne_guard_1234
table inet nekoray-tun
";
        let found = parse_native_guard_tables(tables);
        assert_eq!(
            found,
            vec![
                ("inet".to_string(), "throne_guard_1234".to_string()),
                ("inet".to_string(), "nekoray-tun".to_string()),
            ]
        );
    }

    #[test]
    fn renders_atomic_fail_closed_nftables_rules_with_coexistence() {
        let mut cfg = FirewallConfig {
            interface: "auto".into(),
            allow_cidrs: vec!["198.51.100.0/24".into(), "2001:db8::/32".into()],
            ..Default::default()
        };
        cfg.coexistence.allow_interfaces = vec!["wg0".into()];

        let fw = LinuxNftBackend::new();
        let coex = vec!["oifname \"wg0\" accept comment \"sentinel-coexistence-iface\"".into()];
        let rules = fw.render_rules_for_iface(&cfg, "enp0s3", false, &coex);

        assert!(rules.contains("add table inet throne_sentinel"));
        assert!(rules.contains("flush table inet throne_sentinel"));
        assert!(rules.contains("set sentinel_lan4"));
        assert!(rules.contains("flags interval"));
        assert!(rules.contains("policy drop;"));
        assert!(rules.contains("oifname \"lo\" accept"));
        assert!(rules.contains("oifname \"tun*\" accept"));
        assert!(rules.contains("meta mark != 0 accept"));
        assert!(rules.contains("oifname \"wg0\" accept"));
        assert!(rules.contains("ip daddr 198.51.100.0/24 accept"));
        assert!(rules.contains("ip6 daddr 2001:db8::/32 accept"));
        assert!(rules.contains("udp dport { 53, 853 } drop"));
        assert!(rules.contains("tcp dport { 53, 853 } drop"));
        assert!(rules.contains("oifname \"enp0s3\" ip daddr != @sentinel_lan4 drop"));
        assert!(rules.contains("oifname \"enp0s3\" ip6 daddr != @sentinel_lan6 drop"));
    }

    #[test]
    fn bypass_mode_renders_comment_only() {
        let cfg = FirewallConfig::default();
        let fw = LinuxNftBackend::new();
        let rules = fw.render_rules_for_iface(&cfg, "eth0", true, &[]);
        assert!(rules.contains("bypass active"));
        assert!(!rules.contains("policy drop"));
    }

    #[test]
    fn omits_empty_lan_sets_and_optional_dns_drop() {
        let cfg = FirewallConfig {
            lan_v4: Vec::new(),
            lan_v6: Vec::new(),
            block_dns_leaks: false,
            ..Default::default()
        };

        let fw = LinuxNftBackend::new();
        let rules = fw.render_rules_for_iface(&cfg, "wlan0", false, &[]);
        assert!(!rules.contains("set sentinel_lan4"));
        assert!(!rules.contains("set sentinel_lan6"));
        assert!(!rules.contains("dport { 53, 853 }"));
        assert!(rules.contains("policy drop;"));
    }
}
