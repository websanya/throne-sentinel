use crate::{FirewallBackend, GuardSnapshot};
use anyhow::{Context, Result, bail};
use sentinel_core::{CoexistenceConfig, FirewallConfig, config::is_safe_iface_name};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const FALLBACK_ANCHOR: &str = "com.apple/001.throne-sentinel-fallback";
pub const COEXISTENCE_ANCHOR: &str = "com.apple/000.throne-sentinel-coexistence";
pub const PF_REF_FILE: &str = "/var/run/throne-sentinel.pfref";
const FALLBACK_DEFAULT_IFACE: &str = "en0";

/// Returns true for loopback, TUN/TAP, WireGuard, Apple peer-to-peer, and other virtual interfaces
/// that must never be selected as the physical WAN interface in `interface = "auto"` mode.
pub fn is_virtual_tunnel_iface(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || !is_safe_iface_name(trimmed) {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "lo", "utun", "tun", "tap", "wg", "ipsec", "ppp", "gif", "stf", "awdl", "llw", "anpi",
        "vmenet", "feth",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn accept_physical_iface(raw: &str) -> Option<String> {
    let candidate = raw.trim();
    if candidate.is_empty() || !is_safe_iface_name(candidate) || is_virtual_tunnel_iface(candidate)
    {
        return None;
    }
    Some(candidate.to_string())
}

/// Parses `PrimaryInterface : en0` from `scutil` `show State:/Network/Global/IPv4|IPv6`.
pub fn parse_scutil_primary_interface(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PrimaryInterface") {
            if let Some((_, val)) = rest.split_once(':') {
                if let Some(iface) = accept_physical_iface(val) {
                    return Some(iface);
                }
            }
        }
    }
    None
}

/// Parses `Network interfaces: en0 en5` from `scutil --nwi`.
pub fn parse_scutil_nwi_interface(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Network interfaces:") {
            for tok in rest.split_whitespace() {
                if let Some(iface) = accept_physical_iface(tok) {
                    return Some(iface);
                }
            }
        }
    }
    None
}

/// Parses `interface: en0` from `/sbin/route -n get default`.
pub fn parse_route_default_interface(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            if let Some(iface) = accept_physical_iface(rest) {
                return Some(iface);
            }
        }
    }
    None
}

/// Parses the default route Netif column from `/usr/sbin/netstat -rn -f inet`.
pub fn parse_netstat_default_interface(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first().copied() == Some("default") {
            if let Some(netif) = cols.get(3) {
                if let Some(iface) = accept_physical_iface(netif) {
                    return Some(iface);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn run_scutil_query(script: &str) -> Option<String> {
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Dynamically detects the active physical WAN interface on macOS (Wi-Fi, USB-C/Thunderbolt
/// Ethernet, dock adapters), ignoring VPN `utun*` and loopback interfaces.
pub fn detect_primary_wan_interface() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Some(out) = run_scutil_query("show State:/Network/Global/IPv4\n") {
            if let Some(iface) = parse_scutil_primary_interface(&out) {
                return Some(iface);
            }
        }
        if let Some(out) = run_scutil_query("show State:/Network/Global/IPv6\n") {
            if let Some(iface) = parse_scutil_primary_interface(&out) {
                return Some(iface);
            }
        }
        if let Ok(out) = Command::new("/usr/sbin/scutil").arg("--nwi").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(iface) = parse_scutil_nwi_interface(&text) {
                    return Some(iface);
                }
            }
        }
        if let Ok(out) = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(iface) = parse_route_default_interface(&text) {
                    return Some(iface);
                }
            }
        }
        if let Ok(out) = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(iface) = parse_netstat_default_interface(&text) {
                    return Some(iface);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub struct MacosPfBackend {
    last_rules_text: String,
    last_normalized_rules: String,
    last_coexistence_rules: String,
    last_normalized_coexistence: String,
    last_resolved_iface: Option<String>,
}

impl MacosPfBackend {
    pub fn new() -> Self {
        Self {
            last_rules_text: String::new(),
            last_normalized_rules: String::new(),
            last_coexistence_rules: String::new(),
            last_normalized_coexistence: String::new(),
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
        // Fail-closed during brief offline / sleep-wake transitions: retain last valid WAN iface
        self.last_resolved_iface
            .clone()
            .unwrap_or_else(|| FALLBACK_DEFAULT_IFACE.to_string())
    }

    pub fn render_rules_for_iface(
        &self,
        cfg: &FirewallConfig,
        iface: &str,
        bypass_active: bool,
    ) -> String {
        if bypass_active {
            return String::new();
        }
        let mut out = String::new();

        out.push_str("# Managed by throne-sentineld (fail-closed fallback guard)\n");
        if !cfg.lan_v4.is_empty() {
            out.push_str(&format!(
                "table <sentinel_lan4> const {{ {} }}\n",
                cfg.lan_v4.join(", ")
            ));
        }
        if !cfg.lan_v6.is_empty() {
            out.push_str(&format!(
                "table <sentinel_lan6> const {{ {} }}\n",
                cfg.lan_v6.join(", ")
            ));
        }
        out.push('\n');
        out.push_str("pass out quick on lo0 all no state\n");
        out.push_str("pass out quick inet proto udp from any port 68 to any port 67 no state\n");
        out.push_str("pass out quick inet6 proto udp from any port 546 to any port 547 no state\n");
        out.push_str("pass out quick inet6 proto 58 all icmp6-type { 130 131 132 133 134 135 136 137 143 } no state\n");
        out.push_str("pass out quick inet proto 2 from any to 224.0.0.0/4 no state\n");

        for cidr in &cfg.allow_cidrs {
            let family = if cidr.contains(':') { "inet6" } else { "inet" };
            out.push_str(&format!(
                "pass out quick {family} from any to {cidr} no state label \"sentinel-allow-cidr\"\n"
            ));
        }

        out.push('\n');
        if cfg.block_dns_leaks {
            out.push_str(
                "block drop out quick proto { tcp, udp } from any to any port { 53, 853 }\n",
            );
        }
        if !cfg.lan_v4.is_empty() {
            out.push_str(&format!(
                "block drop out quick on {iface} inet to ! <sentinel_lan4> label \"sentinel-fallback-wan-ipv4\"\n"
            ));
        }
        if !cfg.lan_v6.is_empty() {
            out.push_str(&format!(
                "block drop out quick on {iface} inet6 to ! <sentinel_lan6>\n"
            ));
        }
        out.push_str(&format!(
            "pass out quick on {iface} inet from ({iface}) to ({iface}:network) no state\n"
        ));
        out.push_str(&format!(
            "pass out quick on {iface} inet6 from ({iface}) to ({iface}:network) no state\n"
        ));
        out.push_str(&format!(
            "pass out quick on {iface} inet6 from ({iface}) to fe80::/10 no state\n"
        ));
        out.push_str("block drop out quick all\n");
        out
    }

    fn run_pfctl(args: &[&str], stdin_data: Option<&str>) -> Result<String> {
        let mut cmd = Command::new("/sbin/pfctl");
        cmd.args(args);
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn /sbin/pfctl {:?}", args))?;
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data.as_bytes())?;
            }
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            bail!("pfctl {:?} failed: {}", args, err.trim());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn normalize_rules(anchor: &str, rules: &str) -> Result<String> {
        let raw = Self::run_pfctl(&["-nv", "-o", "none", "-a", anchor, "-f", "-"], Some(rules))?;
        let filtered: Vec<&str> = raw
            .lines()
            .filter(|l| l.starts_with("pass ") || l.starts_with("block "))
            .collect();
        Ok(filtered.join("\n"))
    }

    fn current_anchor_rules(anchor: &str) -> Result<String> {
        let raw = Self::run_pfctl(&["-a", anchor, "-s", "rules"], None)?;
        let filtered: Vec<&str> = raw
            .lines()
            .filter(|l| l.starts_with("pass ") || l.starts_with("block "))
            .collect();
        Ok(filtered.join("\n"))
    }

    fn ensure_root_anchor_present() -> Result<()> {
        let main_rules = Self::run_pfctl(&["-s", "rules"], None)?;
        if !main_rules.contains("anchor \"com.apple/*\"") {
            bail!("PF main ruleset is missing anchor \"com.apple/*\"");
        }
        Ok(())
    }

    fn pf_reference_alive() -> bool {
        let Ok(content) = std::fs::read_to_string(PF_REF_FILE) else {
            return false;
        };
        let parts: Vec<&str> = content.split_whitespace().collect();
        if parts.len() != 2 {
            return false;
        }
        let token = parts[0];
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(refs) = Self::run_pfctl(&["-s", "References"], None) else {
            return false;
        };
        refs.lines()
            .any(|line| line.split_whitespace().any(|w| w == token))
    }

    fn acquire_pf_reference() -> Result<()> {
        if Self::pf_reference_alive() {
            return Ok(());
        }
        let out = Command::new("/sbin/pfctl")
            .arg("-E")
            .output()
            .context("run /sbin/pfctl -E")?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !out.status.success() {
            bail!("pfctl -E failed: {}", combined.trim());
        }
        let token = combined
            .lines()
            .find_map(|line| {
                let trimmed = line.trim();
                if trimmed.starts_with("Token") {
                    trimmed.split(':').nth(1).map(|s| s.trim().to_string())
                } else {
                    None
                }
            })
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            .context("failed to parse pfctl -E token")?;

        let tmp = format!("{PF_REF_FILE}.tmp");
        std::fs::write(&tmp, format!("{token} {}\n", std::process::id()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp, PF_REF_FILE)?;
        Ok(())
    }

    fn pf_is_enabled() -> bool {
        Self::run_pfctl(&["-s", "info"], None)
            .map(|s| s.lines().any(|l| l.starts_with("Status: Enabled")))
            .unwrap_or(false)
    }

    fn detect_native_guard() -> Option<bool> {
        let anchors = Self::run_pfctl(&["-a", "com.apple", "-s", "Anchors"], None).ok()?;
        for line in anchors.lines() {
            let name = line.trim();
            if name.starts_with("com.apple/000.throne-guard.") {
                if let Ok(rules) = Self::run_pfctl(&["-a", name, "-s", "rules"], None) {
                    if !rules.trim().is_empty() {
                        return Some(true);
                    }
                }
            }
        }
        Some(false)
    }

    fn flush_coexistence_anchor(&mut self) {
        let _ = Self::run_pfctl(&["-a", COEXISTENCE_ANCHOR, "-F", "rules"], None);
        self.last_coexistence_rules.clear();
        self.last_normalized_coexistence.clear();
    }

    fn refresh_coexistence(&mut self, coex: &CoexistenceConfig) -> (bool, usize) {
        if !coex.is_configured() {
            if !self.last_coexistence_rules.is_empty() {
                self.flush_coexistence_anchor();
            }
            return (false, 0);
        }

        let Some(rules) = build_coexistence_rules(coex) else {
            self.flush_coexistence_anchor();
            return (false, 0);
        };

        if rules.trim().is_empty() {
            self.flush_coexistence_anchor();
            return (false, 0);
        }

        if rules != self.last_coexistence_rules {
            match Self::normalize_rules(COEXISTENCE_ANCHOR, &rules) {
                Ok(norm) => {
                    self.last_normalized_coexistence = norm;
                    self.last_coexistence_rules = rules.clone();
                }
                Err(e) => {
                    eprintln!("[sentineld] invalid coexistence PF rules (flushing anchor): {e}");
                    self.flush_coexistence_anchor();
                    return (false, 0);
                }
            }
        }

        let actual = Self::current_anchor_rules(COEXISTENCE_ANCHOR).unwrap_or_default();
        if actual != self.last_normalized_coexistence {
            if let Err(e) = Self::run_pfctl(
                &["-o", "none", "-a", COEXISTENCE_ANCHOR, "-f", "-"],
                Some(&rules),
            ) {
                eprintln!("[sentineld] failed to load coexistence anchor: {e}");
                self.flush_coexistence_anchor();
                return (false, 0);
            }
        }

        let rule_count = self
            .last_normalized_coexistence
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        (rule_count > 0, rule_count)
    }
}

impl Default for MacosPfBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for MacosPfBackend {
    fn backend_name(&self) -> &'static str {
        "macos-pf"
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
        self.render_rules_for_iface(cfg, &iface, bypass_active)
    }

    fn ensure_guard(&mut self, cfg: &FirewallConfig, bypass_active: bool) -> Result<GuardSnapshot> {
        Self::ensure_root_anchor_present()?;
        let active_iface = self.resolve_interface(&cfg.interface);

        if bypass_active {
            let _ = Self::run_pfctl(&["-a", FALLBACK_ANCHOR, "-F", "rules"], None);
            let native_guard = Self::detect_native_guard();
            return Ok(GuardSnapshot {
                fallback_active: false,
                native_guard,
                coexistence_active: false,
                coexistence_rules: 0,
                active_interface: Some(active_iface),
            });
        }

        let desired = self.render_rules_for_iface(cfg, &active_iface, false);
        if desired != self.last_rules_text {
            self.last_normalized_rules = Self::normalize_rules(FALLBACK_ANCHOR, &desired)?;
            self.last_rules_text = desired.clone();
        }

        let actual = Self::current_anchor_rules(FALLBACK_ANCHOR).unwrap_or_default();
        if actual != self.last_normalized_rules {
            Self::run_pfctl(
                &["-o", "none", "-a", FALLBACK_ANCHOR, "-f", "-"],
                Some(&desired),
            )?;
        }

        Self::acquire_pf_reference()?;
        let (coex_active, coex_rules) = self.refresh_coexistence(&cfg.coexistence);
        let fallback_active = Self::pf_is_enabled();
        let native_guard = Self::detect_native_guard();

        Ok(GuardSnapshot {
            fallback_active,
            native_guard,
            coexistence_active: coex_active,
            coexistence_rules: coex_rules,
            active_interface: Some(active_iface),
        })
    }

    fn flush_all(&mut self) -> Result<()> {
        let _ = Self::run_pfctl(&["-a", FALLBACK_ANCHOR, "-F", "all"], None);
        let _ = Self::run_pfctl(&["-a", COEXISTENCE_ANCHOR, "-F", "all"], None);
        self.last_rules_text.clear();
        self.last_normalized_rules.clear();
        self.last_coexistence_rules.clear();
        self.last_normalized_coexistence.clear();
        Ok(())
    }

    fn flush_native_guards(&mut self) -> Result<()> {
        if let Ok(anchors) = Self::run_pfctl(&["-a", "com.apple", "-s", "Anchors"], None) {
            for line in anchors.lines() {
                let name = line.trim();
                if name.starts_with("com.apple/000.throne-guard.") {
                    let _ = Self::run_pfctl(&["-a", name, "-F", "all"], None);
                }
            }
        }
        Ok(())
    }
}

/// Ensures a file or hook executable is root-owned, not a symlink, and not group/world writable
/// (including its parent directory).
#[cfg(unix)]
fn verify_root_owned_safe(path: &Path, require_exec: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("lstat coexistence path {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlink coexistence path: {}", path.display());
    }
    if !meta.is_file() {
        bail!("coexistence path is not a regular file: {}", path.display());
    }
    if meta.uid() != 0 {
        bail!(
            "refusing non-root coexistence file {} (uid={})",
            path.display(),
            meta.uid()
        );
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 {
        bail!(
            "refusing group/world-writable coexistence file {} (mode={:o})",
            path.display(),
            mode & 0o777
        );
    }
    if require_exec && (mode & 0o100) == 0 {
        bail!(
            "coexistence dynamic_rules_command is not executable: {}",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = std::fs::symlink_metadata(parent) {
            if pmeta.uid() != 0 || (pmeta.mode() & 0o022) != 0 {
                bail!(
                    "refusing coexistence path inside unsafe parent {} (uid={}, mode={:o})",
                    parent.display(),
                    pmeta.uid(),
                    pmeta.mode() & 0o777
                );
            }
        }
    }
    Ok(())
}

const MAX_HOOK_STDOUT_BYTES: u64 = 64 * 1024;
const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

fn run_hook_with_timeout(path: &Path) -> Result<String> {
    run_hook_with_timeout_duration(path, HOOK_TIMEOUT)
}

pub(crate) fn run_hook_with_timeout_duration(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<String> {
    use std::io::Read;
    use std::time::Instant;

    let mut child = Command::new(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn coexistence command {}", path.display()))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe.take() {
            let _ = r.take(MAX_HOOK_STDOUT_BYTES + 1).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe.take() {
            let _ = r.take(8 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!(
                        "coexistence command {} timed out after {}ms",
                        path.display(),
                        timeout.as_millis()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if stdout_bytes.len() as u64 > MAX_HOOK_STDOUT_BYTES {
        bail!(
            "coexistence command {} output exceeded {} KiB limit",
            path.display(),
            MAX_HOOK_STDOUT_BYTES / 1024
        );
    }
    if !status.success() {
        bail!(
            "coexistence command {} exited {}: {}",
            path.display(),
            status,
            String::from_utf8_lossy(&stderr_bytes).trim()
        );
    }
    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

#[cfg(not(unix))]
fn verify_root_owned_safe(_path: &Path, _require_exec: bool) -> Result<()> {
    Ok(())
}

fn build_coexistence_rules(coex: &CoexistenceConfig) -> Option<String> {
    let mut combined = String::new();

    // 1. Static interface allow rules
    for iface in &coex.allow_interfaces {
        combined.push_str(&format!(
            "pass out quick on {iface} all no state label \"sentinel-coexistence-iface\"\n"
        ));
    }

    // 2. Optional static root-owned PF file
    let file_str = coex.extra_rules_file.trim();
    if !file_str.is_empty() {
        let p = Path::new(file_str);
        match verify_root_owned_safe(p, false) {
            Ok(()) => {
                if let Ok(content) = std::fs::read_to_string(p) {
                    combined.push_str(&content);
                    if !content.ends_with('\n') {
                        combined.push('\n');
                    }
                }
            }
            Err(e) => {
                eprintln!("[sentineld] {e}");
                return None;
            }
        }
    }

    // 3. Optional dynamic root-owned rules generator (executed directly without shell, bounded timeout & stdout)
    let cmd_str = coex.dynamic_rules_command.trim();
    if !cmd_str.is_empty() {
        let p = Path::new(cmd_str);
        match verify_root_owned_safe(p, true) {
            Ok(()) => match run_hook_with_timeout(p) {
                Ok(stdout) => {
                    if !stdout.trim().is_empty() {
                        combined.push_str(&stdout);
                        if !stdout.ends_with('\n') {
                            combined.push('\n');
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

    Some(combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_fail_closed_pf_rules() {
        let cfg = FirewallConfig {
            allow_cidrs: vec!["10.20.30.0/24".into()],
            ..Default::default()
        };
        let fw = MacosPfBackend::new();
        let rules = fw.render_rules(&cfg, false);
        assert!(rules.contains("table <sentinel_lan4>"));
        assert!(rules.contains("sentinel-allow-cidr"));
        assert!(rules.contains("port { 53, 853 }"));
        assert!(rules.contains("block drop out quick all"));
    }

    #[test]
    fn bypass_mode_renders_empty_rules() {
        let cfg = FirewallConfig::default();
        let fw = MacosPfBackend::new();
        assert!(fw.render_rules(&cfg, true).is_empty());
    }

    #[test]
    fn parses_scutil_nwi_route_and_netstat_ignoring_virtual_tunnels() {
        assert!(is_virtual_tunnel_iface("utun12"));
        assert!(is_virtual_tunnel_iface("lo0"));
        assert!(is_virtual_tunnel_iface("wg0"));
        assert!(is_virtual_tunnel_iface("awdl0"));
        assert!(!is_virtual_tunnel_iface("en0"));
        assert!(!is_virtual_tunnel_iface("en5"));

        let scutil_ok = r#"
<dictionary> {
  PrimaryInterface : en0
  PrimaryService : 8E69CF9B-AEFC-4B9F-9FE9-056D3E89D133
  Router : 192.168.150.1
}
"#;
        assert_eq!(
            parse_scutil_primary_interface(scutil_ok).as_deref(),
            Some("en0")
        );

        let scutil_tun = "<dictionary> {\n  PrimaryInterface : utun12\n}\n";
        assert_eq!(parse_scutil_primary_interface(scutil_tun), None);

        let nwi = "IPv4 network interface information\nNetwork interfaces: lo0 utun12 en5 en0\n";
        assert_eq!(parse_scutil_nwi_interface(nwi).as_deref(), Some("en5"));

        let route_eth = "   route to: default\n    gateway: 10.0.0.1\n  interface: en7\n";
        assert_eq!(
            parse_route_default_interface(route_eth).as_deref(),
            Some("en7")
        );

        let route_tun = "   route to: default\n  interface: utun8\n";
        assert_eq!(parse_route_default_interface(route_tun), None);

        let netstat_out = r#"
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
1                  utun12             UGSc                utun12
default            192.168.150.1      UGScg                  en5
127                127.0.0.1          UCS                    lo0
"#;
        assert_eq!(
            parse_netstat_default_interface(netstat_out).as_deref(),
            Some("en5")
        );
    }

    #[test]
    fn auto_interface_renders_resolved_wan_interface() {
        let cfg = FirewallConfig {
            interface: "auto".into(),
            ..Default::default()
        };
        let fw = MacosPfBackend::new();
        let rules = fw.render_rules_for_iface(&cfg, "en5", false);
        assert!(rules.contains("on en5 inet to ! <sentinel_lan4>"));
        assert!(rules.contains("on en5 inet from (en5) to (en5:network)"));
        assert!(rules.contains("block drop out quick all"));
    }

    #[cfg(unix)]
    #[test]
    fn hook_timeout_kills_hanging_dynamic_rules_command() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("hang.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 10\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let started = Instant::now();
        let res = run_hook_with_timeout_duration(&script, Duration::from_millis(250));
        let elapsed = started.elapsed();

        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("timed out"));
        assert!(
            elapsed < Duration::from_secs(2),
            "hanging hook took too long to terminate: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hook_rejects_oversized_stdout() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("flood.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nhead -c 70000 /dev/zero | tr '\\0' 'a'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let res = run_hook_with_timeout_duration(&script, Duration::from_secs(3));
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("exceeded"));
    }
}
