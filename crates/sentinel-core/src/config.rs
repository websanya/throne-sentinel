use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SentinelConfig {
    pub throne: ThroneConfig,
    pub sentinel: SentinelSection,
    pub firewall: FirewallConfig,
}

pub const DEFAULT_EGRESS_ENDPOINTS: &[&str] = &[
    "https://1.1.1.1/cdn-cgi/trace",
    "https://1.0.0.1/cdn-cgi/trace",
    "https://cloudflare.com/cdn-cgi/trace",
    "https://api.ipify.org?format=json",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThroneConfig {
    pub api_addr: String,
    pub api_key_file: String,
    pub proxy_addr: String,
    pub app_path: String,
    pub github_repo: String,
    pub default_group: i64,
    pub egress_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SentinelSection {
    pub user: String,
    pub status_file: String,
    pub control_socket: String,
    pub poll_interval_secs: u64,
    pub dashboard_addr: String,
    pub self_github_repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub interface: String,
    pub lan_v4: Vec<String>,
    pub lan_v6: Vec<String>,
    pub block_dns_leaks: bool,
    pub allow_cidrs: Vec<String>,
    pub max_bypass_minutes: u64,
    pub coexistence: CoexistenceConfig,
}

/// Generic coexistence rules for corporate or split-tunnel VPNs (Check Point, Cisco,
/// GlobalProtect, WireGuard, Tailscale, etc.) evaluated before the fail-closed anchor.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CoexistenceConfig {
    /// Static tunnel/interface names allowed to pass outbound traffic (e.g. ["utun8", "wg0"]).
    pub allow_interfaces: Vec<String>,
    /// Optional path to a root-owned static firewall rules file loaded into the coexistence anchor.
    pub extra_rules_file: String,
    /// Optional path to a root-owned (mode 0700/0755, not group/world writable) executable that
    /// outputs dynamic firewall rules to stdout (e.g. for dynamic Office Mode VPN hosts).
    pub dynamic_rules_command: String,
}

impl CoexistenceConfig {
    pub fn is_configured(&self) -> bool {
        !self.allow_interfaces.is_empty()
            || !self.extra_rules_file.trim().is_empty()
            || !self.dynamic_rules_command.trim().is_empty()
    }
}

impl Default for ThroneConfig {
    fn default() -> Self {
        Self {
            api_addr: "127.0.0.1:9095".to_string(),
            api_key_file: String::new(),
            proxy_addr: "127.0.0.1:2080".to_string(),
            app_path: default_throne_app_path(),
            github_repo: "throneproj/Throne".to_string(),
            default_group: 1,
            egress_endpoints: DEFAULT_EGRESS_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl Default for SentinelSection {
    fn default() -> Self {
        Self {
            user: std::env::var("SUDO_USER")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_else(|_| "root".to_string()),
            status_file: default_status_file(),
            control_socket: default_control_socket(),
            poll_interval_secs: 3,
            dashboard_addr: "127.0.0.1:9097".to_string(),
            self_github_repo: "websanya/throne-sentinel".to_string(),
        }
    }
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            interface: default_wan_interface(),
            lan_v4: vec![
                "10.0.0.0/8".into(),
                "172.16.0.0/12".into(),
                "192.168.0.0/16".into(),
                "169.254.0.0/16".into(),
                "224.0.0.0/4".into(),
                "255.255.255.255/32".into(),
            ],
            lan_v6: vec!["fe80::/10".into(), "fc00::/7".into(), "ff00::/8".into()],
            block_dns_leaks: true,
            allow_cidrs: Vec::new(),
            max_bypass_minutes: 30,
            coexistence: CoexistenceConfig::default(),
        }
    }
}

pub fn default_config_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Throne Sentinel/config.toml")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/throne-sentinel/config.toml")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\Throne Sentinel\config.toml")
    }
}

pub fn user_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".config/throne-sentinel/config.toml"))
}

fn default_throne_app_path() -> String {
    #[cfg(target_os = "macos")]
    {
        "/Applications/Throne.app".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        "/opt/throne".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        r"C:\Program Files\Throne".to_string()
    }
}

fn default_status_file() -> String {
    #[cfg(unix)]
    {
        "/var/run/throne-sentinel.status.json".to_string()
    }
    #[cfg(windows)]
    {
        r"C:\ProgramData\Throne Sentinel\status.json".to_string()
    }
}

fn default_control_socket() -> String {
    #[cfg(unix)]
    {
        "/var/run/throne-sentineld.sock".to_string()
    }
    #[cfg(windows)]
    {
        r"\\.\pipe\throne-sentineld".to_string()
    }
}

fn default_wan_interface() -> String {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        "auto".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "eth0".to_string()
    }
}

fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is an infallible POSIX getter with no pointer arguments.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn merge_toml_value(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_map), toml::Value::Table(overlay_map)) => {
            for (k, v) in overlay_map {
                match base_map.get_mut(&k) {
                    Some(existing) => merge_toml_value(existing, v),
                    None => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (slot, overlay_val) => {
            *slot = overlay_val;
        }
    }
}

fn read_toml_value(path: &Path) -> Result<toml::Value> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
    toml::from_str::<toml::Value>(&raw)
        .with_context(|| format!("parse TOML config {}", path.display()))
}

impl SentinelConfig {
    fn finalize_parsed(mut cfg: Self) -> Result<Self> {
        if cfg.sentinel.user.trim().is_empty() {
            cfg.sentinel.user = SentinelSection::default().user;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads system config as base and optionally deep-merges a user overlay on top.
    /// Untouched keys from `system_path` are preserved when `user_path` overrides a subset.
    pub fn load_layered(system_path: &Path, user_path: Option<&Path>) -> Result<Self> {
        let mut merged: Option<toml::Value> = if system_path.exists() {
            Some(read_toml_value(system_path)?)
        } else {
            None
        };

        if let Some(up) = user_path {
            if up != system_path && up.exists() {
                let overlay = read_toml_value(up)?;
                match &mut merged {
                    Some(base) => merge_toml_value(base, overlay),
                    None => merged = Some(overlay),
                }
            }
        }

        let cfg = match merged {
            Some(val) => val
                .try_into::<Self>()
                .context("deserialize merged sentinel config")?,
            None => Self::default(),
        };
        Self::finalize_parsed(cfg)
    }

    /// Privileged daemon loader: reads strictly `explicit_path` (if provided) or the system
    /// config path, and NEVER merges unprivileged user overlays from `$HOME`.
    pub fn load_for_daemon(explicit_path: Option<&Path>) -> Result<Self> {
        if let Some(p) = explicit_path {
            let val = read_toml_value(p)?;
            let cfg = val
                .try_into::<Self>()
                .with_context(|| format!("deserialize config {}", p.display()))?;
            return Self::finalize_parsed(cfg);
        }
        Self::load_layered(&default_config_path(), None)
    }

    /// Standard loader for CLI and tray.
    /// - Explicit `--config` reads only that file.
    /// - Unprivileged runs deep-merge `~/.config/throne-sentinel/config.toml` over the system config.
    /// - Root runs never load unprivileged user overlays (defense-in-depth).
    pub fn load(explicit_path: Option<&Path>) -> Result<Self> {
        if let Some(p) = explicit_path {
            let val = read_toml_value(p)?;
            let cfg = val
                .try_into::<Self>()
                .with_context(|| format!("deserialize config {}", p.display()))?;
            return Self::finalize_parsed(cfg);
        }

        let overlay = if is_running_as_root() {
            None
        } else {
            user_config_path()
        };
        Self::load_layered(&default_config_path(), overlay.as_deref())
    }

    pub fn validate(&self) -> Result<()> {
        if !is_safe_username(&self.sentinel.user) {
            bail!("invalid sentinel.user: {}", self.sentinel.user);
        }
        if self.sentinel.poll_interval_secs == 0 || self.sentinel.poll_interval_secs > 60 {
            bail!("sentinel.poll_interval_secs must be between 1 and 60");
        }
        if self.throne.default_group <= 0 {
            bail!(
                "throne.default_group must be >= 1 (got {})",
                self.throne.default_group
            );
        }
        if self.throne.egress_endpoints.is_empty() {
            bail!("throne.egress_endpoints must contain at least one HTTPS URL");
        }
        for url in &self.throne.egress_endpoints {
            if !url.starts_with("https://")
                || url.len() > 512
                || url.chars().any(char::is_whitespace)
            {
                bail!("invalid HTTPS URL in throne.egress_endpoints: {url}");
            }
        }
        if !is_safe_iface_name(&self.firewall.interface) {
            bail!("invalid firewall.interface: {}", self.firewall.interface);
        }
        for iface in &self.firewall.coexistence.allow_interfaces {
            if !is_safe_iface_name(iface) {
                bail!("invalid interface in firewall.coexistence.allow_interfaces: {iface}");
            }
        }
        for c in &self.firewall.lan_v4 {
            validate_cidr(c, false)?;
        }
        for c in &self.firewall.lan_v6 {
            validate_cidr(c, true)?;
        }
        for c in &self.firewall.allow_cidrs {
            if validate_cidr(c, false).is_err() && validate_cidr(c, true).is_err() {
                bail!("invalid CIDR in firewall.allow_cidrs: {c}");
            }
        }
        Ok(())
    }

    pub fn resolve_api_key_file(&self) -> PathBuf {
        if let Ok(env_path) = std::env::var("THRONE_KEY_FILE") {
            if !env_path.trim().is_empty() {
                return PathBuf::from(env_path);
            }
        }
        if !self.throne.api_key_file.trim().is_empty() {
            return expand_tilde(&self.throne.api_key_file);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| {
            #[cfg(target_os = "macos")]
            {
                format!("/Users/{}", self.sentinel.user)
            }
            #[cfg(not(target_os = "macos"))]
            {
                format!("/home/{}", self.sentinel.user)
            }
        });
        #[cfg(target_os = "macos")]
        {
            let primary = PathBuf::from(&home).join("Library/Preferences/Throne/config/api.key");
            if primary.exists() {
                return primary;
            }
            if !self.sentinel.user.is_empty() && self.sentinel.user != "root" {
                let user_path = PathBuf::from(format!(
                    "/Users/{}/Library/Preferences/Throne/config/api.key",
                    self.sentinel.user
                ));
                if user_path.exists() {
                    return user_path;
                }
            }
            primary
        }
        #[cfg(target_os = "linux")]
        {
            let primary = PathBuf::from(&home).join(".config/Throne/config/api.key");
            if primary.exists() {
                return primary;
            }
            if !self.sentinel.user.is_empty() && self.sentinel.user != "root" {
                let user_path = PathBuf::from(format!(
                    "/home/{}/.config/Throne/config/api.key",
                    self.sentinel.user
                ));
                if user_path.exists() {
                    return user_path;
                }
            }
            primary
        }
        #[cfg(target_os = "windows")]
        {
            let appdata = std::env::var("APPDATA").unwrap_or(home);
            PathBuf::from(appdata).join(r"Throne\config\api.key")
        }
    }

    pub fn resolve_api_addr(&self) -> String {
        std::env::var("THRONE_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.throne.api_addr.clone())
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

pub fn is_safe_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn is_safe_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn validate_cidr(input: &str, expect_v6: bool) -> Result<()> {
    let (ip_str, prefix_opt) = match input.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (input, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("invalid IP address in '{input}'"))?;
    let max_bits: u8 = match (ip, expect_v6) {
        (IpAddr::V4(_), false) => 32,
        (IpAddr::V6(_), true) => 128,
        _ => bail!("IP family mismatch for '{input}'"),
    };
    if let Some(p) = prefix_opt {
        let bits: u8 = p
            .parse()
            .with_context(|| format!("invalid prefix length in '{input}'"))?;
        if bits > max_bits {
            bail!("prefix /{bits} exceeds {max_bits} in '{input}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_validates() {
        let cfg = SentinelConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_shell_injection_in_interface() {
        let mut cfg = SentinelConfig::default();
        cfg.firewall.interface = "en0; rm -rf /".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_bad_coexistence_interface() {
        let mut cfg = SentinelConfig::default();
        cfg.firewall.coexistence.allow_interfaces = vec!["utun0; id".into()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_bad_username() {
        assert!(is_safe_username("alice"));
        assert!(is_safe_username("svc_user-1.0"));
        assert!(!is_safe_username(""));
        assert!(!is_safe_username("../root"));
        assert!(!is_safe_username("bob; id"));
        assert!(!is_safe_username("-flag"));
    }

    #[test]
    fn rejects_bad_cidr() {
        assert!(validate_cidr("10.0.0.0/33", false).is_err());
        assert!(validate_cidr("10.0.0.0/8", false).is_ok());
        assert!(validate_cidr("fe80::/10", true).is_ok());
    }

    #[test]
    fn layered_config_deep_merges_user_overlay_without_clobbering_system_keys() {
        let dir = tempfile::tempdir().unwrap();
        let sys_path = dir.path().join("system.toml");
        let user_path = dir.path().join("user.toml");

        std::fs::write(
            &sys_path,
            r#"
[throne]
api_addr = "127.0.0.1:9195"
default_group = 1

[firewall]
interface = "en5"
allow_cidrs = ["198.51.100.0/24"]
"#,
        )
        .unwrap();

        std::fs::write(
            &user_path,
            r#"
[throne]
default_group = 3

[sentinel]
dashboard_addr = "127.0.0.1:19097"
"#,
        )
        .unwrap();

        let merged = SentinelConfig::load_layered(&sys_path, Some(&user_path)).unwrap();
        // System values untouched by overlay remain intact
        assert_eq!(merged.throne.api_addr, "127.0.0.1:9195");
        assert_eq!(merged.firewall.interface, "en5");
        assert_eq!(merged.firewall.allow_cidrs, vec!["198.51.100.0/24"]);
        // User overlay values override targeted keys
        assert_eq!(merged.throne.default_group, 3);
        assert_eq!(merged.sentinel.dashboard_addr, "127.0.0.1:19097");

        // Privileged daemon loader ignores user overlay completely
        let daemon_cfg = SentinelConfig::load_for_daemon(Some(&sys_path)).unwrap();
        assert_eq!(daemon_cfg.throne.default_group, 1);
        assert_eq!(daemon_cfg.sentinel.dashboard_addr, "127.0.0.1:9097");

        // Explicit missing path fails closed instead of silently falling back to defaults
        let missing = dir.path().join("nonexistent.toml");
        assert!(SentinelConfig::load_for_daemon(Some(&missing)).is_err());
        assert!(SentinelConfig::load(Some(&missing)).is_err());
    }

    #[test]
    fn validates_auto_interface_default_group_and_egress_endpoints() {
        let mut cfg = SentinelConfig::default();
        cfg.firewall.interface = "auto".into();
        assert!(cfg.validate().is_ok());

        cfg.throne.default_group = 0;
        assert!(cfg.validate().is_err());
        cfg.throne.default_group = 2;
        assert!(cfg.validate().is_ok());

        cfg.throne.egress_endpoints.clear();
        assert!(cfg.validate().is_err());

        cfg.throne.egress_endpoints = vec!["http://1.1.1.1/cdn-cgi/trace".into()];
        assert!(cfg.validate().is_err());

        cfg.throne.egress_endpoints = vec!["https://api.ipify.org?format=json".into()];
        assert!(cfg.validate().is_ok());

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert_eq!(SentinelConfig::default().firewall.interface, "auto");
    }
}
