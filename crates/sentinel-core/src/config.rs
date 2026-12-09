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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThroneConfig {
    pub api_addr: String,
    pub api_key_file: String,
    pub proxy_addr: String,
    pub app_path: String,
    pub github_repo: String,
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
    #[cfg(target_os = "macos")]
    {
        "en0".to_string()
    }
    #[cfg(not(target_os = "macos"))]
    {
        "eth0".to_string()
    }
}

impl SentinelConfig {
    pub fn load(explicit_path: Option<&Path>) -> Result<Self> {
        let candidates: Vec<PathBuf> = if let Some(p) = explicit_path {
            vec![p.to_path_buf()]
        } else {
            let mut list = vec![default_config_path()];
            if let Some(u) = user_config_path() {
                list.push(u);
            }
            list
        };

        for path in candidates {
            if path.exists() {
                let raw = std::fs::read_to_string(&path)
                    .with_context(|| format!("read config {}", path.display()))?;
                let mut cfg: Self = toml::from_str(&raw)
                    .with_context(|| format!("parse TOML config {}", path.display()))?;
                if cfg.sentinel.user.trim().is_empty() {
                    cfg.sentinel.user = SentinelSection::default().user;
                }
                cfg.validate()?;
                return Ok(cfg);
            }
        }

        let cfg = Self::default();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if !is_safe_username(&self.sentinel.user) {
            bail!("invalid sentinel.user: {}", self.sentinel.user);
        }
        if self.sentinel.poll_interval_secs == 0 || self.sentinel.poll_interval_secs > 60 {
            bail!("sentinel.poll_interval_secs must be between 1 and 60");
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
        let home =
            std::env::var("HOME").unwrap_or_else(|_| format!("/Users/{}", self.sentinel.user));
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
            PathBuf::from(home).join(".config/Throne/config/api.key")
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
}
