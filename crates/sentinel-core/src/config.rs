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
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| if cfg!(windows) { "SYSTEM" } else { "root" }.to_string()),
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
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(appdata).join(r"Throne Sentinel\config.toml"));
        }
        std::env::var_os("USERPROFILE")
            .filter(|s| !s.is_empty())
            .map(|home| PathBuf::from(home).join(r".config\throne-sentinel\config.toml"))
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/throne-sentinel/config.toml"))
    }
}

fn default_throne_app_path() -> String {
    #[cfg(target_os = "macos")]
    {
        "/Applications/Throne.app".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        "/opt/Throne".to_string()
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
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        "auto".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "eth0".to_string()
    }
}

/// Program Files directory, honoring a remapped `ProgramFiles` environment variable.
pub fn windows_program_files_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
}

pub fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is an infallible POSIX getter with no pointer arguments.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, SECURITY_MAX_SID_SIZE,
            TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation, WinBuiltinAdministratorsSid,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = null_mut();
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0;
        let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        let mut sid_len = SECURITY_MAX_SID_SIZE;
        let mut member = 0;
        // SAFETY: All pointers refer to correctly sized live buffers; the opened token is closed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let elevated = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            ) != 0
                && elevation.TokenIsElevated != 0;
            CloseHandle(token);
            elevated
                && CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut sid_len,
                ) != 0
                && CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member) != 0
                && member != 0
        }
    }
    #[cfg(not(any(unix, windows)))]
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

        if let Some(up) = user_path
            && up != system_path
            && up.exists()
        {
            let overlay = read_toml_value(up)?;
            match &mut merged {
                Some(base) => merge_toml_value(base, overlay),
                None => merged = Some(overlay),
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
        if let Ok(env_path) = std::env::var("THRONE_KEY_FILE")
            && !env_path.trim().is_empty()
        {
            return PathBuf::from(env_path);
        }
        if !self.throne.api_key_file.trim().is_empty() {
            return expand_tilde(&self.throne.api_key_file);
        }
        #[cfg(not(windows))]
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
            self.resolve_windows_throne_data_dir()
                .join(r"config\api.key")
        }
    }

    #[cfg(windows)]
    pub fn resolve_windows_throne_data_dir(&self) -> PathBuf {
        let key = expand_tilde(&self.throne.api_key_file);
        if key
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("api.key"))
            && key
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|s| s.eq_ignore_ascii_case("config"))
            && let Some(dir) = key.parent().and_then(Path::parent)
        {
            return dir.to_path_buf();
        }
        let app = PathBuf::from(&self.throne.app_path);
        let dir = if app
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            app.parent().unwrap_or(&app)
        } else {
            &app
        };
        if dir.join(r"config\api.key").exists() || dir.join(r"config\throne.db").exists() {
            return dir.to_path_buf();
        }
        let interactive = !self.sentinel.user.eq_ignore_ascii_case("SYSTEM")
            && std::env::var("USERNAME").is_ok_and(|s| s.eq_ignore_ascii_case(&self.sentinel.user))
            && !std::env::var("USERPROFILE")
                .is_ok_and(|s| s.to_ascii_lowercase().contains("systemprofile"))
            && !std::env::var("APPDATA")
                .is_ok_and(|s| s.to_ascii_lowercase().contains("systemprofile"));
        let username = &self.sentinel.user;
        let user_appdata = if is_safe_username(username) && !username.eq_ignore_ascii_case("SYSTEM")
        {
            crate::windows_trust::resolve_user_profile_dir(username)
                .map(|profile| profile.join("AppData"))
                .or_else(|| {
                    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
                    Some(
                        PathBuf::from(format!("{drive}\\"))
                            .join("Users")
                            .join(username)
                            .join("AppData"),
                    )
                })
        } else {
            None
        };
        let appdata = |var, folder| {
            let current = if interactive {
                std::env::var_os(var)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            } else {
                None
            };
            current
                .or_else(|| user_appdata.as_ref().map(|dir| dir.join(folder)))
                .map(|dir| dir.join("Throne"))
        };
        select_windows_throne_data_dir(
            appdata("APPDATA", "Roaming").as_deref(),
            appdata("LOCALAPPDATA", "Local").as_deref(),
            Path::new(r"C:\ProgramData\Throne"),
            interactive,
        )
        .to_path_buf()
    }

    pub fn resolve_api_addr(&self) -> String {
        std::env::var("THRONE_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.throne.api_addr.clone())
    }
}

#[cfg(any(windows, test))]
fn select_windows_throne_data_dir<'a>(
    roaming: Option<&'a Path>,
    local: Option<&'a Path>,
    programdata: &'a Path,
    interactive: bool,
) -> &'a Path {
    [roaming, local, Some(programdata)]
        .into_iter()
        .flatten()
        .find(|dir| dir.join("config").exists() || dir.exists())
        .or(roaming.filter(|_| interactive))
        .unwrap_or(programdata)
}

pub fn expand_tilde(path: &str) -> PathBuf {
    #[cfg(windows)]
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    #[cfg(not(windows))]
    let home = std::env::var("HOME");
    let rest = path.strip_prefix("~/");
    #[cfg(windows)]
    let rest = rest.or_else(|| path.strip_prefix("~\\"));
    if let Some(rest) = rest
        && let Ok(home) = home
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

pub fn is_safe_username(name: &str) -> bool {
    #[cfg(windows)]
    {
        !name.is_empty()
            && name.encode_utf16().count() <= 64
            && name.trim() == name
            && !name.starts_with('-')
            && !name.ends_with('.')
            && !name
                .chars()
                .any(|ch| ch.is_control() || r#"\/:*?"<>|;=,+[]`$'"#.contains(ch))
    }

    #[cfg(not(windows))]
    {
        !name.is_empty()
            && name.len() <= 64
            && name != "."
            && name != ".."
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    }
}

pub fn is_safe_iface_name(name: &str) -> bool {
    #[cfg(windows)]
    {
        !name.is_empty()
            && name.len() <= 128
            && name.trim() == name
            && name
                .bytes()
                .all(|b| (b.is_ascii_graphic() || b == b' ') && !b";\"'`$\\/".contains(&b))
    }
    #[cfg(not(windows))]
    {
        // Linux and macOS kernel interface names fit IFNAMSIZ (16 bytes incl. NUL).
        !name.is_empty()
            && name.len() <= 15
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    }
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
    fn windows_throne_data_dir_prefers_existing_directories() {
        let dir = tempfile::tempdir().unwrap();
        let roaming = dir.path().join("Roaming").join("Throne");
        let local = dir.path().join("Local").join("Throne");
        let programdata = dir.path().join("ProgramData").join("Throne");
        let resolve = |interactive| {
            select_windows_throne_data_dir(Some(&roaming), Some(&local), &programdata, interactive)
        };

        assert_eq!(resolve(true), roaming);
        assert_eq!(resolve(false), programdata);
        std::fs::create_dir_all(programdata.join("config")).unwrap();
        assert_eq!(resolve(true), programdata);
        std::fs::create_dir_all(&local).unwrap();
        assert_eq!(resolve(true), local);
        std::fs::create_dir_all(&roaming).unwrap();
        assert_eq!(resolve(true), roaming);
    }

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

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        assert_eq!(SentinelConfig::default().firewall.interface, "auto");
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_interface_names_respect_ifnamsiz() {
        assert!(is_safe_iface_name("enp0s31f6"));
        assert!(is_safe_iface_name("abcdefghijklmno"));
        assert!(!is_safe_iface_name("abcdefghijklmnop"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_interface_aliases_and_portable_data() {
        assert!(is_safe_username("Jane Doe"));
        assert!(is_safe_username("Александр"));
        assert!(!is_safe_username("DOMAIN\\alice"));
        assert!(!is_safe_username("alice."));
        for alias in [
            "auto",
            "Ethernet 2",
            "Wi-Fi",
            "Local Area Connection* 10",
            "vEthernet (Default Switch)",
        ] {
            assert!(is_safe_iface_name(alias));
        }
        for alias in [
            " Ethernet",
            "Ethernet ",
            "Ethernet; calc.exe",
            "a/b",
            "a\\b",
            "a\nb",
        ] {
            assert!(!is_safe_iface_name(alias));
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("config")).unwrap();
        std::fs::write(dir.path().join(r"config\throne.db"), "").unwrap();
        let mut cfg = SentinelConfig::default();
        cfg.throne.app_path = dir.path().join("Throne.exe").to_string_lossy().into();
        assert_eq!(cfg.resolve_windows_throne_data_dir(), dir.path());
        cfg.throne.api_key_file = dir
            .path()
            .join(r"other\config\api.key")
            .to_string_lossy()
            .into();
        assert_eq!(
            cfg.resolve_windows_throne_data_dir(),
            dir.path().join("other")
        );
        let expected = std::env::var("THRONE_KEY_FILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.path().join(r"other\config\api.key"));
        assert_eq!(cfg.resolve_api_key_file(), expected);
    }
}
