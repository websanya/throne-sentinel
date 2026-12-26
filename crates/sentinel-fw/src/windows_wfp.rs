use crate::{FirewallBackend, GuardSnapshot};
use anyhow::Result;
#[cfg(not(windows))]
use anyhow::bail;
use sentinel_core::{FirewallConfig, ThroneConfig};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod adapters;
#[cfg(windows)]
mod engine;
#[cfg(windows)]
mod policy;

pub const THRONE_SENTINEL_PROVIDER_GUID: &str = "3e35923b-7d79-52e6-b4e2-d964c1800b91";
pub const THRONE_SENTINEL_SUBLAYER_GUID: &str = "7b334c72-a5ca-5429-9b38-39579b878943";

pub fn filter_guid(namespace: &str, slot: &str, layer: &str, target: &str) -> [u8; 16] {
    let mut hash = Sha256::new();
    for value in [namespace, slot, layer, target] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    let mut guid = [0; 16];
    guid.copy_from_slice(&hash.finalize()[..16]);
    guid[6] = (guid[6] & 0x0f) | 0x50;
    guid[8] = (guid[8] & 0x3f) | 0x80;
    guid
}

pub fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (address, prefix) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let address = u32::from_be_bytes(address.parse::<Ipv4Addr>().ok()?.octets());
    let prefix = prefix.parse::<u8>().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((
        address,
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        },
    ))
}

pub fn parse_ipv6_cidr(cidr: &str) -> Option<([u8; 16], u8)> {
    let (address, prefix) = cidr.split_once('/').unwrap_or((cidr, "128"));
    let address = address.parse::<Ipv6Addr>().ok()?.octets();
    let prefix = prefix.parse::<u8>().ok()?;
    (prefix <= 128).then_some((address, prefix))
}

pub fn is_windows_virtual_iface(if_type: u32, hw_iface: bool, alias: &str, desc: &str) -> bool {
    let text = format!(
        "{} {}",
        alias.to_ascii_lowercase(),
        desc.to_ascii_lowercase()
    );
    !hw_iface
        || [24, 131, 53].contains(&if_type)
        || [
            "vethernet",
            "hyper-v",
            "wsl",
            "wintun",
            "wireguard",
            "tailscale",
            "zerotier",
            "throne",
            "singbox",
            "sing-box",
            "nekoray",
            "nekobox",
            "vmware",
            "virtualbox",
            "vbox",
            "teredo",
            "isatap",
            "6to4",
            "wan miniport",
            "bluetooth",
            "npcap",
            "tap-windows",
            "openvpn",
        ]
        .iter()
        .any(|name| text.contains(name))
}

pub fn is_windows_vpn_tun_iface(alias: &str, desc: &str) -> bool {
    let alias = alias.to_ascii_lowercase();
    let desc = desc.to_ascii_lowercase();
    !["teredo", "isatap", "6to4"]
        .iter()
        .any(|name| alias.contains(name) || desc.contains(name))
        && (desc.contains("wintun")
            || [
                "throne", "singbox", "sing-box", "nekoray", "nekobox", "wintun", "tun", "utun",
            ]
            .iter()
            .any(|prefix| alias.starts_with(prefix)))
}

pub fn resolve_throne_exe_candidates(app_path: &str) -> Vec<PathBuf> {
    let path = Path::new(app_path);
    let exe = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    let dir = if exe {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    let mut candidates = Vec::new();
    if exe {
        candidates.push(path.to_path_buf());
    }
    for name in [
        "Core.exe",
        "Throne.exe",
        "ThroneCore.exe",
        "sing-box.exe",
        "xray.exe",
        "core/ThroneCore.exe",
        "core/Core.exe",
    ] {
        let candidate = dir.join(name);
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

#[cfg(windows)]
pub(super) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub fn is_hex8_dir_name(name: &str) -> bool {
    name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn user_throne_dirs(system_drive: &str, sentinel_user: &str) -> Vec<PathBuf> {
    if !sentinel_core::config::is_safe_username(sentinel_user)
        || sentinel_user.eq_ignore_ascii_case("SYSTEM")
    {
        return Vec::new();
    }
    let drive = system_drive.trim_end_matches(['\\', '/']);
    vec![
        PathBuf::from(format!(
            "{drive}\\Users\\{sentinel_user}\\AppData\\Roaming\\Throne"
        )),
        PathBuf::from(format!(
            "{drive}\\Users\\{sentinel_user}\\AppData\\Local\\Programs\\Throne"
        )),
    ]
}

pub fn resolve_user_profile_throne_exe_candidates(app_dir: &Path) -> Vec<PathBuf> {
    [
        "Throne.exe",
        "ThroneCore.exe",
        "Core.exe",
        "core/ThroneCore.exe",
        "core/Core.exe",
    ]
    .iter()
    .map(|name| app_dir.join(name))
    .collect()
}

#[cfg(windows)]
fn resolved_user_throne_dirs(sentinel_user: &str) -> Vec<PathBuf> {
    if !sentinel_core::config::is_safe_username(sentinel_user)
        || sentinel_user.eq_ignore_ascii_case("SYSTEM")
    {
        return Vec::new();
    }
    if let Some(profile) = sentinel_core::windows_trust::resolve_user_profile_dir(sentinel_user) {
        return vec![
            profile.join("AppData").join("Roaming").join("Throne"),
            profile
                .join("AppData")
                .join("Local")
                .join("Programs")
                .join("Throne"),
        ];
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    user_throne_dirs(&drive, sentinel_user)
}

#[cfg(not(windows))]
fn resolved_user_throne_dirs(sentinel_user: &str) -> Vec<PathBuf> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    user_throne_dirs(&drive, sentinel_user)
}

pub fn resolve_core_elevation_candidates(program_files: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    use std::os::windows::fs::MetadataExt;

    let base = program_files.join("Throne Core");
    if !base.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_hex8_dir_name(&name) {
            continue;
        }
        let dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        #[cfg(windows)]
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        for exe_name in ["ThroneCore.exe", "Core.exe"] {
            let exe = dir.join(exe_name);
            if exe.is_file() {
                found.push((name.clone(), exe));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.into_iter().map(|(_, exe)| exe).collect()
}

pub(crate) fn is_default_program_files_fallback_active(app_path: &str) -> bool {
    let default_dir = sentinel_core::config::windows_program_files_dir().join("Throne");
    let default = default_dir.to_string_lossy();
    let trimmed = app_path.trim_end_matches(['\\', '/']);
    trimmed.eq_ignore_ascii_case(default.trim_end_matches(['\\', '/']))
        && !default_dir.join("Throne.exe").is_file()
}

pub fn resolve_windows_throne_candidates(app_path: &str, sentinel_user: &str) -> Vec<PathBuf> {
    let mut candidates = resolve_throne_exe_candidates(app_path);
    let program_files = sentinel_core::config::windows_program_files_dir();
    if is_default_program_files_fallback_active(app_path) {
        for dir in resolved_user_throne_dirs(sentinel_user) {
            if dir.is_dir() {
                candidates.extend(resolve_user_profile_throne_exe_candidates(&dir));
            }
        }
    }
    candidates.extend(resolve_core_elevation_candidates(&program_files));
    let mut seen = std::collections::BTreeSet::new();
    let mut deduped = Vec::new();
    for candidate in candidates {
        if seen.insert(candidate.to_string_lossy().to_ascii_lowercase()) {
            deduped.push(candidate);
        }
    }
    deduped
}

pub struct WindowsWfpBackend {
    throne_app_path: String,
    sentinel_user: String,
    #[cfg(windows)]
    last_wan: Option<(u64, String)>,
    #[cfg(windows)]
    warned_missing_apps: bool,
    #[cfg(windows)]
    warned_hooks: bool,
    #[cfg(windows)]
    warned_user_profile_fallback: bool,
    #[cfg(windows)]
    warned_candidates: std::collections::BTreeSet<String>,
}

impl WindowsWfpBackend {
    pub fn new() -> Self {
        Self::with_throne_app_path(ThroneConfig::default().app_path)
    }
    pub fn with_throne_app_path(app_path: impl Into<String>) -> Self {
        Self {
            throne_app_path: app_path.into(),
            sentinel_user: sentinel_core::config::SentinelSection::default().user,
            #[cfg(windows)]
            last_wan: None,
            #[cfg(windows)]
            warned_missing_apps: false,
            #[cfg(windows)]
            warned_hooks: false,
            #[cfg(windows)]
            warned_user_profile_fallback: false,
            #[cfg(windows)]
            warned_candidates: std::collections::BTreeSet::new(),
        }
    }

    #[cfg(windows)]
    pub fn verify_flushed(&mut self) -> Result<()> {
        engine::Engine::with(engine::Engine::verify_flushed)
    }

    #[cfg(windows)]
    pub fn native_guard_present(&self) -> Result<bool> {
        engine::Engine::with(engine::Engine::native_guard)
    }
}
impl Default for WindowsWfpBackend {
    fn default() -> Self {
        Self::new()
    }
}
impl FirewallBackend for WindowsWfpBackend {
    fn backend_name(&self) -> &'static str {
        "windows-wfp"
    }
    fn update_throne_app_path(&mut self, path: &str) {
        #[cfg(windows)]
        if self.throne_app_path != path {
            self.warned_missing_apps = false;
            self.warned_user_profile_fallback = false;
            self.warned_candidates.clear();
        }
        self.throne_app_path = path.to_string();
    }
    fn update_sentinel_user(&mut self, user: &str) {
        #[cfg(windows)]
        if self.sentinel_user != user {
            self.warned_missing_apps = false;
            self.warned_user_profile_fallback = false;
            self.warned_candidates.clear();
        }
        self.sentinel_user = user.to_string();
    }
    fn render_rules(&self, cfg: &FirewallConfig, bypass_active: bool) -> String {
        if bypass_active {
            return "# throne-sentinel: temporary timed bypass active\n".to_string();
        }
        format!(
            "# WFP filter plan\nprovider={THRONE_SENTINEL_PROVIDER_GUID} sublayer={THRONE_SENTINEL_SUBLAYER_GUID}\nPERSISTENT layers=FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6\n15 loopback DHCP IGMP NDP\n14 Throne AppIDs: {:?}\n13 Wintun and interfaces: {:?}\n12 allow_cidrs: {:?}\n10 DNS TCP/UDP 53/853 block: {}\n8 LAN: {:?} {:?}\n2 WAN block: {}\n1 action=BLOCK (default-deny)\nBOOTTIME universal sublayer: 15 loopback, 0 action=BLOCK (default-deny)\n",
            resolve_windows_throne_candidates(&self.throne_app_path, &self.sentinel_user),
            cfg.coexistence.allow_interfaces,
            cfg.allow_cidrs,
            cfg.block_dns_leaks,
            cfg.lan_v4,
            cfg.lan_v6,
            cfg.interface
        )
    }

    #[cfg(windows)]
    fn ensure_guard(&mut self, cfg: &FirewallConfig, bypass_active: bool) -> Result<GuardSnapshot> {
        use adapters::{adapters, detect_primary_wan_interface, interface_luid};
        use engine::Engine;
        use policy::{Policy, app_ids};

        if !self.warned_hooks
            && (!cfg.coexistence.extra_rules_file.trim().is_empty()
                || !cfg.coexistence.dynamic_rules_command.trim().is_empty())
        {
            eprintln!(
                "[windows-wfp] extra_rules_file and dynamic_rules_command are available on Unix only"
            );
            self.warned_hooks = true;
        }

        let interfaces = adapters().unwrap_or_default();
        let wan = if cfg.interface.eq_ignore_ascii_case("auto") {
            if let Some(active) = detect_primary_wan_interface(&interfaces) {
                self.last_wan = Some(active);
            }
            self.last_wan.clone()
        } else {
            interface_luid(&cfg.interface).map(|luid| {
                let alias = interfaces
                    .iter()
                    .find(|adapter| adapter.luid == luid)
                    .map(|adapter| adapter.alias.clone())
                    .unwrap_or_else(|| cfg.interface.clone());
                (luid, alias)
            })
        };
        let tun: Vec<_> = interfaces
            .iter()
            .filter(|adapter| adapter.vpn_tun)
            .map(|adapter| adapter.luid)
            .collect();
        let mut coexistence: Vec<_> = cfg
            .coexistence
            .allow_interfaces
            .iter()
            .filter_map(|alias| interface_luid(alias))
            .collect();
        coexistence.sort_unstable();
        coexistence.dedup();
        Engine::with(|engine| {
            if bypass_active {
                engine.flush()?;
            } else {
                let apps = app_ids(
                    &self.throne_app_path,
                    &self.sentinel_user,
                    &mut self.warned_candidates,
                );
                if apps.is_empty() && !self.warned_missing_apps {
                    eprintln!(
                        "[windows-wfp] no Throne executables found, AppID permits will be added when binaries appear"
                    );
                    self.warned_missing_apps = true;
                }
                if !self.warned_user_profile_fallback
                    && is_default_program_files_fallback_active(&self.throne_app_path)
                {
                    let program_files = sentinel_core::config::windows_program_files_dir();
                    let pf_throne_prefix = format!(
                        "{}\\",
                        program_files
                            .join("Throne")
                            .to_string_lossy()
                            .to_ascii_lowercase()
                    );
                    let pf_throne_core_prefix = format!(
                        "{}\\",
                        program_files
                            .join("Throne Core")
                            .to_string_lossy()
                            .to_ascii_lowercase()
                    );
                    let outside_program_files = apps.iter().any(|(path, _)| {
                        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
                        !path.starts_with(&pf_throne_core_prefix)
                            && !path.starts_with(&pf_throne_prefix)
                    });
                    if outside_program_files {
                        eprintln!(
                            "[windows-wfp] permitting user-profile Throne GUI path; run 'throne-sentinel install --with-headless' for admin-protected Program Files isolation"
                        );
                        self.warned_user_profile_fallback = true;
                    }
                }
                let mut policy = Policy::build(
                    cfg,
                    wan.as_ref().map(|(luid, _)| *luid),
                    &tun,
                    &coexistence,
                    &apps,
                )?;
                engine.reconcile(&mut policy)?;
            }
            Ok(GuardSnapshot {
                fallback_active: !bypass_active,
                native_guard: Some(engine.native_guard()?),
                coexistence_active: !bypass_active && !coexistence.is_empty(),
                coexistence_rules: if bypass_active {
                    0
                } else {
                    coexistence.len() * 2
                },
                active_interface: wan.as_ref().map(|(_, alias)| alias.clone()),
            })
        })
    }

    #[cfg(not(windows))]
    fn ensure_guard(
        &mut self,
        _cfg: &FirewallConfig,
        _bypass_active: bool,
    ) -> Result<GuardSnapshot> {
        bail!("WFP enforcement requires Windows")
    }

    #[cfg(windows)]
    fn flush_all(&mut self) -> Result<()> {
        engine::Engine::with(engine::Engine::flush)
    }

    #[cfg(not(windows))]
    fn flush_all(&mut self) -> Result<()> {
        bail!("WFP cleanup requires Windows")
    }

    #[cfg(windows)]
    fn flush_native_guards(&mut self) -> Result<()> {
        engine::Engine::with(engine::Engine::flush_native)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_and_ids() {
        assert_eq!(
            parse_ipv4_cidr("192.168.1.0/24"),
            Some((0xc0a80100, 0xffffff00))
        );
        assert_eq!(parse_ipv4_cidr("0.0.0.0/0"), Some((0, 0)));
        assert_eq!(
            parse_ipv6_cidr("fe80::/10"),
            Some(("fe80::".parse::<Ipv6Addr>().unwrap().octets(), 10))
        );
        assert_eq!(
            filter_guid("n", "s", "v4", "t"),
            filter_guid("n", "s", "v4", "t")
        );
        assert_ne!(
            filter_guid("n", "s", "v4", "t"),
            filter_guid("n", "s", "v6", "t")
        );
        assert_ne!(
            filter_guid("n", "s", "v4", "t"),
            filter_guid("n", "boot-s", "v4", "t")
        );
        assert_ne!(
            filter_guid("n", "s", "v4", "t"),
            filter_guid("n", "s", "v4", "other")
        );
        assert!(parse_ipv4_cidr("192.0.2.0/33").is_none());
        assert!(parse_ipv6_cidr("2001:db8::/129").is_none());
    }
    #[test]
    fn adapters_and_plan() {
        assert!(!is_windows_virtual_iface(
            6,
            true,
            "Ethernet 2",
            "Intel Ethernet"
        ));
        assert!(is_windows_virtual_iface(6, true, "vEthernet", "Hyper-V"));
        assert!(is_windows_vpn_tun_iface("Throne", "Wintun"));
        assert!(!is_windows_vpn_tun_iface(
            "Teredo",
            "Microsoft transition tunnel"
        ));
        let backend = WindowsWfpBackend::new();
        let mut cfg = FirewallConfig {
            lan_v4: vec!["192.168.10.0/24".into()],
            lan_v6: vec!["fd00:abcd::/64".into()],
            allow_cidrs: vec!["203.0.113.1/32".into()],
            block_dns_leaks: true,
            ..FirewallConfig::default()
        };
        cfg.coexistence.allow_interfaces = vec!["Ethernet 2".into()];
        let plan = backend.render_rules(&cfg, false);
        for expected in [
            THRONE_SENTINEL_PROVIDER_GUID,
            THRONE_SENTINEL_SUBLAYER_GUID,
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "BOOTTIME universal sublayer",
            "13 Wintun and interfaces: [\"Ethernet 2\"]",
            "12 allow_cidrs: [\"203.0.113.1/32\"]",
            "10 DNS TCP/UDP 53/853 block: true",
            "8 LAN: [\"192.168.10.0/24\"] [\"fd00:abcd::/64\"]",
            "action=BLOCK (default-deny)",
        ] {
            assert!(plan.contains(expected), "{expected} missing from {plan}");
        }
        cfg.block_dns_leaks = false;
        assert!(
            backend
                .render_rules(&cfg, false)
                .contains("53/853 block: false")
        );
        assert_eq!(
            backend.render_rules(&FirewallConfig::default(), true),
            "# throne-sentinel: temporary timed bypass active\n"
        );
    }

    #[test]
    fn core_exe_candidate_included() {
        let candidates = resolve_throne_exe_candidates(r"C:\Throne");
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.file_name().is_some_and(|name| name == "Core.exe"))
        );
        assert!(candidates.iter().any(|candidate| {
            candidate.parent().is_some_and(|p| p.ends_with("core"))
                && candidate.file_name().is_some_and(|name| name == "Core.exe")
        }));
    }

    #[test]
    fn hex8_dir_name_validation() {
        assert!(is_hex8_dir_name("0debed2f"));
        assert!(is_hex8_dir_name("AABBCCDD"));
        assert!(!is_hex8_dir_name("update-0debed2f"));
        assert!(!is_hex8_dir_name("0debed2"));
        assert!(!is_hex8_dir_name("0debed2ff"));
        assert!(!is_hex8_dir_name("nothex!!"));
    }

    #[test]
    fn user_throne_dirs_for_safe_users_only() {
        let dirs = user_throne_dirs("C:", "Admin");
        assert_eq!(dirs.len(), 2);
        assert_eq!(
            dirs[0],
            PathBuf::from(r"C:\Users\Admin\AppData\Roaming\Throne")
        );
        assert_eq!(
            dirs[1],
            PathBuf::from(r"C:\Users\Admin\AppData\Local\Programs\Throne")
        );
        assert_eq!(user_throne_dirs(r"C:\", "Admin"), dirs);
        assert!(user_throne_dirs("C:", "SYSTEM").is_empty());
        assert!(user_throne_dirs("C:", "system").is_empty());
        assert!(user_throne_dirs("C:", "../bad").is_empty());
    }

    #[test]
    fn user_profile_fallback_candidates_are_gui_only() {
        let dir = PathBuf::from(r"C:\Users\Admin\AppData\Roaming\Throne");
        let candidates = resolve_user_profile_throne_exe_candidates(&dir);
        assert_eq!(
            candidates,
            vec![
                dir.join("Throne.exe"),
                dir.join("ThroneCore.exe"),
                dir.join("Core.exe"),
                dir.join("core/ThroneCore.exe"),
                dir.join("core/Core.exe"),
            ]
        );
        for candidate in &candidates {
            let lowered = candidate.to_string_lossy().to_ascii_lowercase();
            assert!(
                !lowered.contains("sing-box") && !lowered.contains("xray"),
                "user-profile fallback leaked proxy binary: {candidate:?}"
            );
        }
    }

    #[test]
    fn default_program_files_fallback_detection() {
        let program_files = sentinel_core::config::windows_program_files_dir();
        let default = program_files.join("Throne").to_string_lossy().into_owned();
        assert!(is_default_program_files_fallback_active(&default));
        assert!(is_default_program_files_fallback_active(&format!(
            "{default}\\"
        )));
        assert!(is_default_program_files_fallback_active(
            &default.to_uppercase()
        ));
        assert!(!is_default_program_files_fallback_active(r"C:\Throne"));
    }

    #[test]
    fn core_elevation_candidates_skip_non_hex_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Throne Core");
        for name in ["0debed2f", "update-0debed2f", "nothex!!"] {
            let sub = base.join(name);
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("ThroneCore.exe"), b"stub").unwrap();
        }
        let hex = base.join("0debed2f");
        std::fs::write(hex.join("Core.exe"), b"stub").unwrap();
        let candidates = resolve_core_elevation_candidates(dir.path());
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0], hex.join("ThroneCore.exe"));
        assert_eq!(candidates[1], hex.join("Core.exe"));
    }

    #[test]
    fn windows_throne_candidates_dedup_case_insensitive() {
        let candidates = resolve_windows_throne_candidates(r"C:\Throne", "Admin");
        let mut seen = std::collections::BTreeSet::new();
        for candidate in &candidates {
            assert!(
                seen.insert(candidate.to_string_lossy().to_ascii_lowercase()),
                "duplicate candidate: {}",
                candidate.display()
            );
        }
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.file_name().is_some_and(|name| name == "Core.exe"))
        );
    }
}
