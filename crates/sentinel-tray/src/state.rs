use anyhow::{Context, Result, bail};
use sentinel_api::{
    EgressResult, ThroneClient, ThroneProfile, ThroneRoute, ThroneStatus, UpdateCheckResult,
    check_github_update, effective_proxy_addr, probe_egress_with_endpoints,
};
use sentinel_core::{
    APP_VERSION, DaemonStatus, SentinelConfig,
    ipc::{EgressRouting, classify_egress_routing, unix_now},
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

static EXPLICIT_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn set_explicit_config_path(path: PathBuf) {
    let _ = EXPLICIT_CONFIG_PATH.set(path);
}

#[cfg(target_os = "macos")]
pub const AUTH_LABEL: &str = "Touch ID";
#[cfg(not(target_os = "macos"))]
pub const AUTH_LABEL: &str = "Admin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    Green,
    Orange,
    Red,
    Gray,
}

/// Shared UI action permissions computed once in Rust and consumed identically by both
/// the native tray menu (`muda`) and the Battle-Card Web UI (`/api/state`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct UiControls {
    pub throne_up: bool,
    pub throne_connected: bool,
    pub throne_headless: bool,
    pub daemon_running: bool,
    pub is_direct_mode: bool,
    pub is_bypassed: bool,
    pub is_locked_healthy: bool,
    pub can_connect_profiles: bool,
    pub can_connect_best: bool,
    pub can_reconnect: bool,
    pub can_disconnect: bool,
    pub can_test_profiles: bool,
    pub can_pause_bypass: bool,
    pub can_pause_direct: bool,
    pub can_lock: bool,
    pub can_switch_to_gui: bool,
    pub can_switch_to_headless: bool,
    pub can_restart_throne: bool,
    pub can_start_daemons: bool,
    pub can_stop_daemons: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppSnapshot {
    pub sentinel_version: String,
    pub auth_label: String,
    pub health: HealthState,
    pub menu_title: String,
    pub throne: Option<ThroneStatus>,
    pub throne_error: Option<String>,
    pub profiles: Vec<ThroneProfile>,
    pub routes: Vec<ThroneRoute>,
    pub daemon: Option<DaemonStatus>,
    pub daemon_installed: Option<bool>,
    pub headless_installed: Option<bool>,
    pub egress: Option<EgressResult>,
    pub throne_update: Option<UpdateCheckResult>,
    pub sentinel_update: Option<UpdateCheckResult>,
    pub controls: UiControls,
    pub last_action_msg: Option<String>,
    pub busy: bool,
    pub updated_at: i64,
}

impl Default for AppSnapshot {
    fn default() -> Self {
        let mut snap = Self {
            sentinel_version: APP_VERSION.to_string(),
            auth_label: AUTH_LABEL.to_string(),
            health: HealthState::Gray,
            menu_title: " ...".to_string(),
            throne: None,
            throne_error: None,
            profiles: Vec::new(),
            routes: Vec::new(),
            daemon: None,
            daemon_installed: None,
            headless_installed: None,
            egress: None,
            throne_update: None,
            sentinel_update: None,
            controls: UiControls::default(),
            last_action_msg: None,
            busy: false,
            updated_at: 0,
        };
        snap.controls = compute_controls(&snap);
        snap
    }
}

pub fn is_profile_active(snap: &AppSnapshot, p: &ThroneProfile) -> bool {
    let Some(st) = &snap.throne else {
        return false;
    };
    if !st.core || st.state != "running" {
        return false;
    }
    p.running || st.profile.as_ref().is_some_and(|cur| cur.id == p.id)
}

pub fn compute_controls(snap: &AppSnapshot) -> UiControls {
    let throne_up = snap.throne.is_some();
    let throne_connected = snap
        .throne
        .as_ref()
        .is_some_and(|t| t.core && t.state == "running");
    let throne_headless = snap
        .throne
        .as_ref()
        .is_some_and(|t| t.capabilities.headless);
    let throne_has_last = snap.throne.as_ref().is_some_and(|t| t.last_profile_id > 0);
    let throne_ks_armed = snap
        .throne
        .as_ref()
        .is_some_and(|t| t.kill_switch == "armed");
    let throne_tun_on = snap.throne.as_ref().is_some_and(|t| t.tun);
    let throne_degraded = snap.throne.as_ref().is_some_and(|t| {
        t.degraded.is_some()
            || t.kill_switch_error
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty())
    });
    let has_profiles = !snap.profiles.is_empty();

    let daemon_running = snap.daemon.is_some();
    let is_direct_mode = snap.daemon.as_ref().is_some_and(|d| d.paused_direct);
    let is_bypassed = !is_direct_mode
        && snap
            .daemon
            .as_ref()
            .and_then(|d| d.bypass_remaining_secs())
            .is_some();
    let guard_fallback_on = snap.daemon.as_ref().is_some_and(|d| d.fallback_active);
    let guard_has_error = snap.daemon.as_ref().is_some_and(|d| d.last_error.is_some());

    let throne_needs_rearm = snap.throne.as_ref().is_some_and(|t| {
        t.kill_switch != "armed" || throne_degraded || (throne_connected && !t.tun)
    });
    let is_locked_healthy = daemon_running
        && !is_direct_mode
        && !is_bypassed
        && guard_fallback_on
        && !guard_has_error
        && !throne_needs_rearm;

    let daemon_can_start = snap.daemon_installed != Some(false);
    let headless_available = snap.headless_installed != Some(false);

    UiControls {
        throne_up,
        throne_connected,
        throne_headless,
        daemon_running,
        is_direct_mode,
        is_bypassed,
        is_locked_healthy,
        can_connect_profiles: throne_up && has_profiles,
        can_connect_best: throne_up && has_profiles,
        can_reconnect: throne_up && (throne_connected || throne_has_last),
        can_disconnect: throne_up && throne_connected,
        can_test_profiles: throne_up && has_profiles,
        can_pause_bypass: daemon_running && !is_direct_mode && !is_bypassed,
        can_pause_direct: !daemon_running
            || !is_direct_mode
            || guard_fallback_on
            || throne_ks_armed
            || throne_tun_on,
        can_lock: daemon_running && !is_locked_healthy,
        can_switch_to_gui: !throne_up || throne_headless,
        can_switch_to_headless: (!throne_up || !throne_headless) && headless_available,
        can_restart_throne: daemon_running && (!throne_up || throne_headless) && headless_available,
        can_start_daemons: !daemon_running && daemon_can_start,
        can_stop_daemons: daemon_running,
    }
}

pub fn detect_installed_services() -> (Option<bool>, Option<bool>) {
    #[cfg(target_os = "macos")]
    {
        let daemon =
            std::path::Path::new("/Library/LaunchDaemons/local.throne-sentinel.daemon.plist")
                .exists();
        let headless =
            std::path::Path::new("/Library/LaunchDaemons/local.throne.headless.plist").exists();
        (Some(daemon), Some(headless))
    }
    #[cfg(target_os = "linux")]
    {
        let daemon = [
            "/etc/systemd/system/throne-sentineld.service",
            "/usr/lib/systemd/system/throne-sentineld.service",
            "/lib/systemd/system/throne-sentineld.service",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
        let headless = [
            "/etc/systemd/system/throne-headless.service",
            "/usr/lib/systemd/system/throne-headless.service",
            "/lib/systemd/system/throne-headless.service",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
        (Some(daemon), Some(headless))
    }
    #[cfg(target_os = "windows")]
    {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
            SERVICE_QUERY_STATUS,
        };

        // SAFETY: Null machine and database select the local SCM; every acquired handle is closed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return (None, None);
            }
            let installed = |name: &str| {
                let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
                let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
                if service.is_null() {
                    if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                        Some(false)
                    } else {
                        None
                    }
                } else {
                    CloseServiceHandle(service);
                    Some(true)
                }
            };
            let result = (installed("ThroneSentinel"), installed("ThroneHeadless"));
            CloseServiceHandle(manager);
            result
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        (None, None)
    }
}

pub type SharedSnapshot = Arc<Mutex<AppSnapshot>>;

pub fn lock_snapshot(shared: &SharedSnapshot) -> MutexGuard<'_, AppSnapshot> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn compute_health_and_title(snap: &AppSnapshot) -> (HealthState, String) {
    if let Some(eg) = &snap.egress
        && eg.offline
    {
        return (HealthState::Gray, " OFF".to_string());
    }

    if let Some(ds) = &snap.daemon {
        if ds.paused_direct {
            return (HealthState::Orange, " DIRECT".to_string());
        }
        if let Some(rem) = ds.bypass_remaining_secs() {
            let mins = (rem + 59) / 60;
            return (HealthState::Orange, format!(" BYPASS {mins}m"));
        }
    }

    let Some(st) = &snap.throne else {
        return (HealthState::Red, " DOWN".to_string());
    };

    let tag = st
        .profile
        .as_ref()
        .map(|p| p.menu_label())
        .unwrap_or_else(|| "VPN".to_string());

    if !st.core || st.state == "disconnected" {
        return (HealthState::Red, format!(" {tag}!"));
    }

    if st.kill_switch != "armed" {
        return (HealthState::Red, format!(" {tag} KS!"));
    }

    if st.degraded.is_some() {
        return (HealthState::Orange, format!(" {tag}~"));
    }

    if let Some(eg) = &snap.egress
        && !eg.ok
    {
        return (HealthState::Orange, format!(" {tag}?"));
    }

    (HealthState::Green, format!(" {tag}"))
}

fn windows_daemon_confirmed_stopped() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
            SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
        };
        // SAFETY: Null machine and database select local SCM; all acquired handles are closed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return false;
            }
            let name: Vec<u16> = "ThroneSentinel\0".encode_utf16().collect();
            let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
            let stopped = if service.is_null() {
                GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST
            } else {
                let mut status = SERVICE_STATUS_PROCESS::default();
                let mut needed = 0u32;
                let ok = QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                ) != 0;
                CloseServiceHandle(service);
                ok && status.dwCurrentState == SERVICE_STOPPED
            };
            CloseServiceHandle(manager);
            stopped
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn refresh_state(
    cfg: &SentinelConfig,
    shared: &SharedSnapshot,
    check_egress_now: bool,
    check_updates_now: bool,
) {
    let daemon = DaemonStatus::load(&cfg.sentinel.status_file);

    let (throne_res, profiles, routes) = match ThroneClient::from_config(cfg) {
        Ok(client) => {
            let st = client.status();
            let profs = client.profiles().unwrap_or_default();
            let rts = client.routes().unwrap_or_default();
            (st, profs, rts)
        }
        Err(e) => (Err(e), Vec::new(), Vec::new()),
    };

    let throne_connected = throne_res
        .as_ref()
        .is_ok_and(|s| s.core && s.state == "running");
    let throne_known_disconnected = throne_res
        .as_ref()
        .is_ok_and(|s| !s.core || s.state != "running");
    let throne_ks_armed = throne_res.as_ref().is_ok_and(|s| s.kill_switch == "armed");
    let daemon_confirmed_stopped = windows_daemon_confirmed_stopped();
    let routing = classify_egress_routing(
        daemon.as_ref(),
        daemon_confirmed_stopped,
        throne_connected,
        throne_known_disconnected,
        throne_ks_armed,
    );
    let eff_proxy = effective_proxy_addr(cfg, throne_res.as_ref().ok());

    let egress_opt = if check_egress_now {
        let proxy = match routing {
            EgressRouting::ViaProxy | EgressRouting::BlockedOrUnknown => Some(eff_proxy.as_str()),
            EgressRouting::DirectAllowed => None,
        };
        Some(probe_egress_with_endpoints(
            proxy,
            &cfg.throne.egress_endpoints,
        ))
    } else {
        None
    };

    let (throne_upd, sentinel_upd) = if check_updates_now {
        match routing {
            EgressRouting::BlockedOrUnknown => (None, None),
            EgressRouting::ViaProxy | EgressRouting::DirectAllowed => {
                let proxy =
                    matches!(routing, EgressRouting::ViaProxy).then_some(eff_proxy.as_str());
                let cur_v = throne_res
                    .as_ref()
                    .map(|s| s.version.clone())
                    .unwrap_or_else(|_| "0.0.0".to_string());
                let tu = check_github_update(&cfg.throne.github_repo, &cur_v, proxy).ok();
                let su =
                    check_github_update(&cfg.sentinel.self_github_repo, APP_VERSION, proxy).ok();
                (tu, su)
            }
        }
    } else {
        (None, None)
    };

    let mut guard = lock_snapshot(shared);
    match throne_res {
        Ok(st) => {
            guard.throne = Some(st);
            guard.throne_error = None;
        }
        Err(e) => {
            guard.throne = None;
            guard.throne_error = Some(e.to_string());
        }
    }
    if !profiles.is_empty() {
        guard.profiles = profiles;
    }
    if !routes.is_empty() {
        guard.routes = routes;
    }
    let (daemon_installed, headless_installed) = detect_installed_services();
    guard.daemon = daemon;
    guard.daemon_installed = daemon_installed;
    guard.headless_installed = headless_installed;
    if let Some(eg) = egress_opt {
        guard.egress = Some(eg);
    }
    if check_updates_now {
        if throne_upd.is_some() {
            guard.throne_update = throne_upd;
        }
        if sentinel_upd.is_some() {
            guard.sentinel_update = sentinel_upd;
        }
    }
    guard.updated_at = unix_now();
    let (h, t) = compute_health_and_title(&guard);
    guard.health = h;
    guard.menu_title = t;
    guard.controls = compute_controls(&guard);
}

pub fn find_cli_binary() -> Option<PathBuf> {
    #[cfg(not(windows))]
    let sys_candidates = [
        PathBuf::from("/Library/Application Support/Throne Sentinel/bin/throne-sentinel"),
        PathBuf::from("/opt/homebrew/bin/throne-sentinel"),
        PathBuf::from("/usr/local/lib/throne-sentinel/bin/throne-sentinel"),
        PathBuf::from("/usr/bin/throne-sentinel"),
        PathBuf::from("/usr/local/bin/throne-sentinel"),
    ];
    #[cfg(windows)]
    let sys_candidates = {
        let mut paths = vec![PathBuf::from(
            r"C:\Program Files\Throne Sentinel\bin\throne-sentinel.exe",
        )];
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local = PathBuf::from(local);
            paths.push(local.join(r"Programs\Throne Sentinel\throne-sentinel.exe"));
            paths.push(local.join(r"Microsoft\WinGet\Links\throne-sentinel.exe"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            paths.push(PathBuf::from(profile).join(r"scoop\shims\throne-sentinel.exe"));
        }
        paths
    };
    if let Some(found) = sys_candidates.into_iter().find(|p| p.is_file()) {
        return Some(found);
    }
    // Fall back to sibling binary next to the canonicalized tray executable
    // nosemgrep: rust.lang.security.current-exe.current-exe
    if let Ok(exe) = std::env::current_exe().and_then(std::fs::canonicalize)
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(format!("throne-sentinel{}", std::env::consts::EXE_SUFFIX));
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(format!("{h}/.local/bin/throne-sentinel")))
            .filter(|p| p.is_file())
    }
    #[cfg(windows)]
    {
        None
    }
}

pub fn notify_os(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let t = title
            .replace(['\r', '\n'], " ")
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let b = body
            .replace(['\r', '\n'], " ")
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!("display notification \"{b}\" with title \"{t}\"");
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output();
    }
    #[cfg(target_os = "linux")]
    {
        let notify_bin = if std::path::Path::new("/usr/bin/notify-send").is_file() {
            "/usr/bin/notify-send"
        } else {
            "notify-send"
        };
        let sent = Command::new(notify_bin)
            .args(["--app-name=Throne Sentinel", "--", title, body])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !sent {
            eprintln!("[notify] {title}: {body}");
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = r#"
try {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $t = [System.Security.SecurityElement]::Escape($env:SENTINEL_TOAST_TITLE)
    $b = [System.Security.SecurityElement]::Escape($env:SENTINEL_TOAST_BODY)
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
} catch {}
"#;
        let ps_path = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            });
        let _ = Command::new(&ps_path)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                script,
            ])
            .env("SENTINEL_TOAST_TITLE", title)
            .env("SENTINEL_TOAST_BODY", body)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        eprintln!("[notify] {title}: {body}");
    }
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::Stdio;

        // Prefer wl-copy on Wayland (keeps selection alive after command returns and works without XWayland)
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut child) = Command::new("wl-copy")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if child.wait().map(|s| s.success()).unwrap_or(false) {
                return Ok(());
            }
        }
    }
    let mut cb = arboard::Clipboard::new().context("open system clipboard")?;
    cb.set_text(text.to_string())
        .context("copy text to clipboard")?;
    Ok(())
}

pub fn run_cli_privileged(args: &[&str]) -> Result<String> {
    let bin = find_cli_binary()
        .context("could not locate throne-sentinel CLI binary for privileged command")?;
    let mut cmd = Command::new(&bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    if let Some(cfg_path) = EXPLICIT_CONFIG_PATH.get() {
        cmd.arg("--config").arg(cfg_path);
    }
    let out = cmd
        .args(args)
        .output()
        .with_context(|| format!("execute {}", bin.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        bail!("{}", if !stderr.is_empty() { stderr } else { stdout })
    }
}

pub fn build_diagnostics_text(cfg: &SentinelConfig, snap: &AppSnapshot) -> String {
    let mut out = Vec::new();
    out.push(format!("Throne Sentinel v{}", snap.sentinel_version));
    if let Some(st) = &snap.throne {
        let p = st
            .profile
            .as_ref()
            .map(|p| format!("#{} {} ({})", p.id, p.display_name(), p.kind))
            .unwrap_or_else(|| "none".into());
        out.push(format!(
            "Throne: v{} | state={} | core={} | tun={} | ks={}",
            st.version, st.state, st.core, st.tun, st.kill_switch
        ));
        out.push(format!("Profile: {p}"));
    } else {
        out.push(format!(
            "Throne: UNREACHABLE ({})",
            snap.throne_error.as_deref().unwrap_or("unknown")
        ));
    }
    if let Some(ds) = &snap.daemon {
        let wan_part = ds
            .active_interface
            .as_deref()
            .map(|i| format!(" | wan={i}"))
            .unwrap_or_default();
        out.push(format!(
            "Guard: {}{wan_part} | fallback={} | native_guard={:?} | bypass_rem={:?}s",
            ds.backend,
            ds.fallback_active,
            ds.native_guard,
            ds.bypass_remaining_secs()
        ));
    }
    if let Some(eg) = &snap.egress {
        if eg.ok {
            out.push(format!(
                "Egress: {} ({}, {}, {}ms)",
                eg.ip.as_deref().unwrap_or("-"),
                eg.loc.as_deref().unwrap_or("-"),
                eg.colo.as_deref().unwrap_or("-"),
                eg.latency_ms.unwrap_or(0)
            ));
        } else {
            out.push(format!(
                "Egress: FAIL ({})",
                eg.error.as_deref().unwrap_or("unknown")
            ));
        }
    }
    if let Ok(client) = ThroneClient::from_config(cfg)
        && let Ok(logs) = client.logs(20)
    {
        out.push("\n--- Recent Throne Logs (20) ---".to_string());
        for l in logs.lines {
            out.push(l.text);
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn daemon_with(
        paused_direct: bool,
        bypass_until: Option<i64>,
        fallback_active: bool,
        native_guard: Option<bool>,
    ) -> DaemonStatus {
        DaemonStatus {
            at: 0,
            version: "0.4.2".into(),
            backend: "wfp".into(),
            active_interface: None,
            fallback_active,
            native_guard,
            bypass_until,
            bypass_reason: None,
            paused_direct,
            coexistence_active: false,
            coexistence_rules: 0,
            last_error: None,
        }
    }

    #[test]
    fn egress_routing_respects_direct_bypass_and_kill_switch() {
        let now = unix_now();
        let fresh_direct = DaemonStatus {
            at: now,
            ..daemon_with(true, None, true, Some(true))
        };
        let fresh_bypass = DaemonStatus {
            at: now,
            ..daemon_with(false, Some(now + 300), true, Some(true))
        };
        let expired_bypass = DaemonStatus {
            at: now,
            ..daemon_with(false, Some(now - 10), true, Some(true))
        };
        assert_eq!(
            classify_egress_routing(None, false, true, false, false),
            EgressRouting::ViaProxy
        );
        assert_eq!(
            classify_egress_routing(Some(&fresh_direct), false, false, false, false),
            EgressRouting::DirectAllowed
        );
        assert_eq!(
            classify_egress_routing(Some(&fresh_bypass), false, false, false, false),
            EgressRouting::DirectAllowed
        );
        assert_eq!(
            classify_egress_routing(Some(&expired_bypass), false, false, false, false),
            EgressRouting::BlockedOrUnknown
        );
        assert_eq!(
            classify_egress_routing(None, true, false, true, true),
            EgressRouting::BlockedOrUnknown
        );
        assert_eq!(
            classify_egress_routing(None, false, false, false, false),
            EgressRouting::BlockedOrUnknown
        );
    }
}
