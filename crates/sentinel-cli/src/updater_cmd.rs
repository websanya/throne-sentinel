#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::daemon_ipc::send_control_request;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::daemon_ipc::{invoke_elevated_self, is_root};
use anyhow::{Context, Result, bail};
#[cfg(target_os = "macos")]
use sentinel_api::inspect_zip_safe;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use sentinel_api::probe_egress_with_endpoints;
use sentinel_api::{
    EgressResult, ThroneClient, ThroneStatus, UpdateCheckResult, check_github_update,
    download_verified_asset, effective_proxy_addr, extract_zip_safe,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use sentinel_core::ControlRequest;
use sentinel_core::ipc::{EgressRouting, classify_egress_routing};
use sentinel_core::{APP_VERSION, SentinelConfig, config::is_safe_username};
use serde::Serialize;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::thread;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
const ROOT_STAGING_PARENT: &str = "/Library/Application Support/Throne Sentinel/tmp";
#[cfg(target_os = "linux")]
const ROOT_STAGING_PARENT: &str = "/var/lib/throne-sentinel/tmp";
#[cfg(target_os = "windows")]
const ROOT_STAGING_PARENT: &str = r"C:\ProgramData\Throne Sentinel\tmp";

#[cfg(any(windows, test))]
#[path = "updater_cmd/staging.rs"]
mod staging;
#[cfg(target_os = "windows")]
#[path = "updater_cmd/windows.rs"]
mod windows;

#[derive(Debug, Serialize)]
pub struct CombinedUpdateReport {
    pub throne: ResultSummary,
    pub sentinel: ResultSummary,
}

#[derive(Debug, Serialize)]
pub struct ResultSummary {
    pub ok: bool,
    pub result: Option<UpdateCheckResult>,
    pub error: Option<String>,
}

/// Detects whether the currently running binary is managed by an external package manager
/// (Homebrew, Cargo-packaged build, or system package manager).
pub fn detect_package_manager_hint(exe_path: &Path) -> Option<&'static str> {
    if cfg!(feature = "packaged") {
        if cfg!(target_os = "macos") {
            return Some("brew upgrade websanya/tap/throne-sentinel");
        }
        if cfg!(target_os = "windows") {
            return Some("winget upgrade websanya.ThroneSentinel");
        }
        return Some("your system package manager");
    }
    let s = exe_path.to_string_lossy();
    let windows_path = s.replace('/', "\\").to_ascii_lowercase();
    if windows_path.contains("\\scoop\\apps\\throne-sentinel\\") {
        return Some("scoop update throne-sentinel");
    }
    if windows_path.contains("\\appdata\\local\\microsoft\\winget\\") {
        return Some("winget upgrade websanya.ThroneSentinel");
    }
    if s.starts_with("/opt/homebrew/")
        || s.starts_with("/usr/local/Cellar/")
        || s.starts_with("/home/linuxbrew/")
    {
        return Some("brew upgrade websanya/tap/throne-sentinel");
    }
    if s.starts_with("/usr/bin/") || s.starts_with("/bin/") {
        return Some("your system package manager");
    }
    None
}

#[cfg(not(windows))]
fn create_private_staging_dir(prefix: &str) -> Result<tempfile::TempDir> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if is_root() {
        let parent = Path::new(ROOT_STAGING_PARENT);
        if let Ok(meta) = std::fs::symlink_metadata(parent)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlink at privileged staging directory {}",
                parent.display()
            );
        }
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create staging parent {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(parent)
            .context("create private root staging directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        return Ok(dir);
    }

    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .context("create private staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[cfg(windows)]
struct WindowsStaging {
    dir: tempfile::TempDir,
    _update_lock: std::fs::File,
    _guard: sentinel_core::windows_trust::TrustGuard,
}

#[cfg(windows)]
impl WindowsStaging {
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

#[cfg(windows)]
fn create_private_staging_dir(prefix: &str) -> Result<WindowsStaging> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::{
        Foundation::GENERIC_WRITE,
        Storage::FileSystem::{DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT},
    };
    let parent = Path::new(ROOT_STAGING_PARENT);
    let guard = crate::install_windows::ensure_private_staging_parent(parent)?;
    let update_lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(parent.join("update.lock"))
        .context("acquire exclusive Windows update lock")?;
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(parent)
        .context("create private Windows staging directory")?;
    Ok(WindowsStaging {
        dir,
        _update_lock: update_lock,
        _guard: guard,
    })
}

fn find_file_recursive(dir: &Path, filename: &str, max_depth: usize) -> Option<PathBuf> {
    let direct = dir.join(filename);
    if direct.is_file() {
        return Some(direct);
    }
    if max_depth == 0 {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && let Some(found) = find_file_recursive(&p, filename, max_depth - 1)
        {
            return Some(found);
        }
    }
    None
}

pub fn detect_installed_throne_version(cfg: &SentinelConfig) -> String {
    if let Ok(client) = ThroneClient::from_config(cfg)
        && let Ok(st) = client.status()
        && !st.version.trim().is_empty()
    {
        return st.version;
    }
    #[cfg(target_os = "macos")]
    {
        let plist = Path::new(&cfg.throne.app_path).join("Contents/Info.plist");
        if plist.exists()
            && let Ok(out) = Command::new("/usr/libexec/PlistBuddy")
                .args(["-c", "Print :CFBundleShortVersionString"])
                .arg(&plist)
                .output()
            && out.status.success()
        {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    "unknown".to_string()
}

pub(crate) fn resolve_updater_proxy(cfg: &SentinelConfig) -> Result<Option<String>> {
    let daemon = sentinel_core::DaemonStatus::load(&cfg.sentinel.status_file);
    let status = ThroneClient::from_config(cfg).and_then(|c| c.status()).ok();
    let throne_connected = status
        .as_ref()
        .is_some_and(|s| s.core && s.state == "running");
    let throne_known_disconnected = status
        .as_ref()
        .is_some_and(|s| !s.core || s.state != "running");
    let throne_ks_armed = status.as_ref().is_some_and(|s| s.kill_switch == "armed");

    #[cfg(windows)]
    let daemon_confirmed_stopped = matches!(
        crate::install_windows::service_running("ThroneSentinel"),
        Ok(Some(false)) | Ok(None)
    );
    // Fail-closed on Unix: service state is unconfirmed here, so unknown never goes direct.
    #[cfg(not(windows))]
    let daemon_confirmed_stopped = false;

    let proxy_addr = effective_proxy_addr(cfg, status.as_ref());
    match classify_egress_routing(
        daemon.as_ref(),
        daemon_confirmed_stopped,
        throne_connected,
        throne_known_disconnected,
        throne_ks_armed,
    ) {
        EgressRouting::ViaProxy => Ok(Some(proxy_addr)),
        EgressRouting::DirectAllowed => Ok(None),
        EgressRouting::BlockedOrUnknown => bail!(
            "Throne is disconnected while the fail-closed guard is armed or its state is unknown. Reconnect VPN, switch to Bypass/Direct mode, or stop background services before checking or installing updates."
        ),
    }
}

/// Evaluates the post-upgrade Throne compatibility contract before accepting an upgrade.
/// Fails closed (triggering automatic `.prev` rollback) if any required capability,
/// tunnel/kill-switch invariant, native firewall guard, or live egress check regresses.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn evaluate_upgrade_contract(
    status: &ThroneStatus,
    expect_headless: bool,
    expect_running: bool,
    native_guard_present: Option<bool>,
    egress: Option<&EgressResult>,
) -> Result<()> {
    if status.version.trim().is_empty() {
        bail!("Throne /v1/status returned empty version");
    }
    if expect_headless && !status.capabilities.headless {
        bail!("upgraded Throne missing capabilities.headless=true");
    }
    if let Some(err) = status.kill_switch_error.as_deref()
        && !err.trim().is_empty()
    {
        bail!("upgraded Throne reported kill_switch_error: {err}");
    }
    if expect_running {
        if !status.core || status.state != "running" {
            bail!(
                "upgraded Throne tunnel is not active (state={}, core={})",
                status.state,
                status.core
            );
        }
        if status.kill_switch != "armed" {
            bail!(
                "upgraded Throne kill_switch is '{}' (expected 'armed')",
                status.kill_switch
            );
        }
        if native_guard_present == Some(false) {
            bail!("upgraded Throne did not arm native firewall guard");
        }
        if let Some(eg) = egress
            && !eg.offline
            && !eg.ok
        {
            bail!(
                "upgraded Throne failed live egress verification: {}",
                eg.error.as_deref().unwrap_or("unknown error")
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_native_guard_anchor() -> Option<bool> {
    let out = Command::new("/sbin/pfctl")
        .args(["-a", "com.apple", "-s", "Anchors"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let anchors = String::from_utf8_lossy(&out.stdout);
    for line in anchors.lines() {
        let name = line.trim();
        if name.starts_with("com.apple/000.throne-guard.")
            && let Ok(rules) = Command::new("/sbin/pfctl")
                .args(["-a", name, "-s", "rules"])
                .output()
            && rules.status.success()
            && !String::from_utf8_lossy(&rules.stdout).trim().is_empty()
        {
            return Some(true);
        }
    }
    Some(false)
}

pub fn run_check_updates(cfg: &SentinelConfig, json_out: bool) -> Result<()> {
    let throne_cur = detect_installed_throne_version(cfg);
    let (throne_res, sentinel_res) = match resolve_updater_proxy(cfg) {
        Ok(proxy_owned) => {
            let proxy = proxy_owned.as_deref();
            (
                check_github_update(&cfg.throne.github_repo, &throne_cur, proxy),
                check_github_update(&cfg.sentinel.self_github_repo, APP_VERSION, proxy),
            )
        }
        Err(err) => {
            let msg = format!("{err:#}");
            (Err(anyhow::anyhow!("{msg}")), Err(anyhow::anyhow!("{msg}")))
        }
    };

    if json_out {
        let report = CombinedUpdateReport {
            throne: match throne_res {
                Ok(r) => ResultSummary {
                    ok: true,
                    result: Some(r),
                    error: None,
                },
                Err(e) => ResultSummary {
                    ok: false,
                    result: None,
                    error: Some(e.to_string()),
                },
            },
            sentinel: match sentinel_res {
                Ok(r) => ResultSummary {
                    ok: true,
                    result: Some(r),
                    error: None,
                },
                Err(e) => ResultSummary {
                    ok: false,
                    result: None,
                    error: Some(e.to_string()),
                },
            },
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Throne ({}):", cfg.throne.github_repo);
    match throne_res {
        Ok(r) => {
            let badge = if r.update_available {
                "UPDATE AVAILABLE"
            } else {
                "up to date"
            };
            println!(
                "  installed: {}  |  latest: {}  [{}]",
                r.current_version, r.latest_version, badge
            );
            if let Some(a) = &r.asset {
                println!(
                    "  asset:     {} ({:.1} MB, sha256={})",
                    a.name,
                    a.size as f64 / (1024.0 * 1024.0),
                    a.sha256
                        .as_deref()
                        .map(|s| &s[..12.min(s.len())])
                        .unwrap_or("none")
                );
            }
            println!("  release:   {}", r.release_url);
            if r.update_available {
                println!("  upgrade:   throne-sentinel update-throne");
            }
        }
        Err(e) => println!("  check failed: {e}"),
    }

    println!("\nThrone Sentinel ({}):", cfg.sentinel.self_github_repo);
    match sentinel_res {
        Ok(r) => {
            let badge = if r.update_available {
                "UPDATE AVAILABLE"
            } else {
                "up to date"
            };
            println!(
                "  installed: {}  |  latest: {}  [{}]",
                r.current_version, r.latest_version, badge
            );
            println!("  release:   {}", r.release_url);
            if r.update_available {
                // Only inspects path prefix to suggest brew/package-manager upgrade command
                // nosemgrep: rust.lang.security.current-exe.current-exe
                if let Ok(real) = std::env::current_exe().and_then(std::fs::canonicalize) {
                    if let Some(hint) = detect_package_manager_hint(&real) {
                        println!("  upgrade:   {hint}");
                    } else {
                        println!("  upgrade:   throne-sentinel self-update");
                    }
                }
            }
        }
        Err(e) => println!("  not yet published or unreachable: {e}"),
    }

    Ok(())
}

fn confirm_prompt(question: &str) -> Result<bool> {
    print!("{question} [y/N]: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(matches!(input.trim().to_lowercase().as_str(), "y" | "yes"))
}

pub fn run_update_throne(
    cfg: &SentinelConfig,
    yes: bool,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if !is_safe_username(&cfg.sentinel.user) {
        bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
    }

    // Swapping system Throne installation and restarting daemon requires elevated privileges
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    if gui_auth && !is_root() {
        let mut args = vec![
            "update-throne".to_string(),
            "--yes".to_string(),
            "--user".to_string(),
            cfg.sentinel.user.clone(),
        ];
        if let Some(c) = config_path {
            args.insert(0, c.to_string_lossy().to_string());
            args.insert(0, "--config".to_string());
        }
        let out = invoke_elevated_self(&args, true)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }
    #[cfg(windows)]
    if !is_root() {
        bail!("run update-throne as an elevated administrator or use --gui-auth");
    }
    let _ = (gui_auth, config_path);

    #[cfg(target_os = "windows")]
    windows::preflight_throne_target(cfg)?;

    let proxy_owned = resolve_updater_proxy(cfg)?;
    let proxy = proxy_owned.as_deref();
    let cur = detect_installed_throne_version(cfg);
    println!("Checking {} (current: {cur})...", cfg.throne.github_repo);

    let check = check_github_update(&cfg.throne.github_repo, &cur, proxy)?;
    if !check.update_available {
        println!(
            "Throne is already up to date (installed {}, latest {}).",
            check.current_version, check.latest_version
        );
        return Ok(());
    }
    let asset = check
        .asset
        .context("no matching platform release asset found for this OS/architecture")?;

    println!(
        "Found Throne {} -> {} ({}, {:.1} MB)",
        check.current_version,
        check.latest_version,
        asset.name,
        asset.size as f64 / (1024.0 * 1024.0)
    );
    if let Some(sha) = &asset.sha256 {
        println!("Expected SHA-256: {sha}");
    } else {
        bail!(
            "release asset {} provides no SHA-256 digest or SHA256SUMS.txt entry (fail-closed)",
            asset.name
        );
    }

    if !yes && !confirm_prompt("Download, verify SHA-256, and atomically upgrade Throne?")? {
        println!("Cancelled.");
        return Ok(());
    }

    let tmp_dir = create_private_staging_dir("throne-upgrade-")?;
    #[cfg(not(windows))]
    let zip_path = tmp_dir.path().join(&asset.name);
    #[cfg(windows)]
    let zip_path = tmp_dir.path().join("asset.zip");
    let stage_dir = tmp_dir.path().join("stage");
    std::fs::create_dir_all(&stage_dir)?;

    if let Some(p) = proxy {
        println!("Downloading {} via {p}...", asset.name);
    } else {
        println!("Downloading {} directly...", asset.name);
    }
    let sha = download_verified_asset(&asset, &zip_path, proxy)?;
    println!("Verified SHA-256: {sha}");

    #[cfg(target_os = "macos")]
    {
        upgrade_throne_macos(cfg, &zip_path, &stage_dir, &check.latest_version)?;
    }
    #[cfg(target_os = "linux")]
    {
        upgrade_throne_linux(cfg, &zip_path, &stage_dir, &check.latest_version)?;
    }
    #[cfg(target_os = "windows")]
    windows::upgrade_throne(cfg, &zip_path, &stage_dir)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!("automated Throne updates are unavailable on this platform");
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn find_throne_app(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("Throne.app");
    if direct.exists() {
        return Some(direct);
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().and_then(|n| n.to_str()) == Some("Throne.app") {
                    return Some(p);
                }
                let nested = p.join("Throne.app");
                if nested.exists() {
                    return Some(nested);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn is_headless_launchdaemon_loaded() -> bool {
    Command::new("/bin/launchctl")
        .args(["print", "system/local.throne.headless"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn lookup_user_uid(user: &str) -> Option<String> {
    if !is_safe_username(user) {
        return None;
    }
    Command::new("/usr/bin/id")
        .args(["-u", user])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(target_os = "macos")]
fn launch_gui_throne(cfg: &SentinelConfig, target_app: &Path) {
    if is_root() && !cfg.sentinel.user.is_empty() && cfg.sentinel.user != "root" {
        if let Some(uid) = lookup_user_uid(&cfg.sentinel.user) {
            let _ = Command::new("/bin/launchctl")
                .args(["asuser", &uid, "/usr/bin/open", "-g", "-a"])
                .arg(target_app)
                .status();
            return;
        }
        eprintln!(
            "[updater] warning: could not resolve uid for user '{}'",
            cfg.sentinel.user
        );
    } else {
        let _ = Command::new("/usr/bin/open")
            .args(["-g", "-a"])
            .arg(target_app)
            .status();
    }
}

#[cfg(target_os = "macos")]
fn upgrade_throne_macos(
    cfg: &SentinelConfig,
    zip_path: &Path,
    stage_dir: &Path,
    expected_version: &str,
) -> Result<()> {
    // 1. Validate archive paths, symlinks, entry count, and uncompressed size before ditto
    inspect_zip_safe(zip_path).context("preflight zip archive safety inspection failed")?;

    let out = Command::new("/usr/bin/ditto")
        .args(["-xk"])
        .arg(zip_path)
        .arg(stage_dir)
        .output()
        .context("extract Throne.app with ditto")?;
    if !out.status.success() {
        bail!(
            "ditto extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let new_app =
        find_throne_app(stage_dir).context("extracted archive did not contain Throne.app")?;
    let bin = new_app.join("Contents/MacOS/Throne");
    let bin_meta = std::fs::symlink_metadata(&bin)
        .with_context(|| format!("invalid Throne.app bundle: missing {}", bin.display()))?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() {
        bail!(
            "invalid Throne.app bundle: {} is not a regular file",
            bin.display()
        );
    }

    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(&new_app)
        .status();

    // Preserve setuid root:wheel on ThroneCore (verifying regular non-symlink file via lstat first)
    let core_bin = new_app.join("Contents/MacOS/ThroneCore");
    if is_root()
        && let Ok(core_meta) = std::fs::symlink_metadata(&core_bin)
    {
        if core_meta.file_type().is_symlink() || !core_meta.is_file() {
            bail!(
                "refusing to apply setuid to non-regular file {}",
                core_bin.display()
            );
        }
        let _ = Command::new("/usr/sbin/chown")
            .arg("root:wheel")
            .arg(&core_bin)
            .status();
        let _ = Command::new("/bin/chmod")
            .arg("4755")
            .arg(&core_bin)
            .status();
    }

    let target_app = PathBuf::from(&cfg.throne.app_path);
    let backup_app = PathBuf::from(format!("{}.prev", cfg.throne.app_path));
    let headless_loaded = is_headless_launchdaemon_loaded();

    // Capture pre-upgrade active session so we can enforce full tunnel + guard recovery
    let mut was_running = false;
    let mut prev_profile_id: Option<i64> = None;
    let mut prev_tun = true;
    println!("Stopping Throne cleanly (fail-closed fallback guard remains armed)...");
    if let Ok(client) = ThroneClient::from_config(cfg) {
        if let Ok(st) = client.status() {
            was_running = st.state == "running" && st.core;
            prev_profile_id = st.profile.map(|p| p.id);
            prev_tun = st.tun;
        }
        let _ = client.shutdown();
    }
    thread::sleep(Duration::from_secs(2));

    if backup_app.exists() {
        std::fs::remove_dir_all(&backup_app)
            .with_context(|| format!("remove stale backup {}", backup_app.display()))?;
    }
    if target_app.exists() {
        std::fs::rename(&target_app, &backup_app).with_context(|| {
            format!(
                "backup {} -> {} (try running with sudo if /Applications requires admin)",
                target_app.display(),
                backup_app.display()
            )
        })?;
    }

    let mv_ok = std::fs::rename(&new_app, &target_app).is_ok()
        || Command::new("/bin/mv")
            .arg(&new_app)
            .arg(&target_app)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    if !mv_ok {
        eprintln!("Swap failed, restoring previous Throne.app...");
        let _ = std::fs::rename(&backup_app, &target_app);
        bail!(
            "failed to move staged Throne.app into {}",
            target_app.display()
        );
    }

    println!("Starting upgraded Throne ({expected_version})...");
    if headless_loaded {
        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", "system/local.throne.headless"])
            .status();
    } else {
        launch_gui_throne(cfg, &target_app);
    }

    // 1. Wait up to 25s for the upgraded Throne API to come online
    let api_deadline = Instant::now() + Duration::from_secs(25);
    let mut initial_status: Option<ThroneStatus> = None;
    while Instant::now() < api_deadline {
        thread::sleep(Duration::from_secs(2));
        if let Ok(client) = ThroneClient::from_config(cfg)
            && let Ok(st) = client.status()
            && !st.version.trim().is_empty()
        {
            initial_status = Some(st);
            break;
        }
    }

    // 2. If a profile was active before upgrade and bootStart has not resumed it yet, resume explicitly
    if was_running
        && let Some(ref st) = initial_status
        && let Ok(client) = ThroneClient::from_config(cfg)
    {
        if st.kill_switch != "armed" {
            let _ = client.set_kill_switch(true);
        }
        if st.state != "running" || !st.core {
            if let Some(pid) = prev_profile_id {
                let _ = client.connect_profile(pid, false);
            } else {
                let _ = client.connect_last(false);
            }
        }
        if prev_tun && !st.tun {
            let _ = client.set_tun(true);
        }
    }

    // 3. Verify full compatibility contract (API + headless capability + kill_switch + PF anchor + egress)
    let mut verified: Option<(ThroneStatus, Option<EgressResult>)> = None;
    let mut last_failure = String::from("upgraded Throne API did not respond within 25s");

    if initial_status.is_some() {
        let contract_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < contract_deadline {
            match ThroneClient::from_config(cfg).and_then(|c| c.status()) {
                Ok(st) => {
                    let native_guard = check_native_guard_anchor();
                    let egress = if was_running {
                        let proxy = effective_proxy_addr(cfg, Some(&st));
                        Some(probe_egress_with_endpoints(
                            Some(&proxy),
                            &cfg.throne.egress_endpoints,
                        ))
                    } else {
                        None
                    };
                    match evaluate_upgrade_contract(
                        &st,
                        headless_loaded,
                        was_running,
                        native_guard,
                        egress.as_ref(),
                    ) {
                        Ok(()) => {
                            verified = Some((st, egress));
                            break;
                        }
                        Err(e) => {
                            last_failure = e.to_string();
                        }
                    }
                }
                Err(e) => {
                    last_failure = format!("Throne API status error: {e}");
                }
            }
            thread::sleep(Duration::from_secs(2));
        }
    }

    match verified {
        Some((st, egress_opt)) => {
            println!(
                "Throne upgraded to v{} (contract PASS: headless={}, state={}, kill_switch={})",
                st.version, st.capabilities.headless, st.state, st.kill_switch
            );
            if let Some(egress) = egress_opt {
                if egress.ok {
                    println!(
                        "Egress verified: {} ({}, {}ms)",
                        egress.ip.unwrap_or_default(),
                        egress.loc.unwrap_or_else(|| "-".into()),
                        egress.latency_ms.unwrap_or(0)
                    );
                } else if egress.offline {
                    println!("Egress check skipped (network offline)");
                }
            }
            Ok(())
        }
        None => {
            eprintln!(
                "ERROR: Upgraded Throne failed compatibility contract ({last_failure}). Rolling back!"
            );
            let _ = std::fs::remove_dir_all(&target_app);
            let _ = std::fs::rename(&backup_app, &target_app);
            if headless_loaded {
                let _ = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", "system/local.throne.headless"])
                    .status();
            } else {
                launch_gui_throne(cfg, &target_app);
            }
            bail!("Throne upgrade rolled back: {last_failure}")
        }
    }
}

#[cfg(target_os = "linux")]
fn is_linux_systemd_active(unit: &str) -> bool {
    let bin = if Path::new("/usr/bin/systemctl").is_file() {
        "/usr/bin/systemctl"
    } else {
        "systemctl"
    };
    Command::new(bin)
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn stop_linux_systemd(unit: &str) -> bool {
    let bin = if Path::new("/usr/bin/systemctl").is_file() {
        "/usr/bin/systemctl"
    } else {
        "systemctl"
    };
    Command::new(bin)
        .args(["stop", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn restart_linux_systemd(unit: &str) -> bool {
    let bin = if Path::new("/usr/bin/systemctl").is_file() {
        "/usr/bin/systemctl"
    } else {
        "systemctl"
    };
    Command::new(bin)
        .args(["restart", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn harden_linux_throne_dir_ownership(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, chown};

    let meta =
        std::fs::symlink_metadata(dir).with_context(|| format!("lstat {}", dir.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a directory", dir.display());
    }

    chown(dir, Some(0), Some(0)).with_context(|| format!("chown root:root {}", dir.display()))?;
    // F13: unconditional chmod after chown; mask setuid/setgid/group-write/other-write.
    let mode = meta.permissions().mode();
    let secure_mode = (mode & !0o6022) & 0o0777;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(secure_mode))
        .with_context(|| format!("chmod {}", dir.display()))?;

    let entries = std::fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))?;
    for entry in entries {
        let path = entry
            .with_context(|| format!("read_dir entry under {}", dir.display()))?
            .path();
        let entry_meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("lstat {}", path.display()))?;
        let file_type = entry_meta.file_type();
        if file_type.is_symlink() {
            // Never follow symlinks on chown/chmod: a planted link must not escape the tree.
            continue;
        }
        if file_type.is_dir() {
            harden_linux_throne_dir_ownership(&path)?;
        } else if file_type.is_file() {
            chown(&path, Some(0), Some(0))
                .with_context(|| format!("chown root:root {}", path.display()))?;
            // F13: unconditional chmod after chown; mask setuid/setgid/group-write/other-write.
            let file_mode = entry_meta.permissions().mode();
            let secure_file_mode = (file_mode & !0o6022) & 0o0777;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(secure_file_mode))
                .with_context(|| format!("chmod {}", path.display()))?;
        }
    }
    Ok(())
}

/// Renames the portable config directory from the backup tree into the new install
/// in one atomic step. Returns true only when migration succeeded (or was not
/// needed), so the caller may drop the backup directory.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn migrate_portable_config_dir(backup_dir: &Path, target_dir: &Path) -> bool {
    let old_cfg = backup_dir.join("config");
    let new_cfg = target_dir.join("config");
    match std::fs::symlink_metadata(&old_cfg) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            eprintln!(
                "[updater] warning: could not stat {} ({e}); keeping {}",
                old_cfg.display(),
                backup_dir.display()
            );
            false
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            eprintln!(
                "[updater] warning: portable config {} is a symlink or non-directory; \
                 refusing migration and keeping {}",
                old_cfg.display(),
                backup_dir.display()
            );
            false
        }
        Ok(_) => {
            if std::fs::symlink_metadata(&new_cfg).is_ok() {
                eprintln!(
                    "[updater] warning: both {} and {} exist; keeping backup {}",
                    old_cfg.display(),
                    new_cfg.display(),
                    backup_dir.display()
                );
                false
            } else {
                match std::fs::rename(&old_cfg, &new_cfg) {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!(
                            "[updater] warning: could not migrate portable config ({e}); keeping {}",
                            backup_dir.display()
                        );
                        false
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn upgrade_throne_linux(
    cfg: &SentinelConfig,
    archive_path: &Path,
    stage_dir: &Path,
    expected_version: &str,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let name_lower = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if name_lower.ends_with(".zip") {
        extract_zip_safe(archive_path, stage_dir)?;
    } else {
        bail!(
            "unsupported Linux Throne archive format '{}' (expected .zip)",
            archive_path.display()
        );
    }

    let staged_throne = find_file_recursive(stage_dir, "Throne", 3)
        .context("extracted archive did not contain Throne binary")?;
    let staged_root = staged_throne
        .parent()
        .context("resolve extracted Throne root directory")?
        .to_path_buf();

    let bin_meta = std::fs::symlink_metadata(&staged_throne)?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() {
        bail!("invalid Throne archive: Throne binary is not a regular file");
    }
    let _ = std::fs::set_permissions(&staged_throne, std::fs::Permissions::from_mode(0o755));
    let staged_core = staged_root.join("ThroneCore");
    if let Ok(core_meta) = std::fs::symlink_metadata(&staged_core)
        && core_meta.is_file()
        && !core_meta.file_type().is_symlink()
    {
        let _ = std::fs::set_permissions(&staged_core, std::fs::Permissions::from_mode(0o755));
    }

    let target_dir = PathBuf::from(&cfg.throne.app_path);
    let backup_dir = PathBuf::from(format!("{}.prev", cfg.throne.app_path));
    let headless_active = is_linux_systemd_active("throne-headless.service");

    // F14: validate the existing install chain before stopping throne-headless or shutting
    // the client down, so a user-owned install fails fast without dropping VPN.
    if is_root() {
        let validate_target = if target_dir.exists() {
            target_dir.as_path()
        } else {
            target_dir.parent().unwrap_or(target_dir.as_path())
        };
        crate::install_linux::validate_linux_throne_parent_chain(validate_target)
            .with_context(|| format!("validate install chain for {}", target_dir.display()))?;
    }

    let mut was_running = false;
    let mut prev_profile_id: Option<i64> = None;
    let mut prev_tun = true;
    println!("Stopping Throne cleanly (fail-closed nftables fallback remains armed)...");
    if let Ok(client) = ThroneClient::from_config(cfg) {
        if let Ok(st) = client.status() {
            was_running = st.state == "running" && st.core;
            prev_profile_id = st.profile.map(|p| p.id);
            prev_tun = st.tun;
        }
        let _ = client.shutdown();
    }
    if headless_active {
        let _ = stop_linux_systemd("throne-headless.service");
    }
    crate::install_linux::terminate_throne_linux(12);

    if backup_dir.exists() {
        // A backup kept after a refused portable config migration may hold the only copy of
        // the user's config: move it aside under a unique name instead of deleting it.
        match std::fs::symlink_metadata(backup_dir.join("config")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::remove_dir_all(&backup_dir)
                    .with_context(|| format!("remove stale backup {}", backup_dir.display()))?;
            }
            Ok(_) | Err(_) => {
                let base = cfg.throne.app_path.trim_end_matches('/');
                let kept = PathBuf::from(format!("{base}.prev.{}", sentinel_core::ipc::unix_now()));
                std::fs::rename(&backup_dir, &kept).with_context(|| {
                    format!(
                        "preserve backup {} -> {}",
                        backup_dir.display(),
                        kept.display()
                    )
                })?;
                eprintln!(
                    "[updater] kept previous backup with portable config at {}",
                    kept.display()
                );
            }
        }
    }
    if target_dir.exists() {
        std::fs::rename(&target_dir, &backup_dir).with_context(|| {
            format!(
                "backup {} -> {} (try running with sudo if {} requires root)",
                target_dir.display(),
                backup_dir.display(),
                target_dir.display()
            )
        })?;
    }
    if let Some(parent) = target_dir.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mv_ok = std::fs::rename(&staged_root, &target_dir).is_ok()
        || Command::new("mv")
            .arg(&staged_root)
            .arg(&target_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    if !mv_ok {
        eprintln!("Swap failed, restoring previous Throne directory...");
        let _ = std::fs::rename(&backup_dir, &target_dir);
        bail!(
            "failed to move staged Throne directory into {}",
            target_dir.display()
        );
    }
    // Root-installed trees must stay root:root with group/other write bits stripped,
    // and ThroneCore must keep its setuid bit, or the daemon/GUI breaks after swap.
    if is_root() {
        let canon_throne = match harden_linux_throne_dir_ownership(&target_dir).and_then(|_| {
            crate::install_linux::ensure_linux_throne_core_setuid(&target_dir.join("Throne"))
        }) {
            Ok(canon_throne) => canon_throne,
            Err(e) => {
                let e = e.context("post-swap Throne directory hardening");
                eprintln!("[updater] post-swap hardening failed ({e:#}); rolling back...");
                let _ = std::fs::remove_dir_all(&target_dir);
                let _ = std::fs::rename(&backup_dir, &target_dir);
                if headless_active {
                    let _ = restart_linux_systemd("throne-headless.service");
                } else {
                    let _ = crate::install_linux::launch_gui_throne_linux(cfg);
                }
                return Err(e);
            }
        };
        // B4: keep the headless unit in sync with the canonical core path; a refresh
        // failure is a warning, never a rollback trigger.
        if Path::new(crate::install_linux::LINUX_HEADLESS_UNIT).exists()
            && let Err(e) =
                crate::install_linux::ensure_headless_unit_up_to_date(cfg, &canon_throne)
        {
            eprintln!("[updater] warning: could not refresh headless unit ({e:#})");
        }
    }

    println!("Starting upgraded Throne ({expected_version})...");
    if headless_active {
        let _ = restart_linux_systemd("throne-headless.service");
    } else if let Err(e) = crate::install_linux::launch_gui_throne_linux(cfg) {
        eprintln!("[updater] warning: could not auto-relaunch desktop Throne GUI: {e}");
    }

    let api_deadline = Instant::now() + Duration::from_secs(25);
    let mut initial_status: Option<ThroneStatus> = None;
    while Instant::now() < api_deadline {
        thread::sleep(Duration::from_secs(2));
        if let Ok(client) = ThroneClient::from_config(cfg)
            && let Ok(st) = client.status()
            && !st.version.trim().is_empty()
        {
            initial_status = Some(st);
            break;
        }
    }

    if was_running
        && let Some(ref st) = initial_status
        && let Ok(client) = ThroneClient::from_config(cfg)
    {
        if st.kill_switch != "armed" {
            let _ = client.set_kill_switch(true);
        }
        if st.state != "running" || !st.core {
            if let Some(pid) = prev_profile_id {
                let _ = client.connect_profile(pid, false);
            } else {
                let _ = client.connect_last(false);
            }
        }
        if prev_tun && !st.tun {
            let _ = client.set_tun(true);
        }
    }

    let mut verified: Option<(ThroneStatus, Option<EgressResult>)> = None;
    let mut last_failure = String::from("upgraded Throne API did not respond within 25s");

    if initial_status.is_some() {
        let contract_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < contract_deadline {
            match ThroneClient::from_config(cfg).and_then(|c| c.status()) {
                Ok(st) => {
                    let egress = if was_running {
                        let proxy = effective_proxy_addr(cfg, Some(&st));
                        Some(probe_egress_with_endpoints(
                            Some(&proxy),
                            &cfg.throne.egress_endpoints,
                        ))
                    } else {
                        None
                    };
                    // Pass `None` for native table name check on Linux so upstream table renames
                    // do not trigger false rollbacks while kill_switch == "armed" and live egress pass.
                    match evaluate_upgrade_contract(
                        &st,
                        headless_active,
                        was_running,
                        None,
                        egress.as_ref(),
                    ) {
                        Ok(()) => {
                            verified = Some((st, egress));
                            break;
                        }
                        Err(e) => {
                            last_failure = e.to_string();
                        }
                    }
                }
                Err(e) => {
                    last_failure = format!("Throne API status error: {e}");
                }
            }
            thread::sleep(Duration::from_secs(2));
        }
    }

    match verified {
        Some((st, egress_opt)) => {
            println!(
                "Throne upgraded to v{} (contract PASS: headless={}, state={}, kill_switch={})",
                st.version, st.capabilities.headless, st.state, st.kill_switch
            );
            if let Some(egress) = egress_opt {
                if egress.ok {
                    println!(
                        "Egress verified: {} ({}, {}ms)",
                        egress.ip.unwrap_or_default(),
                        egress.loc.unwrap_or_else(|| "-".into()),
                        egress.latency_ms.unwrap_or(0)
                    );
                } else if egress.offline {
                    println!("Egress check skipped (network offline)");
                }
            }
            // F2: preserve a portable config tree across the update; only drop backup once
            // migration succeeds.
            if migrate_portable_config_dir(&backup_dir, &target_dir) {
                let _ = std::fs::remove_dir_all(&backup_dir);
            }
            Ok(())
        }
        None => {
            eprintln!(
                "ERROR: Upgraded Throne failed compatibility contract ({last_failure}). Rolling back!"
            );
            // F8: quiesce Throne and flush stale native guards before restoring backup.
            {
                use sentinel_fw::FirewallBackend;
                if headless_active {
                    let _ = stop_linux_systemd("throne-headless.service");
                }
                let _ = crate::install_linux::terminate_throne_linux(10);
                let mut fw = sentinel_fw::linux_nft::LinuxNftBackend::new();
                let _ = fw.flush_native_guards();
            }
            let _ = std::fs::remove_dir_all(&target_dir);
            let _ = std::fs::rename(&backup_dir, &target_dir);
            if headless_active {
                let _ = restart_linux_systemd("throne-headless.service");
            } else {
                let _ = crate::install_linux::launch_gui_throne_linux(cfg);
            }
            bail!("Throne upgrade rolled back: {last_failure}")
        }
    }
}

#[cfg(not(windows))]
fn rollback_swapped_binaries(swapped: &[(PathBuf, PathBuf)]) {
    for (dest, bak) in swapped.iter().rev() {
        if bak.exists() {
            let _ = std::fs::rename(bak, dest);
        }
    }
}

/// Matches `/proc/<pid>/exe` readlink targets against the tray binary name.
/// Never match on `/proc/<pid>/comm`: Linux TASK_COMM_LEN truncates to 15 chars.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_proc_exe_matches_tray(raw_target: &str) -> bool {
    let cleaned = raw_target.strip_suffix(" (deleted)").unwrap_or(raw_target);
    matches!(
        Path::new(cleaned).file_name().and_then(|n| n.to_str()),
        Some("throne-sentinel-tray" | "throne-sentinel-tray.prev")
    )
}

#[cfg(target_os = "linux")]
fn find_running_linux_tray_pids(target_uid: u32) -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        let pid_str = entry.file_name().to_string_lossy().to_string();
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let proc_dir = entry.path();
        if std::fs::metadata(&proc_dir)
            .map(|m| m.uid() != target_uid)
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(target) = std::fs::read_link(proc_dir.join("exe")) else {
            continue;
        };
        if parse_proc_exe_matches_tray(&target.to_string_lossy())
            && let Ok(pid) = pid_str.parse::<u32>()
        {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(target_os = "linux")]
fn lookup_user_uid_linux(user: &str) -> Option<String> {
    if !is_safe_username(user) {
        return None;
    }
    Command::new("id")
        .args(["-u", user])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

pub fn run_self_update(
    cfg: &SentinelConfig,
    yes: bool,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if !is_safe_username(&cfg.sentinel.user) {
        bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
    }

    // Detect package-manager-managed installs (Homebrew, Cargo-packaged, system packages) BEFORE elevating
    // nosemgrep: rust.lang.security.current-exe.current-exe
    if let Ok(real_exe) = std::env::current_exe().and_then(std::fs::canonicalize)
        && let Some(hint) = detect_package_manager_hint(&real_exe)
    {
        println!(
            "throne-sentinel ({}) is managed by a package manager. Upgrade with:\n  {hint}",
            real_exe.display()
        );
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    let sys_bin_dir = PathBuf::from("/Library/Application Support/Throne Sentinel/bin");
    #[cfg(target_os = "linux")]
    let sys_bin_dir = PathBuf::from("/usr/local/lib/throne-sentinel/bin");
    #[cfg(target_os = "windows")]
    let sys_bin_dir = PathBuf::from(r"C:\Program Files\Throne Sentinel\bin");

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    if gui_auth && (cfg!(windows) || sys_bin_dir.exists()) && !is_root() {
        let mut args = vec![
            "self-update".to_string(),
            "--yes".to_string(),
            "--user".to_string(),
            cfg.sentinel.user.clone(),
        ];
        if let Some(c) = config_path {
            args.insert(0, c.to_string_lossy().to_string());
            args.insert(0, "--config".to_string());
        }
        let out = invoke_elevated_self(&args, true)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }
    #[cfg(windows)]
    if !is_root() {
        bail!("run self-update as an elevated administrator or use --gui-auth");
    }
    let _ = (gui_auth, config_path);

    let proxy_owned = resolve_updater_proxy(cfg)?;
    let proxy = proxy_owned.as_deref();
    println!(
        "Checking {} (current: v{APP_VERSION})...",
        cfg.sentinel.self_github_repo
    );
    let check = check_github_update(&cfg.sentinel.self_github_repo, APP_VERSION, proxy)?;
    if !check.update_available {
        println!(
            "throne-sentinel is already up to date (v{}).",
            check.current_version
        );
        return Ok(());
    }
    let asset = check
        .asset
        .context("no matching platform asset found in throne-sentinel release")?;

    println!(
        "Update available: v{} -> v{} ({})",
        check.current_version, check.latest_version, asset.name
    );
    if !yes && !confirm_prompt("Download, verify SHA-256, and update throne-sentinel?")? {
        println!("Cancelled.");
        return Ok(());
    }

    let tmp_dir = create_private_staging_dir("sentinel-selfup-")?;
    #[cfg(not(windows))]
    let zip_path = tmp_dir.path().join(&asset.name);
    #[cfg(windows)]
    let zip_path = tmp_dir.path().join("asset.zip");
    let stage_dir = tmp_dir.path().join("stage");
    let sha = download_verified_asset(&asset, &zip_path, proxy)?;
    println!("Verified SHA-256: {sha}");
    extract_zip_safe(&zip_path, &stage_dir)?;

    #[cfg(windows)]
    {
        windows::self_update(cfg, &stage_dir)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        finish_self_update_unix(cfg, &stage_dir, &check.latest_version, sys_bin_dir)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn finish_self_update_unix(
    cfg: &SentinelConfig,
    stage_dir: &Path,
    latest_version: &str,
    sys_bin_dir: PathBuf,
) -> Result<()> {
    let staged_cli = find_file_recursive(stage_dir, "throne-sentinel", 3)
        .context("release archive did not contain throne-sentinel binary")?;
    let staged_daemon = find_file_recursive(stage_dir, "throne-sentineld", 3);
    let staged_tray = find_file_recursive(stage_dir, "throne-sentinel-tray", 3);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bin in [&Some(staged_cli.clone()), &staged_daemon, &staged_tray]
            .into_iter()
            .flatten()
        {
            let _ = std::fs::set_permissions(bin, std::fs::Permissions::from_mode(0o755));
            #[cfg(target_os = "macos")]
            {
                let _ = Command::new("/usr/bin/xattr")
                    .args(["-d", "com.apple.quarantine"])
                    .arg(bin)
                    .output();
            }
        }
    }

    // Smoke-test staged CLI binary before touching live installation
    let smoke = Command::new(&staged_cli)
        .arg("--version")
        .output()
        .with_context(|| format!("smoke-test {}", staged_cli.display()))?;
    if !smoke.status.success() {
        bail!(
            "staged throne-sentinel failed --version smoke test: {}",
            String::from_utf8_lossy(&smoke.stderr).trim()
        );
    }

    let mut target_dirs: Vec<PathBuf> = Vec::new();
    // Canonicalize self binary path to locate installation directory for verified in-place upgrade
    // nosemgrep: rust.lang.security.current-exe.current-exe
    if let Ok(real) = std::env::current_exe().and_then(std::fs::canonicalize)
        && let Some(d) = real.parent()
    {
        target_dirs.push(d.to_path_buf());
    }
    #[cfg(target_os = "macos")]
    {
        let user_app_macos = PathBuf::from(format!(
            "/Users/{}/Applications/ThroneSentinel.app/Contents/MacOS",
            cfg.sentinel.user
        ));
        if user_app_macos.exists() && !target_dirs.contains(&user_app_macos) {
            target_dirs.push(user_app_macos);
        }
        if sys_bin_dir.exists() && !target_dirs.contains(&sys_bin_dir) {
            target_dirs.push(sys_bin_dir.clone());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if sys_bin_dir.exists() && !target_dirs.contains(&sys_bin_dir) {
            target_dirs.push(sys_bin_dir.clone());
        }
    }

    let staged_pairs: [(&str, Option<&PathBuf>); 3] = [
        ("throne-sentinel", Some(&staged_cli)),
        ("throne-sentineld", staged_daemon.as_ref()),
        ("throne-sentinel-tray", staged_tray.as_ref()),
    ];

    let mut swapped: Vec<(PathBuf, PathBuf)> = Vec::new();
    for dir in &target_dirs {
        for (name, candidate_opt) in &staged_pairs {
            let Some(candidate) = candidate_opt else {
                continue;
            };
            let dest = dir.join(name);
            if !dest.exists() {
                continue;
            }
            let bak = dir.join(format!("{name}.prev"));
            let _ = std::fs::remove_file(&bak);
            if let Err(e) = std::fs::rename(&dest, &bak) {
                rollback_swapped_binaries(&swapped);
                return Err(e).with_context(|| format!("backup {}", dest.display()));
            }
            if let Err(e) = std::fs::copy(candidate, &dest) {
                let _ = std::fs::rename(&bak, &dest);
                rollback_swapped_binaries(&swapped);
                return Err(e).with_context(|| format!("install updated {}", dest.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
            }
            swapped.push((dest.clone(), bak));
            println!("Updated {}", dest.display());
        }
    }

    // Restart running daemon and verify health; roll back automatically if daemon fails Ping
    #[cfg(target_os = "macos")]
    {
        let daemon_loaded = Command::new("/bin/launchctl")
            .args(["print", "system/local.throne-sentinel.daemon"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if is_root() && daemon_loaded {
            let _ = Command::new("/bin/launchctl")
                .args(["kickstart", "-k", "system/local.throne-sentinel.daemon"])
                .status();

            let deadline = Instant::now() + Duration::from_secs(10);
            let mut healthy = false;
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(500));
                if let Ok(resp) =
                    send_control_request(&cfg.sentinel.control_socket, &ControlRequest::Ping)
                    && resp.ok
                {
                    healthy = true;
                    break;
                }
            }
            if !healthy {
                eprintln!(
                    "ERROR: updated throne-sentineld failed health ping within 10s. Rolling back!"
                );
                rollback_swapped_binaries(&swapped);
                let _ = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", "system/local.throne-sentinel.daemon"])
                    .status();
                bail!("self-update rolled back because throne-sentineld failed health check");
            }
        }

        // Defer tray restart slightly in a detached child so tray HTTP/menu handlers finish returning cleanly
        if let Some(uid) = lookup_user_uid(&cfg.sentinel.user) {
            let svc = format!("gui/{uid}/local.throne-sentinel.tray");
            let _ = Command::new("/bin/sh")
                .args([
                    "-c",
                    "sleep 1; /bin/launchctl kickstart -k \"$1\" >/dev/null 2>&1",
                    "_",
                    &svc,
                ])
                .spawn();
        }
    }

    #[cfg(target_os = "linux")]
    {
        if is_root() && is_linux_systemd_active("throne-sentineld.service") {
            let _ = restart_linux_systemd("throne-sentineld.service");

            let deadline = Instant::now() + Duration::from_secs(10);
            let mut healthy = false;
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(500));
                if let Ok(resp) =
                    send_control_request(&cfg.sentinel.control_socket, &ControlRequest::Ping)
                    && resp.ok
                {
                    healthy = true;
                    break;
                }
            }
            if !healthy {
                eprintln!(
                    "ERROR: updated throne-sentineld failed health ping within 10s. Rolling back!"
                );
                rollback_swapped_binaries(&swapped);
                let _ = restart_linux_systemd("throne-sentineld.service");
                bail!("self-update rolled back because throne-sentineld failed health check");
            }
        }

        // F16: only purge .prev backups when root or sentineld is inactive.
        if is_root() || !is_linux_systemd_active("throne-sentineld.service") {
            for (_, bak) in &swapped {
                let _ = std::fs::remove_file(bak);
            }
        }

        // Auto-relaunch any running tray owned by cfg.sentinel.user.
        if is_root()
            && is_safe_username(&cfg.sentinel.user)
            && let Some(uid) = lookup_user_uid_linux(&cfg.sentinel.user)
            && let Ok(uid_num) = uid.parse::<u32>()
        {
            let tray_pids = find_running_linux_tray_pids(uid_num);
            if !tray_pids.is_empty() {
                let tray_bin = swapped
                    .iter()
                    .find(|(dest, _)| {
                        dest.file_name().and_then(|n| n.to_str()) == Some("throne-sentinel-tray")
                    })
                    .map(|(dest, _)| dest.clone())
                    .or_else(|| {
                        target_dirs
                            .iter()
                            .map(|d| d.join("throne-sentinel-tray"))
                            .find(|p| p.is_file())
                    });
                if let Some(tray_bin) = tray_bin {
                    let tray_bin_str = tray_bin.to_string_lossy().to_string();
                    let pid_list = tray_pids
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let script = "(
sleep 1
for pid in $4; do kill -TERM \"$pid\" 2>/dev/null || true; done
sleep 0.3
launched=0
if command -v systemd-run >/dev/null 2>&1; then
    systemd-run --machine \"$1@.host\" --user --no-block \"$3\" && launched=1
fi
if [ \"$launched\" -eq 0 ]; then
    runuser -u \"$1\" -- env XDG_RUNTIME_DIR=\"/run/user/$2\" DBUS_SESSION_BUS_ADDRESS=\"unix:path=/run/user/$2/bus\" DISPLAY=\":0\" WAYLAND_DISPLAY=\"wayland-0\" \"$3\"
fi
) >/dev/null 2>&1 </dev/null &
";
                    use std::process::Stdio;
                    let _ = Command::new("/bin/sh")
                        .args([
                            "-c",
                            script,
                            "_",
                            &cfg.sentinel.user,
                            &uid,
                            &tray_bin_str,
                            &pid_list,
                        ])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                }
            }
        }
    }

    println!("Updated throne-sentinel to v{}.", latest_version);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_homebrew_and_system_managed_paths() {
        assert_eq!(
            detect_package_manager_hint(Path::new(
                "/opt/homebrew/Cellar/throne-sentinel/0.1.0/bin/throne-sentinel"
            )),
            Some("brew upgrade websanya/tap/throne-sentinel")
        );
        assert_eq!(
            detect_package_manager_hint(Path::new(
                "/usr/local/Cellar/throne-sentinel/0.1.0/bin/throne-sentinel"
            )),
            Some("brew upgrade websanya/tap/throne-sentinel")
        );
        assert_eq!(
            detect_package_manager_hint(Path::new("/usr/bin/throne-sentinel")),
            Some("your system package manager")
        );
        if !cfg!(feature = "packaged") {
            assert_eq!(
                detect_package_manager_hint(Path::new(
                    "/Library/Application Support/Throne Sentinel/bin/throne-sentinel"
                )),
                None
            );
        }
    }

    #[test]
    fn detects_windows_package_paths() {
        if !cfg!(feature = "packaged") {
            assert_eq!(
                detect_package_manager_hint(Path::new(
                    r"C:\Users\alice\scoop\apps\throne-sentinel\current\throne-sentinel.exe"
                )),
                Some("scoop update throne-sentinel")
            );
            assert_eq!(
                detect_package_manager_hint(Path::new(
                    r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Packages\throne-sentinel.exe"
                )),
                Some("winget upgrade websanya.ThroneSentinel")
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn parse_proc_exe_matches_tray_handles_deleted_suffix() {
        assert!(parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentinel-tray"
        ));
        assert!(parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentinel-tray (deleted)"
        ));
        assert!(parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentinel-tray.prev (deleted)"
        ));
        assert!(!parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentinel"
        ));
        assert!(!parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentineld"
        ));
        assert!(!parse_proc_exe_matches_tray(
            "/usr/local/lib/throne-sentinel/bin/throne-sentinel (deleted)"
        ));
        assert!(!parse_proc_exe_matches_tray("/tmp/other"));
    }

    #[test]
    fn upgrade_contract_enforces_headless_kill_switch_pf_and_egress() {
        use sentinel_api::types::ThroneCapabilities;

        let healthy = ThroneStatus {
            version: "1.4.7".into(),
            state: "running".into(),
            core: true,
            tun: true,
            kill_switch: "armed".into(),
            capabilities: ThroneCapabilities {
                headless: true,
                kill_switch: true,
                tun: true,
            },
            ..Default::default()
        };
        let eg_ok = EgressResult {
            ok: true,
            offline: false,
            ip: Some("203.0.113.10".into()),
            loc: Some("CZ".into()),
            colo: Some("PRG".into()),
            latency_ms: Some(42),
            endpoint: Some("https://1.1.1.1/cdn-cgi/trace".into()),
            error: None,
        };

        assert!(evaluate_upgrade_contract(&healthy, true, true, Some(true), Some(&eg_ok)).is_ok());

        // Missing headless capability when LaunchDaemon headless is expected -> fail contract
        let mut no_headless = healthy.clone();
        no_headless.capabilities.headless = false;
        assert!(
            evaluate_upgrade_contract(&no_headless, true, true, Some(true), Some(&eg_ok)).is_err()
        );

        // Disarmed kill_switch -> fail contract
        let mut disarmed = healthy.clone();
        disarmed.kill_switch = "disarmed".into();
        assert!(
            evaluate_upgrade_contract(&disarmed, true, true, Some(true), Some(&eg_ok)).is_err()
        );

        // Missing native PF guard anchor -> fail contract
        assert!(
            evaluate_upgrade_contract(&healthy, true, true, Some(false), Some(&eg_ok)).is_err()
        );

        // Live egress failure while online -> fail contract
        let eg_fail = EgressResult {
            ok: false,
            offline: false,
            ip: None,
            loc: None,
            colo: None,
            latency_ms: None,
            endpoint: None,
            error: Some("timeout".into()),
        };
        assert!(
            evaluate_upgrade_contract(&healthy, true, true, Some(true), Some(&eg_fail)).is_err()
        );

        // Offline machine skips live egress failure cleanly
        let eg_offline = EgressResult {
            ok: false,
            offline: true,
            ip: None,
            loc: None,
            colo: None,
            latency_ms: None,
            endpoint: None,
            error: Some("offline".into()),
        };
        assert!(
            evaluate_upgrade_contract(&healthy, true, true, Some(true), Some(&eg_offline)).is_ok()
        );

        // Disconnected before upgrade does not require running tunnel
        let mut idle = healthy.clone();
        idle.state = "disconnected".into();
        idle.core = false;
        assert!(evaluate_upgrade_contract(&idle, true, false, None, None).is_ok());
    }

    #[test]
    fn classifies_updater_proxy_routing() {
        use sentinel_core::DaemonStatus;
        use sentinel_core::ipc::unix_now;

        let now = unix_now();
        let daemon = |at: i64, paused: bool, bypass: Option<i64>| DaemonStatus {
            at,
            version: "0.4.2".into(),
            backend: "wfp".into(),
            active_interface: None,
            fallback_active: true,
            native_guard: Some(true),
            bypass_until: bypass,
            bypass_reason: None,
            paused_direct: paused,
            coexistence_active: false,
            coexistence_rules: 0,
            last_error: None,
        };
        let fresh_direct = daemon(now, true, None);
        let fresh_bypass = daemon(now, false, Some(now + 300));
        let stale_guard = daemon(now - 3600, false, None);
        assert_eq!(
            classify_egress_routing(None, false, true, false, false),
            EgressRouting::ViaProxy
        );
        assert_eq!(
            classify_egress_routing(None, true, false, true, true),
            EgressRouting::BlockedOrUnknown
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
            classify_egress_routing(Some(&stale_guard), true, false, true, false),
            EgressRouting::DirectAllowed
        );
        assert_eq!(
            classify_egress_routing(None, false, false, false, false),
            EgressRouting::BlockedOrUnknown
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn migrate_portable_config_dir_renames_atomically_and_keeps_backup_on_conflict_or_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let backup_dir = tmp.path().join("backup");
        let target_dir = tmp.path().join("target");

        // (a) absent old config: migration is a no-op success, backup may be dropped.
        std::fs::create_dir_all(&target_dir).unwrap();
        assert!(migrate_portable_config_dir(&backup_dir, &target_dir));

        // (b) real directory: renamed atomically into the target tree, files intact.
        let old_cfg = backup_dir.join("config");
        let new_cfg = target_dir.join("config");
        let nested = old_cfg.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(old_cfg.join("top.conf"), b"top\n").unwrap();
        std::fs::write(nested.join("deep.conf"), b"deep\n").unwrap();
        assert!(migrate_portable_config_dir(&backup_dir, &target_dir));
        assert_eq!(std::fs::read(new_cfg.join("top.conf")).unwrap(), b"top\n");
        assert_eq!(
            std::fs::read(new_cfg.join("nested").join("deep.conf")).unwrap(),
            b"deep\n"
        );
        assert!(!old_cfg.exists());

        // (c) both old and new config exist: conflict keeps the backup intact.
        let backup2 = tmp.path().join("backup2");
        let target2 = tmp.path().join("target2");
        let old_cfg2 = backup2.join("config");
        std::fs::create_dir_all(&old_cfg2).unwrap();
        std::fs::write(old_cfg2.join("keep.conf"), b"keep\n").unwrap();
        std::fs::create_dir_all(target2.join("config")).unwrap();
        assert!(!migrate_portable_config_dir(&backup2, &target2));
        assert!(old_cfg2.join("keep.conf").exists());

        // (d) symlinked old config: refused, symlink target untouched.
        #[cfg(unix)]
        {
            let backup3 = tmp.path().join("backup3");
            let target3 = tmp.path().join("target3");
            std::fs::create_dir_all(&backup3).unwrap();
            std::fs::create_dir_all(&target3).unwrap();
            let outside = tmp.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let link = backup3.join("config");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(!migrate_portable_config_dir(&backup3, &target3));
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(outside.is_dir());
            assert!(!target3.join("config").exists());
        }
    }
}
