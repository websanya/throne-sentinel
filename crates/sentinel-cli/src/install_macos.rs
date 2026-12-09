#![cfg_attr(target_os = "linux", allow(dead_code))]

#[cfg(target_os = "macos")]
use crate::daemon_ipc::is_root;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{Result, bail};
use sentinel_api::{ThroneClient, effective_proxy_addr, probe_egress_for_config};
#[cfg(target_os = "macos")]
use sentinel_core::config::{default_config_path, is_safe_username};
use sentinel_core::{DaemonStatus, SentinelConfig};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::thread;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
const SUPPORT_DIR: &str = "/Library/Application Support/Throne Sentinel";
#[cfg(target_os = "macos")]
const LOG_DIR: &str = "/var/log/throne-sentinel";
#[cfg(target_os = "macos")]
const HEADLESS_LOG: &str = "/var/log/throne-sentinel/throne-headless.log";
#[cfg(target_os = "macos")]
const HEADLESS_ERR_LOG: &str = "/var/log/throne-sentinel/throne-headless.err.log";
#[cfg(target_os = "macos")]
const DAEMON_PLIST: &str = "/Library/LaunchDaemons/local.throne-sentinel.daemon.plist";
#[cfg(target_os = "macos")]
const HEADLESS_PLIST: &str = "/Library/LaunchDaemons/local.throne.headless.plist";
#[cfg(target_os = "macos")]
const PF_REF_FILE: &str = "/var/run/throne-sentinel.pfref";

#[cfg(target_os = "macos")]
fn wait_for_throne_exit(max_secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(max_secs);
    while Instant::now() < deadline {
        let throne_up = Command::new("/usr/bin/pgrep")
            .args(["-x", "Throne"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let core_up = Command::new("/usr/bin/pgrep")
            .args(["-x", "ThroneCore"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !throne_up && !core_up {
            return;
        }
        thread::sleep(Duration::from_millis(400));
    }
}

#[cfg(target_os = "macos")]
fn lookup_uid(user: &str) -> Result<String> {
    if !is_safe_username(user) {
        bail!("invalid macOS username '{user}'");
    }
    let out = Command::new("/usr/bin/id")
        .args(["-u", user])
        .output()
        .context("resolve macOS user uid")?;
    if !out.status.success() {
        bail!("user '{user}' does not exist");
    }
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        bail!("unexpected uid output for user '{user}'");
    }
    Ok(uid)
}

#[cfg(target_os = "macos")]
fn launch_gui_app_for_user(user: &str, app_path: &str) -> Result<()> {
    let uid = lookup_uid(user)?;
    let st = Command::new("/bin/launchctl")
        .args(["asuser", &uid, "/usr/bin/open", "-a", app_path])
        .status()
        .context("launch desktop Throne.app via launchctl asuser")?;
    if !st.success() {
        bail!("failed to launch {app_path} via launchctl asuser {uid}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_throne_resumed(
    cfg: &SentinelConfig,
    prev_profile_id: Option<i64>,
    want_tun: bool,
    want_ks: bool,
) {
    // Give Throne's native bootStart up to 5s to auto-resume its remembered profile
    let resume_deadline = Instant::now() + Duration::from_secs(5);
    let mut is_running = false;
    while Instant::now() < resume_deadline {
        if let Ok(client) = ThroneClient::from_config(cfg) {
            if let Ok(st) = client.status() {
                if st.state == "running" {
                    is_running = true;
                    break;
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }

    if let Ok(client) = ThroneClient::from_config(cfg) {
        if want_ks {
            let _ = client.set_kill_switch(true);
        }
        if !is_running {
            if let Some(pid) = prev_profile_id {
                let _ = client.connect_profile(pid, false);
            } else {
                let _ = client.connect_last(false);
            }
        }
        if want_tun {
            let _ = client.set_tun(true);
        }
    }

    // Wait up to 15s for state=running, kill_switch=armed (if requested), and proxy egress OK
    let egress_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < egress_deadline {
        let st_opt = ThroneClient::from_config(cfg).and_then(|c| c.status()).ok();
        let throne_ok = st_opt
            .as_ref()
            .map(|s| s.state == "running" && (!want_ks || s.kill_switch == "armed"))
            .unwrap_or(false);
        if throne_ok && probe_egress_for_config(cfg, st_opt.as_ref()).ok {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(target_os = "macos")]
fn release_pf_reference() {
    if let Ok(content) = std::fs::read_to_string(PF_REF_FILE) {
        if let Some(token) = content.split_whitespace().next() {
            if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
                let _ = Command::new("/sbin/pfctl").args(["-X", token]).status();
            }
        }
    }
    let _ = std::fs::remove_file(PF_REF_FILE);
}

pub fn run_install(cfg: &SentinelConfig, with_headless: bool, yes: bool) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, with_headless, yes);
        bail!("automated service install for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            bail!(
                "install must be run as root (e.g. `sudo throne-sentinel install --with-headless`)"
            );
        }
        if !is_safe_username(&cfg.sentinel.user) {
            bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
        }

        // Already running as root during explicit `sudo throne-sentinel install`; canonicalize path
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let cur_exe = std::env::current_exe().context("resolve current executable")?;
        let real_exe = std::fs::canonicalize(&cur_exe).unwrap_or_else(|_| cur_exe.clone());
        let exe_dir = real_exe.parent().context("resolve executable directory")?;
        let candidate_paths = [
            exe_dir.join("throne-sentineld"),
            PathBuf::from(format!(
                "/Users/{}/Applications/ThroneSentinel.app/Contents/MacOS/throne-sentineld",
                cfg.sentinel.user
            )),
            PathBuf::from(SUPPORT_DIR).join("bin/throne-sentineld"),
        ];
        let sentineld_src = candidate_paths
            .into_iter()
            .find(|p| p.exists())
            .with_context(|| {
                format!(
                    "missing throne-sentineld next to {} (checked bundle & support dir)",
                    real_exe.display()
                )
            })?;

        let bin_dir = PathBuf::from(SUPPORT_DIR).join("bin");
        let log_dir = PathBuf::from(LOG_DIR);
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(&log_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755))?;
            std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o755))?;
        }

        let sentineld_dst = bin_dir.join("throne-sentineld");
        let cli_dst = bin_dir.join("throne-sentinel");
        if sentineld_src != sentineld_dst {
            std::fs::copy(&sentineld_src, &sentineld_dst)?;
        }
        if real_exe != cli_dst {
            std::fs::copy(&real_exe, &cli_dst)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sentineld_dst, std::fs::Permissions::from_mode(0o755))?;
            std::fs::set_permissions(&cli_dst, std::fs::Permissions::from_mode(0o755))?;
        }
        let _ = Command::new("/usr/sbin/chown")
            .arg("root:wheel")
            .arg(&sentineld_dst)
            .arg(&cli_dst)
            .status();

        let cfg_path = default_config_path();
        if !cfg_path.exists() {
            let rendered = toml::to_string_pretty(cfg)?;
            std::fs::write(&cfg_path, rendered)?;
            println!("Created config at {}", cfg_path.display());
        } else {
            println!("Using existing config at {}", cfg_path.display());
        }

        let daemon_plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.throne-sentinel.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>--config</string>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/throne-sentinel/daemon.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/throne-sentinel/daemon.err.log</string>
</dict>
</plist>
"#,
            sentineld_dst.display(),
            cfg_path.display()
        );
        std::fs::write(DAEMON_PLIST, daemon_plist)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(DAEMON_PLIST, std::fs::Permissions::from_mode(0o644))?;
        }
        let lint = Command::new("/usr/bin/plutil")
            .args(["-lint", DAEMON_PLIST])
            .status()
            .context("lint daemon plist")?;
        if !lint.success() {
            bail!("generated invalid plist at {DAEMON_PLIST}");
        }

        // Ensure Throne's native kill_switch is enabled BEFORE arming sentinel fallback PF,
        // because 001.throne-sentinel-fallback relies on Throne's 000.throne-guard.* pass-quick rules.
        if let Ok(client) = ThroneClient::from_config(cfg) {
            if let Ok(st) = client.status() {
                if st.kill_switch != "armed" && st.kill_switch != "arming" {
                    println!(
                        "Enabling Throne native kill_switch so 000.throne-guard.* pairs with fallback PF..."
                    );
                    let _ = client.set_kill_switch(true);
                    let ks_deadline = Instant::now() + Duration::from_secs(8);
                    while Instant::now() < ks_deadline {
                        thread::sleep(Duration::from_secs(1));
                        if let Ok(s2) = client.status() {
                            if s2.kill_switch == "armed" {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Start throne-sentineld BEFORE switching Throne so fallback PF stays armed
        let _ = Command::new("/bin/launchctl")
            .args(["enable", "system/local.throne-sentinel.daemon"])
            .status();
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/local.throne-sentinel.daemon"])
            .status();
        let st = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", DAEMON_PLIST])
            .status()
            .context("bootstrap local.throne-sentinel.daemon")?;
        if !st.success() {
            bail!("failed to bootstrap {DAEMON_PLIST}");
        }

        // Wait up to 8s for control socket and status file to appear
        let sock_deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < sock_deadline {
            if Path::new(&cfg.sentinel.control_socket).exists()
                && Path::new(&cfg.sentinel.status_file).exists()
            {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        if !Path::new(&cfg.sentinel.control_socket).exists() {
            bail!(
                "throne-sentineld did not create {} within 8s (check /var/log/throne-sentinel/daemon.err.log)",
                cfg.sentinel.control_socket
            );
        }

        if with_headless {
            // Prepare owned log files inside /var/log/throne-sentinel so the non-root UserName can write logs safely
            for log_path in [HEADLESS_LOG, HEADLESS_ERR_LOG] {
                if !Path::new(log_path).exists() {
                    let _ = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(log_path);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(log_path, std::fs::Permissions::from_mode(0o644));
                }
                let _ = Command::new("/usr/sbin/chown")
                    .arg(format!("{}:staff", cfg.sentinel.user))
                    .arg(log_path)
                    .status();
            }

            let data_dir = format!("/Users/{}/Library/Preferences/Throne", cfg.sentinel.user);
            let headless_plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.throne.headless</string>
    <key>UserName</key>
    <string>{}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}/Contents/MacOS/Throne</string>
        <string>--headless</string>
        <string>--data-dir</string>
        <string>{}</string>
        <string>--api-listen</string>
        <string>{}</string>
        <string>--restart-mode</string>
        <string>exit</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>/Users/{}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{}</string>
    <key>StandardErrorPath</key>
    <string>{}</string>
</dict>
</plist>
"#,
                cfg.sentinel.user,
                cfg.throne.app_path,
                data_dir,
                cfg.throne.api_addr,
                cfg.sentinel.user,
                HEADLESS_LOG,
                HEADLESS_ERR_LOG
            );
            std::fs::write(HEADLESS_PLIST, headless_plist)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(HEADLESS_PLIST, std::fs::Permissions::from_mode(0o644))?;
            }
            let lint_h = Command::new("/usr/bin/plutil")
                .args(["-lint", HEADLESS_PLIST])
                .status()
                .context("lint headless plist")?;
            if !lint_h.success() {
                bail!("generated invalid plist at {HEADLESS_PLIST}");
            }

            println!(
                "Switching Throne to --headless LaunchDaemon (PF fallback armed during handoff)..."
            );
            let mut prev_profile_id: Option<i64> = None;
            let mut prev_tun = true;
            if let Ok(client) = ThroneClient::from_config(cfg) {
                if let Ok(st) = client.status() {
                    if st.state == "running" {
                        prev_profile_id = st.profile.map(|p| p.id);
                    }
                    prev_tun = st.tun;
                }
                let _ = client.shutdown();
            }
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", "system/local.throne.headless"])
                .status();

            wait_for_throne_exit(15);

            let _ = Command::new("/bin/launchctl")
                .args(["enable", "system/local.throne.headless"])
                .status();
            let st_h = Command::new("/bin/launchctl")
                .args(["bootstrap", "system", HEADLESS_PLIST])
                .status()
                .context("bootstrap local.throne.headless")?;
            if !st_h.success() {
                bail!("failed to bootstrap {HEADLESS_PLIST}");
            }

            let start_deadline = Instant::now() + Duration::from_secs(25);
            let mut ready = false;
            while Instant::now() < start_deadline {
                thread::sleep(Duration::from_secs(2));
                if let Ok(client) = ThroneClient::from_config(cfg) {
                    if let Ok(st) = client.status() {
                        if st.capabilities.headless && st.core {
                            ready = true;
                            break;
                        }
                    }
                }
            }
            if !ready {
                eprintln!(
                    "ERROR: headless Throne did not report ready within 25s. Auto-rolling back sentinel daemons so you are NOT locked out!"
                );
                if let Ok(err_log) = std::fs::read_to_string(HEADLESS_ERR_LOG) {
                    eprintln!("--- {HEADLESS_ERR_LOG} ---\n{err_log}");
                }
                let _ = run_rollback(cfg);
                bail!("headless Throne failed readiness check; rolled back cleanly");
            }
            if prev_profile_id.is_some() {
                ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
            }
        }

        let _ = yes;
        println!("Installed & started throne-sentineld. Running verification...");
        run_verify(cfg)?;
        Ok(())
    }
}

pub fn run_verify(cfg: &SentinelConfig) -> Result<()> {
    let mut failures = 0usize;

    print!("[1/4] Throne API ({}): ", cfg.resolve_api_addr());
    let throne_status = ThroneClient::from_config(cfg).and_then(|c| c.status());
    match &throne_status {
        Ok(st) => {
            println!(
                "PASS (v{}, headless={}, state={}, core={}, kill_switch={})",
                st.version, st.capabilities.headless, st.state, st.core, st.kill_switch
            );
        }
        Err(e) => {
            println!("FAIL ({e})");
            failures += 1;
        }
    }

    print!("[2/4] Sentinel Guard status: ");
    match DaemonStatus::load(&cfg.sentinel.status_file) {
        Some(ds) => {
            let age = sentinel_core::ipc::unix_now().saturating_sub(ds.at);
            let wan_part = ds
                .active_interface
                .as_deref()
                .map(|i| format!(", wan={i}"))
                .unwrap_or_default();
            println!(
                "PASS (backend={}{wan_part}, fallback={}, native_guard={:?}, coexistence={}, age={}s)",
                ds.backend, ds.fallback_active, ds.native_guard, ds.coexistence_active, age
            );
        }
        None => {
            println!(
                "WARN (status file not found at {})",
                cfg.sentinel.status_file
            );
            failures += 1;
        }
    }

    let eff_proxy = effective_proxy_addr(cfg, throne_status.as_ref().ok());
    print!("[3/4] Egress via {eff_proxy}: ");
    let eg = probe_egress_for_config(cfg, throne_status.as_ref().ok());
    if eg.ok {
        println!(
            "PASS ({} / {} / {}ms)",
            eg.ip.unwrap_or_default(),
            eg.loc.unwrap_or_else(|| "-".into()),
            eg.latency_ms.unwrap_or(0)
        );
    } else if eg.offline {
        println!("SKIP (network offline)");
    } else {
        println!("FAIL ({})", eg.error.unwrap_or_else(|| "timeout".into()));
        failures += 1;
    }

    print!("[4/4] Control socket ({}): ", cfg.sentinel.control_socket);
    if Path::new(&cfg.sentinel.control_socket).exists() {
        println!("PASS (present)");
    } else {
        println!("WARN (not running yet; run `sudo throne-sentinel install`)");
    }

    if failures > 0 {
        bail!("verification finished with {failures} failure(s)");
    }
    println!("All critical checks passed.");
    Ok(())
}

pub fn run_rollback(cfg: &SentinelConfig) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cfg;
        bail!("rollback for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            bail!("rollback must be run as root (`sudo throne-sentinel rollback`)");
        }
        println!(
            "Unloading throne-sentinel daemons, removing LaunchDaemon plists, and flushing PF anchors..."
        );
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/local.throne-sentinel.daemon"])
            .status();
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/local.throne.headless"])
            .status();
        let _ = std::fs::remove_file(DAEMON_PLIST);
        let _ = std::fs::remove_file(HEADLESS_PLIST);
        for anchor in [
            "com.apple/001.throne-sentinel-fallback",
            "com.apple/000.throne-sentinel-coexistence",
        ] {
            let _ = Command::new("/sbin/pfctl")
                .args(["-a", anchor, "-F", "all"])
                .status();
        }
        if let Ok(out) = Command::new("/sbin/pfctl")
            .args(["-a", "com.apple", "-s", "Anchors"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let name = line.trim();
                if name.starts_with("com.apple/000.throne-guard.") {
                    let _ = Command::new("/sbin/pfctl")
                        .args(["-a", name, "-F", "all"])
                        .status();
                }
            }
        }
        release_pf_reference();
        let _ = std::fs::remove_file(&cfg.sentinel.status_file);
        let _ = std::fs::remove_file(&cfg.sentinel.control_socket);
        println!(
            "Rollback complete. LaunchDaemons removed & all PF anchors flushed (normal internet restored)."
        );
        Ok(())
    }
}

/// Emergency fail-safe escape hatch: works even if `throne-sentineld` is NOT installed or frozen.
/// Disarms Throne's kill_switch + TUN and flushes all fallback/guard PF anchors to restore DIRECT traffic.
pub fn run_unlock_direct(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, gui_auth, config_path);
        bail!("unlock-direct for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            let mut args = vec![
                "unlock-direct".to_string(),
                "--user".to_string(),
                cfg.sentinel.user.clone(),
            ];
            if let Some(c) = config_path {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let out = crate::daemon_ipc::invoke_elevated_self(&args, gui_auth)?;
            if !out.is_empty() {
                println!("{out}");
            }
            return Ok(());
        }

        // 1. If sentineld is running, put it into indefinite DIRECT mode so it won't re-arm PF unexpectedly
        if Path::new(&cfg.sentinel.control_socket).exists() {
            let _ = crate::daemon_ipc::send_control_request(
                &cfg.sentinel.control_socket,
                &sentinel_core::ControlRequest::PauseDirect,
            );
        }

        // 2. Disarm Throne native kill_switch + TUN via API (best effort)
        if let Ok(client) = ThroneClient::from_config(cfg) {
            let _ = client.set_kill_switch(false);
            let _ = client.set_tun(false);
        }

        // 3. Flush all sentinel & native Throne guard PF anchors directly as guaranteed safety net
        for anchor in [
            "com.apple/001.throne-sentinel-fallback",
            "com.apple/000.throne-sentinel-coexistence",
        ] {
            let _ = Command::new("/sbin/pfctl")
                .args(["-a", anchor, "-F", "all"])
                .status();
        }
        if let Ok(out) = Command::new("/sbin/pfctl")
            .args(["-a", "com.apple", "-s", "Anchors"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let name = line.trim();
                if name.starts_with("com.apple/000.throne-guard.") {
                    let _ = Command::new("/sbin/pfctl")
                        .args(["-a", name, "-F", "all"])
                        .status();
                }
            }
        }

        println!(
            "Unlocked to DIRECT internet (Throne kill_switch/TUN disarmed, PF anchors flushed)."
        );
        Ok(())
    }
}

/// Clean zero-leak switcher between `Throne --headless` (LaunchDaemon) and desktop `Throne.app` GUI.
/// Keeps `throne-sentineld` PF fallback armed during the handoff so no packets leak while `.lock` transfers.
pub fn run_switch_mode(
    cfg: &SentinelConfig,
    mode: &str,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    let target = mode.trim().to_lowercase();
    if target != "gui" && target != "headless" {
        bail!("mode must be 'gui' or 'headless'");
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, gui_auth, config_path);
        bail!("GUI <-> Headless mode switch for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            let mut args = vec![
                "mode".to_string(),
                target,
                "--user".to_string(),
                cfg.sentinel.user.clone(),
            ];
            if let Some(c) = config_path {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let out = crate::daemon_ipc::invoke_elevated_self(&args, gui_auth)?;
            if !out.is_empty() {
                println!("{out}");
            }
            return Ok(());
        }

        let wait_throne_exit = || wait_for_throne_exit(15);

        if target == "gui" {
            println!(
                "Switching Throne from headless daemon -> desktop GUI (PF fallback stays armed)..."
            );
            let mut prev_profile_id: Option<i64> = None;
            let mut prev_tun = true;
            // Disable across reboots so launchd won't respawn headless while living in GUI
            let _ = Command::new("/bin/launchctl")
                .args(["disable", "system/local.throne.headless"])
                .status();
            if let Ok(client) = ThroneClient::from_config(cfg) {
                if let Ok(st) = client.status() {
                    if st.state == "running" {
                        prev_profile_id = st.profile.map(|p| p.id);
                    }
                    prev_tun = st.tun;
                }
                let _ = client.shutdown();
            }
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", "system/local.throne.headless"])
                .status();
            wait_throne_exit();

            launch_gui_app_for_user(&cfg.sentinel.user, &cfg.throne.app_path)?;
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                thread::sleep(Duration::from_secs(1));
                if let Ok(client) = ThroneClient::from_config(cfg) {
                    if let Ok(s) = client.status() {
                        if !s.capabilities.headless && s.core {
                            break;
                        }
                    }
                }
            }
            if prev_profile_id.is_some() {
                ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
            }
            println!(
                "Switched to Throne GUI ({}). Headless daemon disabled until you switch back.",
                cfg.throne.app_path
            );
        } else {
            if !Path::new(HEADLESS_PLIST).exists() {
                bail!(
                    "{} not installed yet (run `sudo throne-sentinel install --with-headless` first)",
                    HEADLESS_PLIST
                );
            }
            println!(
                "Switching Throne from desktop GUI -> headless LaunchDaemon (PF fallback stays armed)..."
            );
            let mut prev_profile_id: Option<i64> = None;
            let mut prev_tun = true;
            if let Ok(client) = ThroneClient::from_config(cfg) {
                if let Ok(st) = client.status() {
                    if st.state == "running" {
                        prev_profile_id = st.profile.map(|p| p.id);
                    }
                    prev_tun = st.tun;
                }
                let _ = client.shutdown();
            }
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", "system/local.throne.headless"])
                .status();
            wait_throne_exit();

            let _ = Command::new("/bin/launchctl")
                .args(["enable", "system/local.throne.headless"])
                .status();
            let st = Command::new("/bin/launchctl")
                .args(["bootstrap", "system", HEADLESS_PLIST])
                .status()
                .context("bootstrap local.throne.headless")?;
            if !st.success() {
                bail!("failed to start {HEADLESS_PLIST}");
            }

            let deadline = Instant::now() + Duration::from_secs(20);
            let mut ok = false;
            while Instant::now() < deadline {
                thread::sleep(Duration::from_secs(2));
                if let Ok(client) = ThroneClient::from_config(cfg) {
                    if let Ok(s) = client.status() {
                        if s.capabilities.headless && s.core {
                            ok = true;
                            break;
                        }
                    }
                }
            }
            if ok {
                if prev_profile_id.is_some() {
                    ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
                }
                println!("Switched to Throne Headless (system/local.throne.headless active).");
            } else {
                println!(
                    "Started system/local.throne.headless (still warming up; check `throne-sentinel status`)."
                );
            }
        }
        Ok(())
    }
}

/// Cleanly unloads BOTH `local.throne-sentinel.daemon` and `local.throne.headless`, disables them
/// across reboots (keeping plists & config intact for `start`), and flushes all PF anchors -> 0 background daemons, pure DIRECT.
pub fn run_stop_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, gui_auth, config_path);
        bail!("stop for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            let mut args = vec![
                "stop".to_string(),
                "--user".to_string(),
                cfg.sentinel.user.clone(),
            ];
            if let Some(c) = config_path {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let out = crate::daemon_ipc::invoke_elevated_self(&args, gui_auth)?;
            if !out.is_empty() {
                println!("{out}");
            }
            return Ok(());
        }

        // 1. Disarm Throne cleanly so it tears down TUN + native guard gracefully
        if let Ok(client) = ThroneClient::from_config(cfg) {
            let _ = client.set_kill_switch(false);
            let _ = client.set_tun(false);
            let _ = client.shutdown();
        }

        // 2. Disable & bootout both LaunchDaemons (survives reboot in DIRECT; plists kept on disk for `start`)
        for svc in [
            "system/local.throne.headless",
            "system/local.throne-sentinel.daemon",
        ] {
            let _ = Command::new("/bin/launchctl")
                .args(["disable", svc])
                .status();
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", svc])
                .status();
        }
        wait_for_throne_exit(12);

        // 3. Flush all sentinel and native Throne guard PF anchors and release PF ref token
        for anchor in [
            "com.apple/001.throne-sentinel-fallback",
            "com.apple/000.throne-sentinel-coexistence",
        ] {
            let _ = Command::new("/sbin/pfctl")
                .args(["-a", anchor, "-F", "all"])
                .status();
        }
        if let Ok(out) = Command::new("/sbin/pfctl")
            .args(["-a", "com.apple", "-s", "Anchors"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let name = line.trim();
                if name.starts_with("com.apple/000.throne-guard.") {
                    let _ = Command::new("/sbin/pfctl")
                        .args(["-a", name, "-F", "all"])
                        .status();
                }
            }
        }
        release_pf_reference();

        let _ = std::fs::remove_file(&cfg.sentinel.status_file);
        let _ = std::fs::remove_file(&cfg.sentinel.control_socket);
        println!(
            "Stopped & unloaded all daemons; PF anchors flushed (0 background services, pure DIRECT)."
        );
        Ok(())
    }
}

/// Re-enables and starts installed `local.throne-sentinel.daemon` (and `local.throne.headless` if installed).
pub fn run_start_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, gui_auth, config_path);
        bail!("start for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            let mut args = vec![
                "start".to_string(),
                "--user".to_string(),
                cfg.sentinel.user.clone(),
            ];
            if let Some(c) = config_path {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let out = crate::daemon_ipc::invoke_elevated_self(&args, gui_auth)?;
            if !out.is_empty() {
                println!("{out}");
            }
            return Ok(());
        }

        if !Path::new(DAEMON_PLIST).exists() {
            bail!(
                "{} is not installed yet (run `sudo throne-sentinel install --with-headless` first)",
                DAEMON_PLIST
            );
        }

        // 1. Start throne-sentineld first so PF fallback is armed before Throne boots
        let _ = Command::new("/bin/launchctl")
            .args(["enable", "system/local.throne-sentinel.daemon"])
            .status();
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/local.throne-sentinel.daemon"])
            .status();
        let st = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", DAEMON_PLIST])
            .status()
            .context("bootstrap local.throne-sentinel.daemon")?;
        if !st.success() {
            bail!("failed to start {DAEMON_PLIST}");
        }

        let sock_deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < sock_deadline {
            if Path::new(&cfg.sentinel.control_socket).exists() {
                break;
            }
            thread::sleep(Duration::from_millis(400));
        }

        // 2. If local.throne.headless plist is installed, switch/start it cleanly
        if Path::new(HEADLESS_PLIST).exists() {
            if let Ok(client) = ThroneClient::from_config(cfg) {
                let _ = client.shutdown();
            }
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", "system/local.throne.headless"])
                .status();
            wait_for_throne_exit(12);
            let _ = Command::new("/bin/launchctl")
                .args(["enable", "system/local.throne.headless"])
                .status();
            let st_h = Command::new("/bin/launchctl")
                .args(["bootstrap", "system", HEADLESS_PLIST])
                .status()
                .context("bootstrap local.throne.headless")?;
            if !st_h.success() {
                bail!("failed to start {HEADLESS_PLIST}");
            }

            let deadline = Instant::now() + Duration::from_secs(20);
            let mut ready = false;
            while Instant::now() < deadline {
                thread::sleep(Duration::from_secs(2));
                if let Ok(client) = ThroneClient::from_config(cfg) {
                    if let Ok(s) = client.status() {
                        if s.capabilities.headless && s.core {
                            ready = true;
                            break;
                        }
                    }
                }
            }
            if ready {
                ensure_throne_resumed(cfg, None, true, true);
            }
        }

        println!("Started throne-sentineld and Throne headless (fail-closed guard armed).");
        Ok(())
    }
}

/// Complete clean uninstall on macOS: unloads LaunchDaemons & LaunchAgent, flushes PF anchors,
/// releases PF reference token, removes installed binaries & tray app bundle, and optionally purges config & logs.
pub fn run_uninstall(
    cfg: &SentinelConfig,
    purge_config: bool,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cfg, purge_config, gui_auth, config_path);
        bail!("uninstall for Linux/Windows is scheduled for v0.2/v0.3");
    }

    #[cfg(target_os = "macos")]
    {
        if !is_safe_username(&cfg.sentinel.user) {
            bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
        }

        if !is_root() {
            let mut args = vec![
                "uninstall".to_string(),
                "--user".to_string(),
                cfg.sentinel.user.clone(),
            ];
            if purge_config {
                args.push("--purge-config".to_string());
            }
            if let Some(c) = config_path {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let out = crate::daemon_ipc::invoke_elevated_self(&args, gui_auth)?;
            if !out.is_empty() {
                println!("{out}");
            }
            return Ok(());
        }

        // 1. Disarm Throne cleanly first if reachable
        if let Ok(client) = ThroneClient::from_config(cfg) {
            let _ = client.set_kill_switch(false);
            let _ = client.set_tun(false);
            let _ = client.shutdown();
        }

        // 2. Unload system daemons, remove LaunchDaemon plists, flush PF anchors, release PF ref
        run_rollback(cfg)?;
        wait_for_throne_exit(10);

        // 3. Unload and remove user LaunchAgent + tray app bundle + local CLI symlink
        let user_home = PathBuf::from(format!("/Users/{}", cfg.sentinel.user));
        let agent_plist = user_home.join("Library/LaunchAgents/local.throne-sentinel.tray.plist");
        if let Ok(uid) = lookup_uid(&cfg.sentinel.user) {
            let svc = format!("gui/{uid}/local.throne-sentinel.tray");
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &svc])
                .status();
        }
        let _ = std::fs::remove_file(&agent_plist);

        let app_bundle = user_home.join("Applications/ThroneSentinel.app");
        if app_bundle.exists() {
            let _ = std::fs::remove_dir_all(&app_bundle);
        }

        let local_cli_link = user_home.join(".local/bin/throne-sentinel");
        if let Ok(meta) = std::fs::symlink_metadata(&local_cli_link) {
            if meta.file_type().is_symlink() {
                if let Ok(target) = std::fs::read_link(&local_cli_link) {
                    let t = target.to_string_lossy();
                    if t.contains("ThroneSentinel.app") || t.contains("Throne Sentinel") {
                        let _ = std::fs::remove_file(&local_cli_link);
                    }
                }
            }
        }

        // 4. Remove installed system binaries and staging dir (and config/logs if --purge-config)
        let support = PathBuf::from(SUPPORT_DIR);
        let _ = std::fs::remove_dir_all(support.join("bin"));
        let _ = std::fs::remove_dir_all(support.join("tmp"));

        if purge_config {
            let _ = std::fs::remove_dir_all(&support);
            let _ = std::fs::remove_dir_all(LOG_DIR);
            let _ = std::fs::remove_dir_all(user_home.join("Library/Logs/ThroneSentinel"));
            println!(
                "Uninstall complete (config and logs purged). All daemons, LaunchAgent, and PF anchors removed; DIRECT internet restored."
            );
        } else {
            println!(
                "Uninstall complete (config preserved at {}). All daemons, LaunchAgent, and PF anchors removed; DIRECT internet restored.",
                default_config_path().display()
            );
        }
        Ok(())
    }
}
