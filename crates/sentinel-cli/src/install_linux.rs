#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(target_os = "linux")]
use crate::daemon_ipc::{invoke_elevated_self, is_root, send_control_request};
#[cfg(target_os = "linux")]
use anyhow::{Context, Result, bail};
#[cfg(target_os = "linux")]
use sentinel_api::ThroneClient;
#[cfg(target_os = "linux")]
use sentinel_core::config::{default_config_path, is_safe_username};
#[cfg(target_os = "linux")]
use sentinel_core::{ControlRequest, SentinelConfig};
#[cfg(target_os = "linux")]
use sentinel_fw::{FirewallBackend, linux_nft::LinuxNftBackend};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

pub const LINUX_LIB_DIR: &str = "/usr/local/lib/throne-sentinel";
pub const LINUX_BIN_DIR: &str = "/usr/local/lib/throne-sentinel/bin";
pub const LINUX_ETC_DIR: &str = "/etc/throne-sentinel";
pub const LINUX_LOG_DIR: &str = "/var/log/throne-sentinel";
pub const LINUX_DAEMON_UNIT: &str = "/etc/systemd/system/throne-sentineld.service";
pub const LINUX_HEADLESS_UNIT: &str = "/etc/systemd/system/throne-headless.service";
pub const LINUX_POLKIT_POLICY: &str =
    "/usr/share/polkit-1/actions/io.github.websanya.throne-sentinel.policy";

/// Renders a hardened systemd unit file for `throne-sentineld`.
pub fn render_daemon_unit(daemon_bin: &str, config_path: &str) -> String {
    format!(
        r#"[Unit]
Description=Throne Sentinel Fail-Closed Fallback Firewall Guard
Documentation=https://github.com/websanya/throne-sentinel
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=simple
ExecStart={daemon_bin} --config {config_path}
Restart=always
RestartSec=2
UMask=0022
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
LogsDirectory=throne-sentinel
ReadWritePaths=/run /var/run -/var/log/throne-sentinel
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Renders a systemd unit file for `Throne --headless` running as the desktop user with
/// minimal network capabilities so `~/.config/Throne` file ownership stays intact across GUI/headless switches.
pub fn render_headless_unit(
    user: &str,
    throne_bin: &str,
    data_dir: &str,
    api_addr: &str,
) -> String {
    format!(
        r#"[Unit]
Description=Throne Headless Proxy Core Daemon
Documentation=https://github.com/websanya/throne-sentinel
After=throne-sentineld.service network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
Environment=HOME=/home/{user}
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
ExecStart={throne_bin} --headless --data-dir {data_dir} --api-listen {api_addr} --restart-mode exit
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Renders a Polkit action policy XML allowing desktop users to elevate `throne-sentinel` via `pkexec`.
pub fn render_polkit_policy(cli_bin: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Throne Sentinel</vendor>
  <vendor_url>https://github.com/websanya/throne-sentinel</vendor_url>
  <action id="io.github.websanya.throne-sentinel.control">
    <description>Manage Throne Sentinel fail-closed firewall guard</description>
    <message>Authentication is required to change Throne Sentinel firewall or service state</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{cli_bin}</annotate>
  </action>
</policyconfig>
"#
    )
}

/// Resolves the Throne binary path inside a Linux installation directory or direct executable path.
/// Handles both `/opt/Throne` (upstream default) and `/opt/throne` cleanly on case-sensitive filesystems.
pub fn resolve_linux_throne_bin(app_path: &str) -> String {
    let p = std::path::Path::new(app_path);
    if p.is_file() {
        return app_path.to_string();
    }
    let nested = p.join("Throne");
    if nested.is_file() {
        return nested.to_string_lossy().to_string();
    }
    let trimmed = app_path.trim_end_matches('/');
    if trimmed == "/opt/Throne" && std::path::Path::new("/opt/throne/Throne").is_file() {
        return "/opt/throne/Throne".to_string();
    }
    if trimmed == "/opt/throne" && std::path::Path::new("/opt/Throne/Throne").is_file() {
        return "/opt/Throne/Throne".to_string();
    }
    format!("{trimmed}/Throne")
}

#[cfg(target_os = "linux")]
fn find_systemctl() -> &'static str {
    for p in ["/usr/bin/systemctl", "/bin/systemctl"] {
        if Path::new(p).is_file() {
            return p;
        }
    }
    "systemctl"
}

#[cfg(target_os = "linux")]
fn run_systemctl(args: &[&str]) -> Result<()> {
    let bin = find_systemctl();
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("run {bin} {:?}", args))?;
    if !out.status.success() {
        bail!(
            "systemctl {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn wait_for_throne_exit(max_secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(max_secs);
    while Instant::now() < deadline {
        let throne_up = Command::new("pgrep")
            .args(["-x", "Throne"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let core_up = Command::new("pgrep")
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

#[cfg(target_os = "linux")]
fn ensure_throne_resumed(
    cfg: &SentinelConfig,
    prev_profile_id: Option<i64>,
    want_tun: bool,
    want_ks: bool,
) {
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
}

#[cfg(target_os = "linux")]
fn write_root_file(path: &Path, content: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("install {}", path.display()))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux_binaries() -> Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    // Packaged .deb/.rpm installs already place binaries in /usr/bin
    let sys_daemon = PathBuf::from("/usr/bin/throne-sentineld");
    let sys_cli = PathBuf::from("/usr/bin/throne-sentinel");
    if sys_daemon.is_file() && sys_cli.is_file() {
        return Ok((sys_daemon, sys_cli));
    }

    // nosemgrep: rust.lang.security.current-exe.current-exe
    let cur_exe = std::env::current_exe().context("resolve current throne-sentinel path")?;
    let real_exe = std::fs::canonicalize(&cur_exe).unwrap_or(cur_exe);
    let src_dir = real_exe
        .parent()
        .context("resolve current executable directory")?;

    let src_daemon = src_dir.join("throne-sentineld");
    if !src_daemon.is_file() {
        bail!(
            "throne-sentineld binary not found next to {} (build workspace or install package first)",
            real_exe.display()
        );
    }

    let bin_dir = PathBuf::from(LINUX_BIN_DIR);
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755))?;

    let dst_cli = bin_dir.join("throne-sentinel");
    let dst_daemon = bin_dir.join("throne-sentineld");

    if real_exe != dst_cli {
        std::fs::copy(&real_exe, &dst_cli)
            .with_context(|| format!("install {}", dst_cli.display()))?;
        std::fs::set_permissions(&dst_cli, std::fs::Permissions::from_mode(0o755))?;
    }
    if src_daemon != dst_daemon {
        std::fs::copy(&src_daemon, &dst_daemon)
            .with_context(|| format!("install {}", dst_daemon.display()))?;
        std::fs::set_permissions(&dst_daemon, std::fs::Permissions::from_mode(0o755))?;
    }

    let src_tray = src_dir.join("throne-sentinel-tray");
    let dst_tray = bin_dir.join("throne-sentinel-tray");
    if src_tray.is_file() && src_tray != dst_tray {
        let _ = std::fs::copy(&src_tray, &dst_tray);
        let _ = std::fs::set_permissions(&dst_tray, std::fs::Permissions::from_mode(0o755));
    }

    // Convenience symlinks in /usr/local/bin if not already occupied by another installation
    let usr_local_link = Path::new("/usr/local/bin/throne-sentinel");
    if !usr_local_link.exists() {
        let _ = std::os::unix::fs::symlink(&dst_cli, usr_local_link);
    }
    if dst_tray.is_file() {
        let usr_local_tray = Path::new("/usr/local/bin/throne-sentinel-tray");
        if !usr_local_tray.exists() {
            let _ = std::os::unix::fs::symlink(&dst_tray, usr_local_tray);
        }
        let desktop_dir = Path::new("/usr/local/share/applications");
        if std::fs::create_dir_all(desktop_dir).is_ok() {
            let desktop = format!(
                "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Throne Sentinel\nGenericName=VPN Guard Tray\nComment=Fail-closed guard controller and diagnostics for Throne\nIcon=network-vpn\nExec={}\nTerminal=false\nCategories=Network;Security;Utility;\nStartupNotify=false\n",
                dst_tray.display()
            );
            let _ = write_root_file(
                &desktop_dir.join("throne-sentinel.desktop"),
                &desktop,
                0o644,
            );
        }
    }

    Ok((dst_daemon, dst_cli))
}

#[cfg(target_os = "linux")]
pub fn run_install(cfg: &SentinelConfig, with_headless: bool, yes: bool) -> Result<()> {
    if !is_root() {
        bail!("install must be run as root (`sudo throne-sentinel install`)");
    }
    if !is_safe_username(&cfg.sentinel.user) {
        bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
    }

    // Verify nftables tooling is available before touching systemd
    let nft_ok = Command::new(if Path::new("/usr/sbin/nft").is_file() {
        "/usr/sbin/nft"
    } else {
        "nft"
    })
    .arg("--version")
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false);
    if !nft_ok {
        bail!("nftables (`nft`) not found; install `nftables` package first");
    }

    let (daemon_bin, cli_bin) = install_linux_binaries()?;

    std::fs::create_dir_all(LINUX_ETC_DIR)?;
    std::fs::create_dir_all(LINUX_LOG_DIR)?;

    let cfg_path = default_config_path();
    if !cfg_path.exists() {
        let toml_text = toml::to_string_pretty(cfg).context("serialize default config")?;
        write_root_file(&cfg_path, &toml_text, 0o644)?;
        println!("Created default config at {}", cfg_path.display());
    } else if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
        if raw.contains("/Applications/Throne.app") {
            eprintln!(
                "[install] warning: {} contains macOS path /Applications/Throne.app; update throne.app_path to /opt/Throne",
                cfg_path.display()
            );
        }
        if raw.contains("user = \"\"") && cfg.sentinel.user != "root" {
            eprintln!(
                "[install] warning: {} has empty sentinel.user; set user = \"{}\" so root throne-sentineld can find your Throne api.key",
                cfg_path.display(),
                cfg.sentinel.user
            );
        }
    }

    if !yes {
        println!(
            "Installing systemd unit {} and polkit policy {}...",
            LINUX_DAEMON_UNIT, LINUX_POLKIT_POLICY
        );
    }

    let daemon_unit =
        render_daemon_unit(&daemon_bin.to_string_lossy(), &cfg_path.to_string_lossy());
    write_root_file(Path::new(LINUX_DAEMON_UNIT), &daemon_unit, 0o644)?;

    let polkit_xml = render_polkit_policy(&cli_bin.to_string_lossy());
    if Path::new("/usr/share/polkit-1/actions").is_dir() {
        write_root_file(Path::new(LINUX_POLKIT_POLICY), &polkit_xml, 0o644)?;
    }

    if with_headless {
        let throne_bin = resolve_linux_throne_bin(&cfg.throne.app_path);
        if !Path::new(&throne_bin).is_file() {
            bail!(
                "Throne binary not found at {throne_bin} (set throne.app_path in {} or omit --with-headless)",
                cfg_path.display()
            );
        }
        let data_dir = format!("/home/{}/.config/Throne", cfg.sentinel.user);
        let headless_unit = render_headless_unit(
            &cfg.sentinel.user,
            &throne_bin,
            &data_dir,
            &cfg.throne.api_addr,
        );
        write_root_file(Path::new(LINUX_HEADLESS_UNIT), &headless_unit, 0o644)?;
    }

    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", "--now", "throne-sentineld.service"])?;

    let sock_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < sock_deadline {
        if Path::new(&cfg.sentinel.control_socket).exists() {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

    if with_headless {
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
        wait_for_throne_exit(12);

        if let Err(e) = run_systemctl(&["enable", "--now", "throne-headless.service"]) {
            let _ = std::fs::remove_file(LINUX_HEADLESS_UNIT);
            let _ = run_systemctl(&["daemon-reload"]);
            return Err(e);
        }

        let deadline = Instant::now() + Duration::from_secs(25);
        let mut ready = false;
        while Instant::now() < deadline {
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
        if ready {
            if prev_profile_id.is_some() {
                ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
            }
        } else {
            eprintln!(
                "ERROR: throne-headless.service did not report ready within 25s; rolling back sentinel daemons so you are not locked out!"
            );
            let _ = run_rollback(cfg);
            bail!(
                "throne-headless.service failed readiness check; rolled back cleanly (inspect `journalctl -u throne-headless`)"
            );
        }
    }

    println!("Linux systemd installation complete. Running verification...");
    crate::install_macos::run_verify(cfg)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_rollback(cfg: &SentinelConfig) -> Result<()> {
    if !is_root() {
        bail!("rollback must be run as root (`sudo throne-sentinel rollback`)");
    }
    println!(
        "Stopping throne-sentinel systemd units, removing unit files, and deleting table inet throne_sentinel..."
    );
    let _ = run_systemctl(&["disable", "--now", "throne-headless.service"]);
    let _ = run_systemctl(&["disable", "--now", "throne-sentineld.service"]);
    let _ = std::fs::remove_file(LINUX_HEADLESS_UNIT);
    let _ = std::fs::remove_file(LINUX_DAEMON_UNIT);
    let _ = run_systemctl(&["daemon-reload"]);

    let mut fw = LinuxNftBackend::new();
    let _ = fw.flush_all();
    let _ = fw.flush_native_guards();

    let _ = std::fs::remove_file(&cfg.sentinel.status_file);
    let _ = std::fs::remove_file(&cfg.sentinel.control_socket);
    println!(
        "Rollback complete. systemd units removed and table inet throne_sentinel deleted (foreign nftables tables untouched)."
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_unlock_direct(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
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
        let out = invoke_elevated_self(&args, gui_auth)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }

    if Path::new(&cfg.sentinel.control_socket).exists() {
        let _ = send_control_request(&cfg.sentinel.control_socket, &ControlRequest::PauseDirect);
    }
    if let Ok(client) = ThroneClient::from_config(cfg) {
        let _ = client.set_kill_switch(false);
        let _ = client.set_tun(false);
    }

    let mut fw = LinuxNftBackend::new();
    let _ = fw.flush_all();
    let _ = fw.flush_native_guards();

    println!(
        "Unlocked to DIRECT internet (Throne kill_switch/TUN disarmed, table inet throne_sentinel removed)."
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn launch_gui_throne_linux(cfg: &SentinelConfig) -> Result<()> {
    let throne_bin = resolve_linux_throne_bin(&cfg.throne.app_path);
    if !Path::new(&throne_bin).is_file() {
        bail!("Throne GUI binary not found at {throne_bin}");
    }
    let user = &cfg.sentinel.user;
    if !is_safe_username(user) {
        bail!("invalid sentinel.user '{user}'");
    }

    let uid_out = Command::new("id").args(["-u", user]).output()?;
    if !uid_out.status.success() {
        bail!("user '{user}' not found");
    }
    let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();

    // Launch inside the user's systemd session when available so DISPLAY/WAYLAND_DISPLAY propagate cleanly
    let started_via_systemd = Command::new("systemd-run")
        .args([
            "--machine",
            &format!("{user}@.host"),
            "--user",
            "--no-block",
            &throne_bin,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !started_via_systemd {
        let runuser = if Path::new("/usr/sbin/runuser").is_file() {
            "/usr/sbin/runuser"
        } else {
            "runuser"
        };
        let xdg_runtime = format!("/run/user/{uid}");
        let mut cmd = Command::new(runuser);
        cmd.args(["-u", user, "--", &throne_bin])
            .env("XDG_RUNTIME_DIR", &xdg_runtime)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={xdg_runtime}/bus"),
            );
        if let Ok(disp) = std::env::var("DISPLAY") {
            cmd.env("DISPLAY", disp);
        } else {
            cmd.env("DISPLAY", ":0");
        }
        if let Ok(wd) = std::env::var("WAYLAND_DISPLAY") {
            cmd.env("WAYLAND_DISPLAY", wd);
        } else if Path::new(&format!("{xdg_runtime}/wayland-0")).exists() {
            cmd.env("WAYLAND_DISPLAY", "wayland-0");
        }
        if let Ok(xauth) = std::env::var("XAUTHORITY") {
            cmd.env("XAUTHORITY", xauth);
        }
        cmd.spawn()
            .with_context(|| format!("launch {throne_bin} as user {user}"))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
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
        let out = invoke_elevated_self(&args, gui_auth)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }

    if target == "gui" {
        println!(
            "Switching Throne from headless systemd unit -> desktop GUI (nftables fallback stays armed)..."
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
        let _ = run_systemctl(&["disable", "--now", "throne-headless.service"]);
        wait_for_throne_exit(15);

        launch_gui_throne_linux(cfg)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut gui_ready = false;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(1));
            if let Ok(client) = ThroneClient::from_config(cfg) {
                if let Ok(s) = client.status() {
                    if !s.capabilities.headless && s.core {
                        gui_ready = true;
                        break;
                    }
                }
            }
        }
        if gui_ready {
            if prev_profile_id.is_some() {
                ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
            }
            println!(
                "Switched to Throne GUI. throne-headless.service disabled until you switch back."
            );
        } else {
            eprintln!(
                "WARNING: throne-headless.service was stopped, but desktop Throne GUI API did not respond within 20s (launch Throne manually from your desktop session)."
            );
        }
    } else {
        if !Path::new(LINUX_HEADLESS_UNIT).exists() {
            bail!(
                "{} not installed yet (run `sudo throne-sentinel install --with-headless` first)",
                LINUX_HEADLESS_UNIT
            );
        }
        println!(
            "Switching Throne from desktop GUI -> throne-headless.service (nftables fallback stays armed)..."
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
        wait_for_throne_exit(15);

        run_systemctl(&["enable", "--now", "throne-headless.service"])?;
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
            println!("Switched to Throne Headless (throne-headless.service active).");
        } else {
            println!(
                "Started throne-headless.service (still warming up; check `throne-sentinel status`)."
            );
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_stop_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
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
        let out = invoke_elevated_self(&args, gui_auth)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }

    if let Ok(client) = ThroneClient::from_config(cfg) {
        let _ = client.set_kill_switch(false);
        let _ = client.set_tun(false);
        let _ = client.shutdown();
    }

    let _ = run_systemctl(&["disable", "--now", "throne-headless.service"]);
    let _ = run_systemctl(&["disable", "--now", "throne-sentineld.service"]);
    wait_for_throne_exit(12);

    let mut fw = LinuxNftBackend::new();
    let _ = fw.flush_all();
    let _ = fw.flush_native_guards();

    let _ = std::fs::remove_file(&cfg.sentinel.status_file);
    let _ = std::fs::remove_file(&cfg.sentinel.control_socket);
    println!(
        "Stopped & disabled systemd services; table inet throne_sentinel removed (0 background daemons, pure DIRECT)."
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_start_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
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
        let out = invoke_elevated_self(&args, gui_auth)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }

    if !Path::new(LINUX_DAEMON_UNIT).exists()
        && !Path::new("/lib/systemd/system/throne-sentineld.service").exists()
        && !Path::new("/usr/lib/systemd/system/throne-sentineld.service").exists()
    {
        bail!(
            "throne-sentineld.service is not installed yet (run `sudo throne-sentinel install` first)"
        );
    }

    run_systemctl(&["enable", "--now", "throne-sentineld.service"])?;

    let sock_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < sock_deadline {
        if Path::new(&cfg.sentinel.control_socket).exists() {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

    if Path::new(LINUX_HEADLESS_UNIT).exists() {
        if let Ok(client) = ThroneClient::from_config(cfg) {
            let _ = client.shutdown();
        }
        wait_for_throne_exit(12);
        run_systemctl(&["enable", "--now", "throne-headless.service"])?;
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

    println!("Started throne-sentineld.service (fail-closed nftables guard armed).");
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_uninstall(
    cfg: &SentinelConfig,
    purge_config: bool,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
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
        let out = invoke_elevated_self(&args, gui_auth)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(());
    }

    if let Ok(client) = ThroneClient::from_config(cfg) {
        let _ = client.set_kill_switch(false);
        let _ = client.set_tun(false);
        let _ = client.shutdown();
    }

    run_rollback(cfg)?;
    wait_for_throne_exit(10);

    let is_system_packaged = Path::new("/usr/bin/throne-sentinel").is_file();
    if !is_system_packaged {
        let _ = std::fs::remove_file(LINUX_POLKIT_POLICY);
        let _ = std::fs::remove_dir_all(LINUX_LIB_DIR);
        let _ = std::fs::remove_file("/usr/local/share/applications/throne-sentinel.desktop");
        for link in [
            "/usr/local/bin/throne-sentinel",
            "/usr/local/bin/throne-sentinel-tray",
        ] {
            let p = Path::new(link);
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    if let Ok(target) = std::fs::read_link(p) {
                        if target.to_string_lossy().contains("throne-sentinel") {
                            let _ = std::fs::remove_file(p);
                        }
                    }
                }
            }
        }
    }

    if is_system_packaged {
        println!(
            "Stopped daemons and removed table inet throne_sentinel. Remove the system package with `sudo apt remove throne-sentinel` (or `sudo apt purge throne-sentinel`)."
        );
    } else if purge_config {
        let _ = std::fs::remove_dir_all(LINUX_ETC_DIR);
        let _ = std::fs::remove_dir_all(LINUX_LOG_DIR);
        println!(
            "Uninstall complete (config and logs purged). systemd units, polkit policy, and table inet throne_sentinel removed."
        );
    } else {
        println!(
            "Uninstall complete (config preserved at {}). systemd units, polkit policy, and table inet throne_sentinel removed.",
            default_config_path().display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_daemon_systemd_unit() {
        let unit = render_daemon_unit(
            "/usr/bin/throne-sentineld",
            "/etc/throne-sentinel/config.toml",
        );
        assert!(unit.contains("Before=network-pre.target"));
        assert!(unit.contains(
            "ExecStart=/usr/bin/throne-sentineld --config /etc/throne-sentinel/config.toml"
        ));
        assert!(unit.contains("LogsDirectory=throne-sentinel"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ProtectHome=read-only"));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("CAP_NET_ADMIN"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn renders_headless_systemd_unit() {
        let unit = render_headless_unit(
            "alice",
            "/opt/throne/Throne",
            "/home/alice/.config/Throne",
            "127.0.0.1:9095",
        );
        assert!(unit.contains("After=throne-sentineld.service network-online.target"));
        assert!(unit.contains("User=alice"));
        assert!(unit.contains("Environment=HOME=/home/alice"));
        assert!(unit.contains("AmbientCapabilities=CAP_NET_ADMIN"));
        assert!(unit.contains(
            "ExecStart=/opt/throne/Throne --headless --data-dir /home/alice/.config/Throne --api-listen 127.0.0.1:9095 --restart-mode exit"
        ));
    }

    #[test]
    fn renders_valid_polkit_policy_xml() {
        let xml = render_polkit_policy("/usr/bin/throne-sentinel");
        assert!(xml.contains("io.github.websanya.throne-sentinel.control"));
        assert!(
            xml.contains(
                "org.freedesktop.policykit.exec.path\">/usr/bin/throne-sentinel</annotate>"
            )
        );
        assert!(xml.contains("<allow_active>auth_admin_keep</allow_active>"));
        assert!(xml.contains("<allow_any>auth_admin</allow_any>"));
    }

    #[test]
    fn resolves_linux_throne_binary_path() {
        assert_eq!(
            resolve_linux_throne_bin("/opt/Throne"),
            "/opt/Throne/Throne"
        );
        assert_eq!(
            resolve_linux_throne_bin("/opt/Throne/"),
            "/opt/Throne/Throne"
        );
    }
}
