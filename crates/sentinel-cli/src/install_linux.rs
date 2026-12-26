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

/// Rejects any directory that is not root-owned or is group/other-writable.
fn validate_root_owned_dir_mode(uid: u32, mode: u32) -> anyhow::Result<()> {
    if uid != 0 {
        anyhow::bail!("directory owned by uid {uid}, expected root (uid 0)");
    }
    if mode & 0o022 != 0 {
        anyhow::bail!("directory mode {:o} is group/other-writable", mode);
    }
    Ok(())
}

/// Rejects any file that is not root-owned or is group/other-writable.
fn validate_root_owned_file_mode(uid: u32, mode: u32) -> anyhow::Result<()> {
    if uid != 0 {
        anyhow::bail!("file owned by uid {uid}, expected root (uid 0)");
    }
    if mode & 0o022 != 0 {
        anyhow::bail!("file mode {:o} is group/other-writable", mode);
    }
    Ok(())
}

/// Rejects symlinks, non-regular files, and hardlinked files (nlink != 1).
fn validate_regular_single_link_file(
    is_file: bool,
    is_symlink: bool,
    nlink: u64,
) -> anyhow::Result<()> {
    if is_symlink {
        anyhow::bail!("path is a symlink");
    }
    if !is_file {
        anyhow::bail!("path is not a regular file");
    }
    if nlink != 1 {
        anyhow::bail!("path has {nlink} hard links, expected exactly 1");
    }
    Ok(())
}

/// Collects the first whitespace token of every `ldd` line containing "=> not found".
fn parse_ldd_missing_libs(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|line| line.contains("=> not found"))
        .filter_map(|line| line.split_whitespace().next())
        .map(|token| token.to_string())
        .collect()
}

/// Canonicalizes `dir_or_parent` and walks every ancestor up to `/`, asserting each is a
/// regular directory that is root-owned and not group/other-writable.
#[cfg(target_os = "linux")]
pub(crate) fn validate_linux_throne_parent_chain(dir_or_parent: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let canonical = std::fs::canonicalize(dir_or_parent)
        .with_context(|| format!("canonicalize {}", dir_or_parent.display()))?;
    let mut dir = Some(canonical.as_path());
    while let Some(d) = dir {
        let meta = std::fs::symlink_metadata(d)
            .with_context(|| format!("stat directory {}", d.display()))?;
        if !meta.is_dir() {
            bail!("{} is not a directory", d.display());
        }
        validate_root_owned_dir_mode(meta.uid(), meta.mode()).with_context(|| {
            format!(
                "directory {} is not root-owned or is group/other-writable; install Throne under a root-owned path such as /opt/Throne (0755 root:root)",
                d.display()
            )
        })?;
        dir = d.parent();
    }
    Ok(canonical)
}

/// Fail-closed escalation guard for `Throne` and sibling `ThroneCore`: both must be
/// regular single-link root-owned files inside a root-owned, non-group/other-writable
/// directory chain. Ownership and mode are re-verified on the open file descriptor
/// (lstat/fstat dev+ino must match) so a user-owned or writable file is never promoted
/// to setuid-root and a path swap between check and chmod cannot race.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_linux_throne_core_setuid(throne_bin: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !is_root() {
        bail!("ensure_linux_throne_core_setuid requires root");
    }
    let parent = throne_bin
        .parent()
        .context("Throne binary has no parent directory")?;
    let canonical_parent = validate_linux_throne_parent_chain(parent)?;
    let canon_throne = canonical_parent.join("Throne");
    let canon_core = canonical_parent.join("ThroneCore");

    if !canon_throne.exists() {
        bail!(
            "Throne not found at {} (set throne.app_path to a directory containing both Throne and ThroneCore)",
            canon_throne.display()
        );
    }
    if !canon_core.exists() {
        bail!(
            "ThroneCore not found next to {} (expected {}; reinstall Throne as root: sudo chown -R root:root /opt/Throne && sudo chmod -R go-w /opt/Throne, or set throne.app_path to a directory containing both)",
            throne_bin.display(),
            canon_core.display()
        );
    }

    for (path, target_mode) in [
        (canon_throne.as_path(), 0o755u32),
        (canon_core.as_path(), 0o4755u32),
    ] {
        let lstat =
            std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
        validate_regular_single_link_file(
            lstat.file_type().is_file(),
            lstat.file_type().is_symlink(),
            lstat.nlink(),
        )
        .with_context(|| format!("{} failed escalation guard", path.display()))?;

        // Fail closed: never chown/promote a user-owned or group/world-writable file to setuid-root.
        validate_root_owned_file_mode(lstat.uid(), lstat.mode()).with_context(|| {
            format!(
                "{} is not root-owned or is group/other-writable; reinstall Throne as root: sudo chown -R root:root /opt/Throne && sudo chmod -R go-w /opt/Throne",
                path.display()
            )
        })?;

        let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let fstat = f
            .metadata()
            .with_context(|| format!("fstat {}", path.display()))?;
        if (lstat.dev(), lstat.ino()) != (fstat.dev(), fstat.ino()) {
            bail!(
                "{} changed between lstat and open (TOCTOU swap); re-run the guard",
                path.display()
            );
        }
        if fstat.uid() != 0 || fstat.mode() & 0o022 != 0 || fstat.nlink() != 1 {
            bail!(
                "{} re-check failed after open: uid {}, mode {:o}, nlink {}",
                path.display(),
                fstat.uid(),
                fstat.mode(),
                fstat.nlink()
            );
        }
        f.set_permissions(std::fs::Permissions::from_mode(target_mode))
            .with_context(|| format!("chmod {target_mode:o} {}", path.display()))?;
    }

    Ok(canon_throne)
}

/// Preflight check for missing shared libraries on the Throne binary before touching systemd.
#[cfg(target_os = "linux")]
fn check_linux_throne_shared_libs(throne_bin: &Path) -> Result<()> {
    let ldd = if Path::new("/usr/bin/ldd").is_file() {
        "/usr/bin/ldd"
    } else {
        "ldd"
    };
    let out = match Command::new(ldd).arg(throne_bin).output() {
        Ok(o) if o.status.success() => o,
        _ => {
            eprintln!(
                "[install] warning: `ldd` unavailable or failed on {}; skipping shared-library preflight",
                throne_bin.display()
            );
            return Ok(());
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let missing = parse_ldd_missing_libs(&stdout);
    if missing.is_empty() {
        return Ok(());
    }
    let mut msg = format!(
        "Throne at {} is missing shared libraries: {}",
        throne_bin.display(),
        missing.join(", ")
    );
    if missing.iter().any(|lib| lib.contains("libOpenGL")) {
        msg.push_str(" (try: sudo apt install libopengl0)");
    }
    bail!("{msg}");
}

/// Returns true when a `/proc/<pid>/exe` link target names the `Throne` or `ThroneCore`
/// binary (ignoring a trailing " (deleted)" marker).
fn parse_proc_exe_matches_throne(raw_target: &str) -> bool {
    let cleaned = raw_target.strip_suffix(" (deleted)").unwrap_or(raw_target);
    std::path::Path::new(cleaned)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "Throne" || name == "ThroneCore")
}

#[cfg(target_os = "linux")]
fn find_throne_pids_linux() -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let matched = match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(target) => parse_proc_exe_matches_throne(&target.to_string_lossy()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .is_ok_and(|c| parse_proc_exe_matches_throne(c.trim_end()))
            }
            Err(_) => false,
        };
        if matched {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

#[cfg(target_os = "linux")]
fn throne_procs_alive() -> bool {
    !find_throne_pids_linux().is_empty()
}

/// Waits briefly for graceful exit, then escalates SIGTERM -> SIGKILL by explicit PID
/// (discovered via `/proc/<pid>/exe`) so kernel reaps `ThroneCore --guard` and releases
/// `flags owner` `table inet throne-guard-<pid>`. Returns true when no Throne process remains.
///
/// Falls back to `/proc/<pid>/comm` when `/proc/<pid>/exe` returns `PermissionDenied`
/// (e.g. non-root callers inspecting a setuid `ThroneCore` process).
#[cfg(target_os = "linux")]
pub(crate) fn terminate_throne_linux(max_secs: u64) -> bool {
    let start = Instant::now();
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else {
        "kill"
    };

    let graceful_deadline = Instant::now() + Duration::from_millis(2000);
    while Instant::now() < graceful_deadline {
        if find_throne_pids_linux().is_empty() {
            return true;
        }
        thread::sleep(Duration::from_millis(400));
    }
    if find_throne_pids_linux().is_empty() {
        return true;
    }

    let send_kill = |sig: &str| {
        let pids = find_throne_pids_linux();
        if pids.is_empty() {
            return;
        }
        let pid_args: Vec<String> = pids.iter().map(u32::to_string).collect();
        let mut args: Vec<&str> = Vec::with_capacity(pid_args.len() + 1);
        args.push(sig);
        args.extend(pid_args.iter().map(String::as_str));
        let _ = Command::new(kill_bin).args(&args).status();
    };
    send_kill("-TERM");

    let deadline = start + Duration::from_secs(max_secs);
    while Instant::now() < deadline {
        if find_throne_pids_linux().is_empty() {
            return true;
        }
        thread::sleep(Duration::from_millis(400));
    }

    send_kill("-KILL");
    let reap_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < reap_deadline {
        if find_throne_pids_linux().is_empty() {
            return true;
        }
        thread::sleep(Duration::from_millis(200));
    }

    let remaining = find_throne_pids_linux();
    if remaining.is_empty() {
        return true;
    }
    eprintln!(
        "[sentinel] warning: Throne processes still alive after SIGKILL (pids {remaining:?})"
    );
    false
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
fn ensure_throne_resumed(
    cfg: &SentinelConfig,
    prev_profile_id: Option<i64>,
    want_tun: bool,
    want_ks: bool,
) {
    let resume_deadline = Instant::now() + Duration::from_secs(5);
    let mut is_running = false;
    while Instant::now() < resume_deadline {
        if let Ok(client) = ThroneClient::from_config(cfg)
            && let Ok(st) = client.status()
            && st.state == "running"
        {
            is_running = true;
            break;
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
pub(crate) fn ensure_headless_unit_up_to_date(
    cfg: &SentinelConfig,
    canon_throne: &Path,
) -> Result<()> {
    if !Path::new(LINUX_HEADLESS_UNIT).exists() {
        return Ok(());
    }
    if !is_safe_username(&cfg.sentinel.user) {
        bail!("invalid sentinel.user '{}'", cfg.sentinel.user);
    }
    let desired = render_headless_unit(
        &cfg.sentinel.user,
        &canon_throne.to_string_lossy(),
        &format!("/home/{}/.config/Throne", cfg.sentinel.user),
        &cfg.throne.api_addr,
    );
    if std::fs::read_to_string(LINUX_HEADLESS_UNIT).ok().as_deref() != Some(desired.as_str()) {
        write_root_file(Path::new(LINUX_HEADLESS_UNIT), &desired, 0o644)?;
        run_systemctl(&["daemon-reload"])?;
    }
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
        let canon_throne = ensure_linux_throne_core_setuid(Path::new(&throne_bin))?;
        check_linux_throne_shared_libs(&canon_throne)?;
        let data_dir = format!("/home/{}/.config/Throne", cfg.sentinel.user);
        let headless_unit = render_headless_unit(
            &cfg.sentinel.user,
            &canon_throne.to_string_lossy(),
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
        terminate_throne_linux(12);

        if let Err(e) = run_systemctl(&["enable", "--now", "throne-headless.service"]) {
            disarm_after_headless_failure();
            let _ = std::fs::remove_file(LINUX_HEADLESS_UNIT);
            let _ = run_systemctl(&["daemon-reload"]);
            return Err(e.context(
                "throne-headless.service failed to start; disarmed sentineld so you are not locked out",
            ));
        }

        let deadline = Instant::now() + Duration::from_secs(25);
        let mut ready = false;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(2));
            if let Ok(client) = ThroneClient::from_config(cfg)
                && let Ok(st) = client.status()
                && st.capabilities.headless
                && st.core
            {
                ready = true;
                break;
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

/// Best-effort disarm so the user is not locked out when headless Throne cannot start.
#[cfg(target_os = "linux")]
fn disarm_after_headless_failure() {
    let _ = run_systemctl(&["disable", "--now", "throne-headless.service"]);
    let _ = terminate_throne_linux(8);
    let _ = run_systemctl(&["disable", "--now", "throne-sentineld.service"]);
    let mut fw = LinuxNftBackend::new();
    let _ = fw.flush_all();
    let _ = fw.flush_native_guards();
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
    let had_headless = Path::new(LINUX_HEADLESS_UNIT).exists()
        || LinuxNftBackend::detect_native_guard() == Some(true);
    let _ = std::fs::remove_file(LINUX_HEADLESS_UNIT);
    let _ = std::fs::remove_file(LINUX_DAEMON_UNIT);
    let _ = run_systemctl(&["daemon-reload"]);
    if had_headless {
        println!("Terminating Throne to release its native flags owner guard or headless unit...");
        let _ = terminate_throne_linux(10);
    }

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
        let ks_ok = client.set_kill_switch(false).is_ok();
        let tun_ok = client.set_tun(false).is_ok();
        if ks_ok || tun_ok {
            // Poll until ThroneCore removes `table inet sing-box` cleanly before flushing.
            let poll_deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < poll_deadline {
                if !LinuxNftBackend::has_sing_box_table()
                    && LinuxNftBackend::detect_native_guard() != Some(true)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    let mut fw = LinuxNftBackend::new();
    let _ = fw.flush_all();
    let _ = fw.flush_native_guards();

    if LinuxNftBackend::detect_native_guard() == Some(true)
        || (LinuxNftBackend::has_sing_box_table() && throne_procs_alive())
    {
        // Stop the headless unit first so Restart=on-failure cannot respawn Throne 3s later.
        let _ = run_systemctl(&["stop", "throne-headless.service"]);
        let _ = terminate_throne_linux(8);
        let _ = fw.flush_native_guards();
        if LinuxNftBackend::detect_native_guard() == Some(true)
            || (LinuxNftBackend::has_sing_box_table() && throne_procs_alive())
        {
            bail!(
                "failed to clear native Throne nftables state (a Throne process is still holding a flags owner or sing-box table)"
            );
        }
    }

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
            "-appdata",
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
        cmd.args(["-u", user, "--", &throne_bin, "-appdata"])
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
        let headless_was_active = Command::new(find_systemctl())
            .args(["is-active", "--quiet", "throne-headless.service"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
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
        terminate_throne_linux(15);
        let mut fw = LinuxNftBackend::new();
        let _ = fw.flush_native_guards();

        let throne_bin = resolve_linux_throne_bin(&cfg.throne.app_path);
        if let Err(e) = ensure_linux_throne_core_setuid(Path::new(&throne_bin)) {
            eprintln!("[mode] warning: ThroneCore setuid guard not applied: {e}");
        }

        if let Err(e) = launch_gui_throne_linux(cfg) {
            if headless_was_active {
                let _ = run_systemctl(&["enable", "--now", "throne-headless.service"]);
            }
            return Err(e);
        }
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut gui_ready = false;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(1));
            if let Ok(client) = ThroneClient::from_config(cfg)
                && let Ok(s) = client.status()
                && !s.capabilities.headless
            {
                gui_ready = true;
                break;
            }
        }
        if gui_ready {
            if prev_profile_id.is_some() {
                ensure_throne_resumed(cfg, prev_profile_id, prev_tun, true);
            }
            println!(
                "Switched to Throne GUI. throne-headless.service disabled until you switch back."
            );
        } else if throne_procs_alive() {
            println!(
                "Switched to Throne desktop GUI (local API is off in GUI settings; connect VPN in the Throne window; fail-closed guard remains armed)."
            );
        } else {
            if headless_was_active {
                let _ = run_systemctl(&["enable", "--now", "throne-headless.service"]);
            }
            bail!(
                "desktop Throne did not start and its API stayed silent for 12s; launch Throne from your desktop session or re-run `sudo throne-sentinel install --with-headless`"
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
        let canon_throne = ensure_linux_throne_core_setuid(Path::new(&resolve_linux_throne_bin(
            &cfg.throne.app_path,
        )))?;
        ensure_headless_unit_up_to_date(cfg, &canon_throne)?;
        if let Ok(client) = ThroneClient::from_config(cfg) {
            if let Ok(st) = client.status() {
                if st.state == "running" {
                    prev_profile_id = st.profile.map(|p| p.id);
                }
                prev_tun = st.tun;
            }
            let _ = client.shutdown();
        }
        terminate_throne_linux(15);
        let mut fw = LinuxNftBackend::new();
        let _ = fw.flush_native_guards();

        run_systemctl(&["enable", "--now", "throne-headless.service"])?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ok = false;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(2));
            if let Ok(client) = ThroneClient::from_config(cfg)
                && let Ok(s) = client.status()
                && s.capabilities.headless
                && s.core
            {
                ok = true;
                break;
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
    terminate_throne_linux(12);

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

    // Fail fast on a user-owned or broken headless install before arming the firewall.
    if Path::new(LINUX_HEADLESS_UNIT).exists() {
        let canon_throne = ensure_linux_throne_core_setuid(Path::new(&resolve_linux_throne_bin(
            &cfg.throne.app_path,
        )))?;
        ensure_headless_unit_up_to_date(cfg, &canon_throne)?;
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
        terminate_throne_linux(12);
        if let Err(e) = run_systemctl(&["enable", "--now", "throne-headless.service"]) {
            disarm_after_headless_failure();
            return Err(e.context(
                "throne-headless.service failed to start; disarmed sentineld so you are not locked out",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ready = false;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(2));
            if let Ok(client) = ThroneClient::from_config(cfg)
                && let Ok(s) = client.status()
                && s.capabilities.headless
                && s.core
            {
                ready = true;
                break;
            }
        }
        if ready {
            ensure_throne_resumed(cfg, None, true, true);
        } else {
            let headless_active = Command::new(find_systemctl())
                .args(["is-active", "--quiet", "throne-headless.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !headless_active {
                disarm_after_headless_failure();
                bail!(
                    "throne-headless.service never became ready and is no longer active; stopped throne-headless and throne-sentineld and flushed nftables so you are not locked out (inspect `journalctl -u throne-headless`)"
                );
            }
            println!(
                "Started throne-headless.service (still warming up; check `throne-sentinel status`)."
            );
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
    terminate_throne_linux(10);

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
            if let Ok(meta) = std::fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
                && let Ok(target) = std::fs::read_link(p)
                && target.to_string_lossy().contains("throne-sentinel")
            {
                let _ = std::fs::remove_file(p);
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
        assert!(!unit.contains("AmbientCapabilities"));
        assert!(!unit.contains("CapabilityBoundingSet"));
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

    #[test]
    fn validates_root_owned_dir_mode() {
        assert!(validate_root_owned_dir_mode(0, 0o755).is_ok());
        assert!(validate_root_owned_dir_mode(0, 0o750).is_ok());
        assert!(validate_root_owned_dir_mode(1000, 0o755).is_err());
        assert!(validate_root_owned_dir_mode(0, 0o775).is_err());
        assert!(validate_root_owned_dir_mode(0, 0o757).is_err());
    }

    #[test]
    fn validates_root_owned_file_mode() {
        assert!(validate_root_owned_file_mode(0, 0o755).is_ok());
        assert!(validate_root_owned_file_mode(0, 0o750).is_ok());
        assert!(validate_root_owned_file_mode(1000, 0o755).is_err());
        assert!(validate_root_owned_file_mode(0, 0o775).is_err());
        assert!(validate_root_owned_file_mode(0, 0o757).is_err());
    }

    #[test]
    fn parses_proc_exe_matches_throne() {
        assert!(parse_proc_exe_matches_throne("/opt/Throne/Throne"));
        assert!(parse_proc_exe_matches_throne("/opt/Throne/ThroneCore"));
        assert!(parse_proc_exe_matches_throne(
            "/opt/Throne/ThroneCore (deleted)"
        ));
        assert!(!parse_proc_exe_matches_throne("/opt/Throne/Throne-extra"));
        assert!(!parse_proc_exe_matches_throne("/usr/bin/throne-sentineld"));
    }

    #[test]
    fn validates_regular_single_link_file() {
        assert!(validate_regular_single_link_file(true, false, 1).is_ok());
        assert!(validate_regular_single_link_file(true, true, 1).is_err());
        assert!(validate_regular_single_link_file(false, false, 1).is_err());
        assert!(validate_regular_single_link_file(true, false, 2).is_err());
    }

    #[test]
    fn parses_ldd_missing_libs() {
        let out = "\tlinux-vdso.so.1 (0x00007fff)\n\tlibOpenGL.so.0 => not found\n\tlibQt5Core.so.5 => /lib/x86_64-linux-gnu/libQt5Core.so.5 (0x00007f)\n\tlibEGL.so.1 => not found\n";
        assert_eq!(
            parse_ldd_missing_libs(out),
            vec!["libOpenGL.so.0".to_string(), "libEGL.so.1".to_string()]
        );
        assert!(parse_ldd_missing_libs("statically linked\n").is_empty());
    }
}
