#[cfg(unix)]
use anyhow::Context;
#[cfg(target_os = "windows")]
mod windows_pipe;
#[cfg(target_os = "windows")]
mod windows_svc;
use anyhow::Result;
use clap::Parser;
use sentinel_api::ThroneClient;
use sentinel_core::{
    APP_VERSION, ControlRequest, ControlResponse, DaemonStatus, SentinelConfig, ipc::unix_now,
};
use sentinel_fw::{FirewallBackend, create_platform_backend_for_config};
#[cfg(unix)]
use std::io::Write;
#[cfg(any(unix, target_os = "windows"))]
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::process::Command;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

#[cfg(any(unix, target_os = "windows"))]
const MAX_CONTROL_REQ_BYTES: usize = 8 * 1024;
#[cfg(any(unix, target_os = "windows"))]
const MAX_CONTROL_CONNS: usize = 16;

#[derive(Debug, Parser)]
#[command(name = "throne-sentineld", version = APP_VERSION, about = "Privileged fail-closed fallback guard daemon for Throne headless")]
struct Args {
    /// Path to config.toml
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Dry-run: print rendered firewall rules and exit
    #[arg(long, conflicts_with = "foreground")]
    print_rules: bool,

    /// Run the guard loop interactively in the foreground (default on Unix; required for console execution on Windows)
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    #[arg(long)]
    foreground: bool,

    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with_all = ["run_throne_service", "foreground", "print_rules"])]
    service: bool,

    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with_all = ["foreground", "print_rules"])]
    run_throne_service: bool,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsStartupAction {
    Run,
    ExitGuidance,
    ErrorGuidance,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_startup_action(
    is_windows: bool,
    has_config: bool,
    print_rules: bool,
    foreground: bool,
    service: bool,
    run_throne_service: bool,
) -> WindowsStartupAction {
    if is_windows && !print_rules && !foreground && !service && !run_throne_service {
        if has_config {
            WindowsStartupAction::ErrorGuidance
        } else {
            WindowsStartupAction::ExitGuidance
        }
    } else {
        WindowsStartupAction::Run
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_mode_guidance() -> &'static str {
    "throne-sentineld on Windows runs as the ThroneSentinel service ('throne-sentinel install'). Use --print-rules to preview filters or --foreground to run interactively."
}

#[cfg_attr(not(unix), allow(dead_code))]
trait ThroneHook: Send + Sync {
    /// Disarms Throne's native kill_switch + TUN and returns whether TUN was previously enabled.
    fn disarm_for_bypass(&self, cfg: &SentinelConfig) -> bool;

    /// Re-arms Throne's native kill_switch and/or TUN.
    fn rearm_after_bypass(&self, cfg: &SentinelConfig, restore_ks: bool, restore_tun: bool);

    /// Restarts the OS Throne headless service.
    fn restart_service(&self) -> Result<String>;
}

struct LiveThroneHook;

impl ThroneHook for LiveThroneHook {
    fn disarm_for_bypass(&self, cfg: &SentinelConfig) -> bool {
        if let Ok(client) = ThroneClient::from_config(cfg) {
            let prev_tun = client.status().map(|st| st.tun).unwrap_or(true);
            let ks_ok = client.set_kill_switch(false).is_ok();
            let tun_ok = client.set_tun(false).is_ok();
            if !(ks_ok && tun_ok) {
                eprintln!(
                    "[sentineld] Throne API partial disarm (ks={ks_ok}, tun={tun_ok}); flushing native guard anchors as safety net"
                );
            }
            prev_tun
        } else {
            eprintln!(
                "[sentineld] Throne API unreachable during bypass; flushing native guard anchors directly"
            );
            true
        }
    }

    fn rearm_after_bypass(&self, cfg: &SentinelConfig, restore_ks: bool, restore_tun: bool) {
        if !restore_ks && !restore_tun {
            return;
        }
        if let Ok(client) = ThroneClient::from_config(cfg) {
            if restore_ks && let Err(e) = client.set_kill_switch(true) {
                eprintln!("[sentineld] failed to re-enable Throne kill_switch: {e}");
            }
            if restore_tun && let Err(e) = client.set_tun(true) {
                eprintln!("[sentineld] failed to re-enable Throne TUN: {e}");
            }
        }
    }

    fn restart_service(&self) -> Result<String> {
        restart_throne_service()
    }
}

struct SharedState {
    cfg: SentinelConfig,
    #[cfg_attr(not(unix), allow(dead_code))]
    cfg_path: Option<PathBuf>,
    bypass_until: Option<i64>,
    bypass_reason: Option<String>,
    paused_direct: bool,
    restore_kill_switch: bool,
    restore_tun: bool,
    last_status: DaemonStatus,
    fw: Box<dyn FirewallBackend>,
}

fn lock_state<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| {
        eprintln!("[sentineld] warning: recovering from poisoned state mutex");
        poisoned.into_inner()
    })
}

struct PendingRearm {
    cfg: SentinelConfig,
    restore_ks: bool,
    restore_tun: bool,
}

impl SharedState {
    /// Checks if a timed bypass has expired; clears flags and returns a Throne re-arm job
    /// to execute outside the mutex.
    fn check_bypass_expiry(&mut self, now: i64) -> (bool, Option<PendingRearm>) {
        if self.paused_direct {
            return (true, None);
        }
        if let Some(until) = self.bypass_until {
            if now < until {
                return (true, None);
            }
            eprintln!("[sentineld] timed bypass expired -> re-arming fail-closed guard & Throne");
            self.bypass_until = None;
            self.bypass_reason = None;
            let rearm = if self.restore_kill_switch || self.restore_tun {
                let job = PendingRearm {
                    cfg: self.cfg.clone(),
                    restore_ks: self.restore_kill_switch,
                    restore_tun: self.restore_tun,
                };
                self.restore_kill_switch = false;
                self.restore_tun = false;
                Some(job)
            } else {
                None
            };
            return (false, rearm);
        }
        (false, None)
    }

    fn reconcile_locked(
        &mut self,
        now: i64,
    ) -> (DaemonStatus, Option<PendingRearm>, Result<(), String>) {
        let (bypass, pending_rearm) = self.check_bypass_expiry(now);
        let backend_name = self.fw.backend_name().to_string();

        let (status, fw_res) = match self.fw.ensure_guard(&self.cfg.firewall, bypass) {
            Ok(snap) => (
                DaemonStatus {
                    at: now,
                    version: APP_VERSION.to_string(),
                    backend: backend_name,
                    active_interface: snap.active_interface,
                    fallback_active: snap.fallback_active,
                    native_guard: snap.native_guard,
                    bypass_until: self.bypass_until,
                    bypass_reason: self.bypass_reason.clone(),
                    paused_direct: self.paused_direct,
                    coexistence_active: snap.coexistence_active,
                    coexistence_rules: snap.coexistence_rules,
                    last_error: None,
                },
                Ok(()),
            ),
            Err(e) => {
                let err_str = e.to_string();
                eprintln!("[sentineld] reconcile error: {e:#}");
                (
                    DaemonStatus {
                        at: now,
                        version: APP_VERSION.to_string(),
                        backend: backend_name,
                        active_interface: self.last_status.active_interface.clone(),
                        fallback_active: false,
                        native_guard: None,
                        bypass_until: self.bypass_until,
                        bypass_reason: self.bypass_reason.clone(),
                        paused_direct: self.paused_direct,
                        coexistence_active: false,
                        coexistence_rules: 0,
                        last_error: Some(err_str.clone()),
                    },
                    Err(err_str),
                )
            }
        };

        self.last_status = status.clone();
        if let Err(e) = write_status_atomic(&self.cfg.sentinel.status_file, &status) {
            eprintln!("[sentineld] failed to publish status file: {e:#}");
        }
        (status, pending_rearm, fw_res)
    }
}

fn reconcile_with_hook(state: &Arc<Mutex<SharedState>>, hook: &dyn ThroneHook) -> DaemonStatus {
    let (status, pending_rearm, _) = {
        let mut guard = lock_state(state);
        guard.reconcile_locked(unix_now())
    };
    if let Some(job) = pending_rearm {
        hook.rearm_after_bypass(&job.cfg, job.restore_ks, job.restore_tun);
        let mut guard = lock_state(state);
        let (refreshed, _, _) = guard.reconcile_locked(unix_now());
        return refreshed;
    }
    status
}

fn write_status_atomic(path_str: &str, status: &DaemonStatus) -> Result<()> {
    let path = Path::new(path_str);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string(status)?;
    std::fs::write(&tmp, format!("{json}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(target_os = "windows")]
    {
        for attempt in 0..5 {
            match std::fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!();
    }
    #[cfg(not(target_os = "windows"))]
    std::fs::rename(&tmp, path)?;
    #[cfg(not(target_os = "windows"))]
    Ok(())
}

#[cfg_attr(not(unix), allow(dead_code))]
fn restart_throne_service() -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", "system/local.throne.headless"])
            .output()
            .context("run launchctl kickstart")?;
        if out.status.success() {
            return Ok("restarted system/local.throne.headless".to_string());
        }
        anyhow::bail!(
            "launchctl kickstart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("systemctl")
            .args(["restart", "throne-headless.service"])
            .output()
            .context("run systemctl restart")?;
        if out.status.success() {
            return Ok("restarted throne-headless.service".to_string());
        }
        anyhow::bail!(
            "systemctl restart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
    }
    #[cfg(target_os = "windows")]
    {
        windows_svc::restart_throne_service()
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn handle_request(
    state: &Arc<Mutex<SharedState>>,
    hook: &dyn ThroneHook,
    req: ControlRequest,
) -> ControlResponse {
    match req {
        ControlRequest::Ping => ControlResponse::ok("pong", None),
        ControlRequest::Status => {
            let guard = lock_state(state);
            ControlResponse::ok("ok", Some(guard.last_status.clone()))
        }
        ControlRequest::Bypass {
            duration_secs,
            reason,
        } => {
            // 1. Update bypass state & flush fallback PF while holding mutex
            let (clamped, already_bypassed, cfg_snap, fw_err) = {
                let mut guard = lock_state(state);
                let max_secs = guard
                    .cfg
                    .firewall
                    .max_bypass_minutes
                    .saturating_mul(60)
                    .max(60);
                let clamped = duration_secs.clamp(30, max_secs);
                let until = unix_now() + clamped as i64;
                let already_bypassed = guard.bypass_until.is_some() || guard.paused_direct;
                guard.paused_direct = false;
                guard.bypass_until = Some(until);
                guard.bypass_reason = Some(if reason.trim().is_empty() {
                    "manual bypass".to_string()
                } else {
                    reason
                });
                guard.restore_kill_switch = true;
                eprintln!("[sentineld] timed DIRECT bypass enabled for {clamped}s (until {until})");
                let (_, _, fw_res) = guard.reconcile_locked(unix_now());
                (clamped, already_bypassed, guard.cfg.clone(), fw_res.err())
            };

            if let Some(err) = fw_err {
                return ControlResponse::err(format!(
                    "failed to flush fallback guard for bypass: {err}"
                ));
            }

            // 2. Disarm Throne native kill_switch + TUN outside the mutex
            if !already_bypassed {
                let prev_tun = hook.disarm_for_bypass(&cfg_snap);
                let mut guard = lock_state(state);
                guard.restore_tun = prev_tun;
                let _ = guard.fw.flush_native_guards();
                let (st, _, _) = guard.reconcile_locked(unix_now());
                return ControlResponse::ok(
                    format!(
                        "DIRECT bypass active for {}m {}s",
                        clamped / 60,
                        clamped % 60
                    ),
                    Some(st),
                );
            }

            let st = lock_state(state).last_status.clone();
            ControlResponse::ok(
                format!(
                    "DIRECT bypass active for {}m {}s",
                    clamped / 60,
                    clamped % 60
                ),
                Some(st),
            )
        }
        ControlRequest::PauseDirect => {
            let (already_bypassed, cfg_snap, fw_err) = {
                let mut guard = lock_state(state);
                let already_bypassed = guard.bypass_until.is_some() || guard.paused_direct;
                guard.paused_direct = true;
                guard.bypass_until = None;
                guard.bypass_reason = Some("manual DIRECT mode (paused until Lock)".to_string());
                guard.restore_kill_switch = true;
                eprintln!("[sentineld] indefinite DIRECT mode enabled (paused until manual Lock)");
                let (_, _, fw_res) = guard.reconcile_locked(unix_now());
                (already_bypassed, guard.cfg.clone(), fw_res.err())
            };

            if let Some(err) = fw_err {
                return ControlResponse::err(format!("failed to disable fallback guard: {err}"));
            }

            if !already_bypassed {
                let prev_tun = hook.disarm_for_bypass(&cfg_snap);
                let mut guard = lock_state(state);
                guard.restore_tun = prev_tun;
                let _ = guard.fw.flush_native_guards();
                let (st, _, _) = guard.reconcile_locked(unix_now());
                return ControlResponse::ok(
                    "DIRECT mode active (no timer; click Lock & Resume VPN to re-enable protection)",
                    Some(st),
                );
            }

            let st = lock_state(state).last_status.clone();
            ControlResponse::ok(
                "DIRECT mode active (no timer; click Lock & Resume VPN to re-enable protection)",
                Some(st),
            )
        }
        ControlRequest::Lock => {
            // 1. Re-arm fallback PF first (zero leak gap); fail loudly if PF errors!
            let (cfg_snap, fw_err) = {
                let mut guard = lock_state(state);
                guard.paused_direct = false;
                guard.bypass_until = None;
                guard.bypass_reason = None;
                guard.restore_kill_switch = false;
                guard.restore_tun = false;
                eprintln!("[sentineld] immediate fail-closed lock requested");
                let (_, _, fw_res) = guard.reconcile_locked(unix_now());
                (guard.cfg.clone(), fw_res.err())
            };

            if let Some(err) = fw_err {
                return ControlResponse::err(format!("failed to arm fail-closed guard: {err}"));
            }

            // 2. Re-enable Throne native kill_switch + TUN outside the mutex
            hook.rearm_after_bypass(&cfg_snap, true, true);
            let st = {
                let mut guard = lock_state(state);
                let (st, _, fw_res) = guard.reconcile_locked(unix_now());
                if let Err(err) = fw_res {
                    return ControlResponse::err(format!(
                        "failed to verify fail-closed guard: {err}"
                    ));
                }
                st
            };
            ControlResponse::ok("fail-closed guard & Throne VPN armed", Some(st))
        }
        ControlRequest::ReloadConfig => {
            let path = lock_state(state).cfg_path.clone();
            #[cfg(target_os = "windows")]
            let loaded = windows_svc::load_service_config(path.as_deref());
            #[cfg(not(target_os = "windows"))]
            let loaded = SentinelConfig::load_for_daemon(path.as_deref());
            match loaded {
                Ok(new_cfg) => {
                    let mut guard = lock_state(state);
                    guard.fw.update_throne_app_path(&new_cfg.throne.app_path);
                    guard.fw.update_sentinel_user(&new_cfg.sentinel.user);
                    guard.cfg = new_cfg;
                    let (st, _, fw_res) = guard.reconcile_locked(unix_now());
                    match fw_res {
                        Ok(()) => ControlResponse::ok("config reloaded", Some(st)),
                        Err(err) => ControlResponse::err(format!(
                            "config reloaded but firewall reconcile failed: {err}"
                        )),
                    }
                }
                Err(e) => ControlResponse::err(format!("config reload failed: {e}")),
            }
        }
        ControlRequest::RestartThrone => match hook.restart_service() {
            Ok(msg) => {
                let st = reconcile_with_hook(state, hook);
                ControlResponse::ok(msg, Some(st))
            }
            Err(e) => ControlResponse::err(e.to_string()),
        },
    }
}

#[cfg(unix)]
fn check_peer_uid(stream: &std::os::unix::net::UnixStream, expected_uid: u32) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let mut euid: libc::uid_t = u32::MAX;
        let mut egid: libc::gid_t = u32::MAX;
        // SAFETY: `fd` is a live UnixStream descriptor and `euid`/`egid` are valid stack pointers.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        if rc != 0 {
            anyhow::bail!("getpeereid failed");
        }
        if euid != expected_uid {
            anyhow::bail!("unauthorized peer uid {euid} (expected {expected_uid})");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `fd` is a live UnixStream descriptor and `cred`/`len` match `SO_PEERCRED` ABI.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            anyhow::bail!("getsockopt(SO_PEERCRED) failed");
        }
        if cred.uid != expected_uid {
            anyhow::bail!(
                "unauthorized peer uid {} (expected {expected_uid})",
                cred.uid
            );
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        let _ = (fd, expected_uid);
        Ok(())
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn read_bounded_line<R: Read>(reader: R, max_bytes: usize) -> Result<Option<String>> {
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut line = String::new();
    let n = limited.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > max_bytes {
        anyhow::bail!("request exceeds {max_bytes} byte limit");
    }
    Ok(Some(line))
}

#[cfg(unix)]
fn start_unix_control_server(
    socket_path: String,
    state: Arc<Mutex<SharedState>>,
    hook: Arc<dyn ThroneHook>,
    expected_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = Path::new(&socket_path);
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("bind root control socket {socket_path}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

    let active_conns = Arc::new(AtomicUsize::new(0));

    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

            if let Err(e) = check_peer_uid(&stream, expected_uid) {
                let resp = ControlResponse::err(format!("forbidden: {e}"));
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = writeln!(stream, "{encoded}");
                    let _ = stream.flush();
                }
                continue;
            }

            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONTROL_CONNS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                let resp = ControlResponse::err("too many concurrent control connections");
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = writeln!(stream, "{encoded}");
                    let _ = stream.flush();
                }
                continue;
            }

            let state_c = Arc::clone(&state);
            let hook_c = Arc::clone(&hook);
            let conns_c = Arc::clone(&active_conns);

            thread::spawn(move || {
                struct ConnGuard(Arc<AtomicUsize>);
                impl Drop for ConnGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ConnGuard(conns_c);

                let resp = match read_bounded_line(&stream, MAX_CONTROL_REQ_BYTES) {
                    Ok(None) => return,
                    Ok(Some(line)) => match serde_json::from_str::<ControlRequest>(line.trim()) {
                        Ok(req) => handle_request(&state_c, hook_c.as_ref(), req),
                        Err(e) => ControlResponse::err(format!("invalid request JSON: {e}")),
                    },
                    Err(e) => ControlResponse::err(format!("read error: {e}")),
                };

                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = writeln!(stream, "{encoded}");
                    let _ = stream.flush();
                }
            });
        }
    });
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(target_os = "windows")]
    if args.service || args.run_throne_service {
        return windows_svc::dispatch(args.config, args.run_throne_service);
    }
    #[cfg(target_os = "windows")]
    match windows_startup_action(
        true,
        args.config.is_some(),
        args.print_rules,
        args.foreground,
        args.service,
        args.run_throne_service,
    ) {
        WindowsStartupAction::Run => {}
        WindowsStartupAction::ExitGuidance => {
            println!("{}", windows_mode_guidance());
            return Ok(());
        }
        WindowsStartupAction::ErrorGuidance => {
            anyhow::bail!("{}", windows_mode_guidance());
        }
    }
    let cfg = SentinelConfig::load_for_daemon(args.config.as_deref())?;
    let fw = create_platform_backend_for_config(&cfg);

    if args.print_rules {
        print!("{}", fw.render_rules(&cfg.firewall, false));
        return Ok(());
    }

    let poll_secs = cfg.sentinel.poll_interval_secs;
    let socket_path = cfg.sentinel.control_socket.clone();
    let initial_status = DaemonStatus {
        at: unix_now(),
        version: APP_VERSION.to_string(),
        backend: fw.backend_name().to_string(),
        active_interface: None,
        fallback_active: false,
        native_guard: None,
        bypass_until: None,
        bypass_reason: None,
        paused_direct: false,
        coexistence_active: false,
        coexistence_rules: 0,
        last_error: None,
    };

    let state = Arc::new(Mutex::new(SharedState {
        cfg,
        cfg_path: args.config,
        bypass_until: None,
        bypass_reason: None,
        paused_direct: false,
        restore_kill_switch: false,
        restore_tun: false,
        last_status: initial_status,
        fw,
    }));
    let hook: Arc<dyn ThroneHook> = Arc::new(LiveThroneHook);

    // Initial reconcile immediately on boot
    reconcile_with_hook(&state, hook.as_ref());

    #[cfg(unix)]
    start_unix_control_server(socket_path, Arc::clone(&state), Arc::clone(&hook), 0)?;

    #[cfg(target_os = "windows")]
    let _stop =
        windows_svc::start_console_pipe(socket_path, Arc::clone(&state), Arc::clone(&hook))?;

    eprintln!("[sentineld] v{APP_VERSION} running (poll={}s)", poll_secs);
    loop {
        thread::sleep(Duration::from_secs(poll_secs));
        reconcile_with_hook(&state, hook.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::config::FirewallConfig;
    use sentinel_fw::GuardSnapshot;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockFw {
        fail_next: Arc<AtomicBool>,
        ensure_calls: Arc<AtomicUsize>,
        flushed_native: Arc<AtomicUsize>,
        last_bypass: Arc<Mutex<Option<bool>>>,
        active_iface: Arc<Mutex<String>>,
    }

    impl MockFw {
        fn new() -> Self {
            Self {
                fail_next: Arc::new(AtomicBool::new(false)),
                ensure_calls: Arc::new(AtomicUsize::new(0)),
                flushed_native: Arc::new(AtomicUsize::new(0)),
                last_bypass: Arc::new(Mutex::new(None)),
                active_iface: Arc::new(Mutex::new("en0".to_string())),
            }
        }
    }

    impl FirewallBackend for MockFw {
        fn backend_name(&self) -> &'static str {
            "mock-fw"
        }

        fn render_rules(&self, _cfg: &FirewallConfig, _bypass_active: bool) -> String {
            "block drop out quick all\n".to_string()
        }

        fn ensure_guard(
            &mut self,
            _cfg: &FirewallConfig,
            bypass_active: bool,
        ) -> Result<GuardSnapshot> {
            self.ensure_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_bypass.lock().unwrap() = Some(bypass_active);
            if self.fail_next.load(Ordering::SeqCst) {
                anyhow::bail!("simulated pfctl failure");
            }
            let iface = self.active_iface.lock().unwrap().clone();
            Ok(GuardSnapshot {
                fallback_active: !bypass_active,
                native_guard: Some(!bypass_active),
                coexistence_active: false,
                coexistence_rules: 0,
                active_interface: Some(iface),
            })
        }

        fn flush_all(&mut self) -> Result<()> {
            Ok(())
        }

        fn flush_native_guards(&mut self) -> Result<()> {
            self.flushed_native.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockThroneHook {
        disarm_calls: AtomicUsize,
        rearm_calls: AtomicUsize,
        restart_calls: AtomicUsize,
        rpc_delay: Duration,
    }

    impl MockThroneHook {
        fn with_delay(rpc_delay: Duration) -> Self {
            Self {
                disarm_calls: AtomicUsize::new(0),
                rearm_calls: AtomicUsize::new(0),
                restart_calls: AtomicUsize::new(0),
                rpc_delay,
            }
        }
    }

    impl ThroneHook for MockThroneHook {
        fn disarm_for_bypass(&self, _cfg: &SentinelConfig) -> bool {
            if !self.rpc_delay.is_zero() {
                thread::sleep(self.rpc_delay);
            }
            self.disarm_calls.fetch_add(1, Ordering::SeqCst);
            true
        }

        fn rearm_after_bypass(&self, _cfg: &SentinelConfig, _ks: bool, _tun: bool) {
            if !self.rpc_delay.is_zero() {
                thread::sleep(self.rpc_delay);
            }
            self.rearm_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn restart_service(&self) -> Result<String> {
            self.restart_calls.fetch_add(1, Ordering::SeqCst);
            Ok("mock restarted".to_string())
        }
    }

    struct TestHarness {
        state: Arc<Mutex<SharedState>>,
        fail_flag: Arc<AtomicBool>,
        active_iface: Arc<Mutex<String>>,
        hook: Arc<MockThroneHook>,
    }

    fn make_test_state_full(dir: &Path, rpc_delay: Duration) -> TestHarness {
        let mut cfg = SentinelConfig::default();
        cfg.sentinel.status_file = dir.join("status.json").to_string_lossy().to_string();
        cfg.sentinel.control_socket = dir.join("control.sock").to_string_lossy().to_string();
        let fw = MockFw::new();
        let fail_flag = Arc::clone(&fw.fail_next);
        let active_iface = Arc::clone(&fw.active_iface);
        let initial_status = DaemonStatus {
            at: 0,
            version: APP_VERSION.to_string(),
            backend: "mock-fw".to_string(),
            active_interface: None,
            fallback_active: false,
            native_guard: None,
            bypass_until: None,
            bypass_reason: None,
            paused_direct: false,
            coexistence_active: false,
            coexistence_rules: 0,
            last_error: None,
        };
        let state = Arc::new(Mutex::new(SharedState {
            cfg,
            cfg_path: None,
            bypass_until: None,
            bypass_reason: None,
            paused_direct: false,
            restore_kill_switch: false,
            restore_tun: false,
            last_status: initial_status,
            fw: Box::new(fw),
        }));
        TestHarness {
            state,
            fail_flag,
            active_iface,
            hook: Arc::new(MockThroneHook::with_delay(rpc_delay)),
        }
    }

    fn make_test_state(
        dir: &Path,
    ) -> (
        Arc<Mutex<SharedState>>,
        Arc<AtomicBool>,
        Arc<MockThroneHook>,
    ) {
        let h = make_test_state_full(dir, Duration::ZERO);
        (h.state, h.fail_flag, h.hook)
    }

    #[test]
    fn bypass_pause_and_lock_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, hook) = make_test_state(dir.path());

        let resp = handle_request(
            &state,
            hook.as_ref(),
            ControlRequest::Bypass {
                duration_secs: 999_999,
                reason: "captive".into(),
            },
        );
        assert!(resp.ok);
        assert_eq!(hook.disarm_calls.load(Ordering::SeqCst), 1);
        let st = resp.status.unwrap();
        assert!(!st.fallback_active);
        assert!(st.bypass_until.is_some());

        // Indefinite DIRECT pause while already bypassed should not double-disarm
        let resp2 = handle_request(&state, hook.as_ref(), ControlRequest::PauseDirect);
        assert!(resp2.ok);
        assert_eq!(hook.disarm_calls.load(Ordering::SeqCst), 1);
        assert!(resp2.status.unwrap().paused_direct);

        // Lock restores fail-closed guard and re-arms Throne
        let resp3 = handle_request(&state, hook.as_ref(), ControlRequest::Lock);
        assert!(resp3.ok);
        assert_eq!(hook.rearm_calls.load(Ordering::SeqCst), 1);
        let st3 = resp3.status.unwrap();
        assert!(st3.fallback_active);
        assert!(!st3.paused_direct);
        assert!(st3.bypass_until.is_none());
    }

    #[test]
    fn lock_propagates_firewall_failure_instead_of_swallowing() {
        let dir = tempfile::tempdir().unwrap();
        let (state, fail_flag, hook) = make_test_state(dir.path());
        fail_flag.store(true, Ordering::SeqCst);

        let resp = handle_request(&state, hook.as_ref(), ControlRequest::Lock);
        assert!(!resp.ok);
        assert!(resp.message.contains("simulated pfctl failure"));
        assert_eq!(hook.rearm_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn expired_bypass_auto_rearms_on_reconcile() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, hook) = make_test_state(dir.path());
        {
            let mut g = lock_state(&state);
            g.bypass_until = Some(unix_now() - 10);
            g.bypass_reason = Some("expired".into());
            g.restore_kill_switch = true;
            g.restore_tun = true;
        }
        let st = reconcile_with_hook(&state, hook.as_ref());
        assert!(st.fallback_active);
        assert!(st.bypass_until.is_none());
        assert_eq!(hook.rearm_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn windows_mode_flags_parse() {
        for (argv, foreground, print_rules) in [
            (&["throne-sentineld"][..], false, false),
            (&["throne-sentineld", "--foreground"][..], true, false),
            (&["throne-sentineld", "--print-rules"][..], false, true),
        ] {
            let args = Args::try_parse_from(argv).unwrap();
            assert_eq!(args.foreground, foreground);
            assert_eq!(args.print_rules, print_rules);
        }
    }

    #[test]
    fn windows_requires_an_explicit_mode() {
        assert_eq!(
            windows_startup_action(true, false, false, false, false, false),
            WindowsStartupAction::ExitGuidance
        );
        assert_eq!(
            windows_startup_action(true, true, false, false, false, false),
            WindowsStartupAction::ErrorGuidance
        );
        assert_eq!(
            windows_startup_action(false, false, false, false, false, false),
            WindowsStartupAction::Run
        );
        assert_eq!(
            windows_startup_action(false, true, false, false, false, false),
            WindowsStartupAction::Run
        );
        for mask in 1..16_u8 {
            for has_config in [false, true] {
                assert_eq!(
                    windows_startup_action(
                        true,
                        has_config,
                        mask & 1 != 0,
                        mask & 2 != 0,
                        mask & 4 != 0,
                        mask & 8 != 0,
                    ),
                    WindowsStartupAction::Run
                );
            }
        }
    }

    #[test]
    fn print_rules_conflicts_with_foreground() {
        let err = Args::try_parse_from(["throne-sentineld", "--print-rules", "--foreground"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_service_flags_conflict_with_console_modes() {
        for argv in [
            ["throne-sentineld", "--service", "--foreground"],
            ["throne-sentineld", "--service", "--print-rules"],
            ["throne-sentineld", "--run-throne-service", "--foreground"],
            ["throne-sentineld", "--run-throne-service", "--print-rules"],
        ] {
            let err = Args::try_parse_from(argv).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn windows_guidance_names_the_supported_modes() {
        let msg = windows_mode_guidance();
        assert!(msg.contains("--print-rules"));
        assert!(msg.contains("--foreground"));
        assert!(msg.contains("throne-sentinel install"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_enforces_peer_uid_and_line_limit() {
        use std::os::unix::net::UnixStream;

        let dir = tempfile::tempdir().unwrap();
        let (state, _, hook) = make_test_state(dir.path());
        let sock = dir.path().join("control.sock");
        // SAFETY: `geteuid` is an infallible POSIX getter with no pointer arguments.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let my_uid = unsafe { libc::geteuid() };

        start_unix_control_server(
            sock.to_string_lossy().to_string(),
            Arc::clone(&state),
            hook.clone(),
            my_uid,
        )
        .unwrap();

        // 1. Valid Ping succeeds
        let mut s = UnixStream::connect(&sock).unwrap();
        writeln!(s, r#"{{"cmd":"ping"}}"#).unwrap();
        s.flush().unwrap();
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).unwrap();
        let resp: ControlResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.message, "pong");

        // 2. Oversized payload rejected cleanly
        let mut s2 = UnixStream::connect(&sock).unwrap();
        let huge = "a".repeat(MAX_CONTROL_REQ_BYTES + 256);
        let _ = writeln!(s2, "{huge}");
        let _ = s2.flush();
        let mut line2 = String::new();
        BufReader::new(s2).read_line(&mut line2).unwrap();
        let resp2: ControlResponse = serde_json::from_str(line2.trim()).unwrap();
        assert!(!resp2.ok);
        assert!(resp2.message.contains("exceeds"));
    }

    #[test]
    fn stress_repeated_pf_and_throne_recovery_with_wan_switching() {
        let dir = tempfile::tempdir().unwrap();
        let h = make_test_state_full(dir.path(), Duration::ZERO);
        let (state, fail_flag, active_iface, hook) = (h.state, h.fail_flag, h.active_iface, h.hook);

        // Initial reconcile on Wi-Fi en0
        let st = reconcile_with_hook(&state, hook.as_ref());
        assert!(st.fallback_active);
        assert_eq!(st.active_interface.as_deref(), Some("en0"));
        assert!(st.last_error.is_none());

        // Simulate dock/sleep-wake transitions with transient PF failures and Throne restarts
        for (cycle, target_iface) in ["en5", "en7", "en0", "en5"].into_iter().enumerate() {
            *active_iface.lock().unwrap() = target_iface.to_string();

            // Inject transient pfctl error on dock transition
            fail_flag.store(true, Ordering::SeqCst);
            let err_st = reconcile_with_hook(&state, hook.as_ref());
            assert!(!err_st.fallback_active);
            assert!(err_st.last_error.is_some());

            // Recover on next tick -> must report new WAN interface and clear error
            fail_flag.store(false, Ordering::SeqCst);
            let rec_st = reconcile_with_hook(&state, hook.as_ref());
            assert!(rec_st.fallback_active);
            assert!(rec_st.last_error.is_none());
            assert_eq!(rec_st.active_interface.as_deref(), Some(target_iface));

            // Restart Throne headless on alternating cycles
            if cycle % 2 == 0 {
                let r = handle_request(&state, hook.as_ref(), ControlRequest::RestartThrone);
                assert!(r.ok);
                assert_eq!(
                    r.status.unwrap().active_interface.as_deref(),
                    Some(target_iface)
                );
            }
        }
        assert_eq!(hook.restart_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    #[test]
    fn stress_concurrent_unix_control_socket_under_slow_throne_rpc() {
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let h = make_test_state_full(dir.path(), Duration::from_millis(120));
        let (state, hook) = (h.state, h.hook);
        let sock = dir.path().join("stress.sock");
        // SAFETY: `geteuid` is an infallible POSIX getter with no pointer arguments.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let my_uid = unsafe { libc::geteuid() };

        start_unix_control_server(
            sock.to_string_lossy().to_string(),
            Arc::clone(&state),
            hook.clone(),
            my_uid,
        )
        .unwrap();

        let started = Instant::now();
        let mut handles = Vec::new();
        for idx in 0..20usize {
            let sock_p = sock.clone();
            handles.push(thread::spawn(move || -> ControlResponse {
                let mut s = UnixStream::connect(&sock_p).unwrap();
                let payload = match idx % 4 {
                    0 => r#"{"cmd":"bypass","duration_secs":120,"reason":"stress"}"#,
                    1 => r#"{"cmd":"status"}"#,
                    2 => r#"{"cmd":"ping"}"#,
                    _ => r#"{"cmd":"lock"}"#,
                };
                writeln!(s, "{payload}").unwrap();
                s.flush().unwrap();
                let mut line = String::new();
                BufReader::new(s).read_line(&mut line).unwrap();
                serde_json::from_str::<ControlResponse>(line.trim()).unwrap()
            }));
        }

        let mut ok_count = 0usize;
        for h in handles {
            let resp = h.join().unwrap();
            if resp.ok {
                ok_count += 1;
            } else {
                // Only bounded concurrency rejection is expected under heavy burst
                assert!(
                    resp.message.contains("too many concurrent"),
                    "unexpected error under concurrent load: {}",
                    resp.message
                );
            }
        }
        assert!(ok_count >= 12, "too few requests succeeded: {ok_count}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "concurrent control stress test stalled: {:?}",
            started.elapsed()
        );

        // Final Lock guarantees deterministic fail-closed state
        let final_resp = handle_request(&state, hook.as_ref(), ControlRequest::Lock);
        assert!(final_resp.ok);
        assert!(final_resp.status.unwrap().fallback_active);
    }
    #[cfg(target_os = "windows")]
    #[test]
    fn live_windows_pipe_requests_and_connection_limit() {
        use std::{
            fs::{File, OpenOptions},
            io::{BufRead, BufReader, Write},
            os::windows::ffi::OsStrExt,
            sync::atomic::Ordering,
            time::Instant,
        };
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::{
                Pipes::WaitNamedPipeW,
                Threading::{CreateEventW, SetEvent},
            },
        };
        let dir = tempfile::tempdir().unwrap();
        let harness = make_test_state_full(dir.path(), Duration::ZERO);
        let name = format!(
            r"\\.\pipe\throne-sentinel-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // SAFETY: Null attributes and name create an unnamed event.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert!(!stop.is_null());
        let (listener, active_conns) = windows_pipe::start_windows_control_server_with_sddl(
            name.clone(),
            harness.state,
            harness.hook,
            stop,
            None,
        )
        .unwrap();
        let open = || -> File {
            let wide: Vec<u16> = std::ffi::OsStr::new(&name)
                .encode_wide()
                .chain(Some(0))
                .collect();
            // SAFETY: Name is NUL terminated; waiting is bounded.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            assert_ne!(unsafe { WaitNamedPipeW(wide.as_ptr(), 3000) }, 0);
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name)
                .unwrap()
        };
        let request = |payload: &[u8]| -> ControlResponse {
            let mut pipe = open();
            pipe.write_all(payload).unwrap();
            let mut line = String::new();
            BufReader::new(pipe).read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        };
        assert_eq!(request(b"{\"cmd\":\"ping\"}\n").message, "pong");
        let mut disconnected = open();
        disconnected.write_all(b"{\"cmd\":\"ping\"}\n").unwrap();
        drop(disconnected);
        assert_eq!(request(b"{\"cmd\":\"ping\"}\n").message, "pong");
        assert!(request(b"{\"cmd\":\"status\"}\n").status.is_some());
        assert!(
            request(&vec![b'x'; MAX_CONTROL_REQ_BYTES + 1])
                .message
                .contains("byte limit")
        );
        let wait_for_active = |expected| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let actual = active_conns.load(Ordering::Acquire);
                if actual == expected {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "expected {expected} active control connections, found {actual}"
                );
                thread::sleep(Duration::from_millis(10));
            }
        };
        wait_for_active(0);
        let held: Vec<File> = (0..MAX_CONTROL_CONNS).map(|_| open()).collect();
        wait_for_active(MAX_CONTROL_CONNS);
        for _ in 0..4 {
            let mut pipe = open();
            let mut line = String::new();
            BufReader::new(&mut pipe).read_line(&mut line).unwrap();
            let response: ControlResponse = serde_json::from_str(&line).unwrap();
            assert!(
                response.message.contains("too many concurrent"),
                "unexpected response: {response:?}"
            );
        }
        let stalled: Vec<File> = (0..16).map(|_| open()).collect();
        thread::sleep(Duration::from_millis(100));
        drop(stalled);
        drop(held);
        assert!((0..50).any(|_| {
            let pong = request(b"{\"cmd\":\"ping\"}\n").message == "pong";
            if !pong {
                thread::sleep(Duration::from_millis(100));
            }
            pong
        }));
        // SAFETY: Event remains alive until the listener exits.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetEvent(stop);
        }
        listener.join().unwrap();
        // SAFETY: Listener no longer uses this event.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CloseHandle(stop);
        }
    }
}
