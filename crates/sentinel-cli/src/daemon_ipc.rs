use anyhow::{Context, Result, bail};
use sentinel_core::{ControlRequest, ControlResponse, SentinelConfig};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
pub fn is_root() -> bool {
    // Avoid libc dependency: check `id -u`
    let id_bin = if std::path::Path::new("/usr/bin/id").is_file() {
        "/usr/bin/id"
    } else {
        "id"
    };
    Command::new(id_bin)
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

#[cfg(unix)]
pub fn send_control_request(socket_path: &str, req: &ControlRequest) -> Result<ControlResponse> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "connect to daemon socket {socket_path} (is throne-sentineld running and are you root?)"
        )
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(45)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let payload = serde_json::to_string(req)?;
    writeln!(stream, "{payload}")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        bail!("daemon closed control socket without response");
    }
    let resp: ControlResponse =
        serde_json::from_str(line.trim()).context("decode daemon control response")?;
    Ok(resp)
}

#[cfg(not(unix))]
pub fn send_control_request(_socket_path: &str, _req: &ControlRequest) -> Result<ControlResponse> {
    bail!("daemon IPC over Windows Named Pipes is scheduled for v0.3")
}

/// Shell-quote a single argument safely for POSIX `/bin/sh`.
#[cfg(target_os = "macos")]
pub fn shell_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Execute `throne-sentinel <args>` with OS-native privilege escalation.
/// - On macOS with `gui_auth = true`: invokes native macOS Admin/Touch ID prompt via `osascript`.
/// - On macOS/Linux with `gui_auth = false`: invokes `sudo` (which also uses Touch ID if `pam_tid` is enabled).
pub fn invoke_elevated_self(args: &[String], gui_auth: bool) -> Result<String> {
    // Canonicalize the executable path before passing it to an interactive OS privilege prompt
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let raw_exe = std::env::current_exe().context("resolve current executable path")?;
    let exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
    let exe_str = exe.to_string_lossy().to_string();

    #[cfg(target_os = "macos")]
    if gui_auth {
        let mut cmd_parts = vec![shell_quote(&exe_str)];
        for a in args {
            if a.contains('\0') {
                bail!("refusing argument containing NUL byte");
            }
            cmd_parts.push(shell_quote(a));
        }
        let sh_cmd = cmd_parts.join(" ");
        let escaped_for_as = sh_cmd
            .replace(['\r', '\n'], " ")
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!("do shell script \"{escaped_for_as}\" with administrator privileges");
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .context("run macOS administrator privilege prompt")?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("privileged action cancelled or failed: {stderr}");
    }

    #[cfg(target_os = "linux")]
    if gui_auth {
        for a in args {
            if a.contains('\0') {
                bail!("refusing argument containing NUL byte");
            }
        }
        let pkexec_bin = if std::path::Path::new("/usr/bin/pkexec").is_file() {
            "/usr/bin/pkexec"
        } else {
            "pkexec"
        };
        let out = Command::new(pkexec_bin)
            .arg(&exe_str)
            .args(args)
            .output()
            .with_context(|| {
                format!("run {pkexec_bin} (install polkit or re-run without --gui-auth via sudo)")
            })?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("polkit privilege prompt cancelled or failed: {stderr}");
    }

    #[cfg(unix)]
    {
        for a in args {
            if a.contains('\0') {
                bail!("refusing argument containing NUL byte");
            }
        }
        let sudo_bin = if std::path::Path::new("/usr/bin/sudo").is_file() {
            "/usr/bin/sudo"
        } else {
            "sudo"
        };
        let status = Command::new(sudo_bin)
            .arg(&exe_str)
            .args(args)
            .status()
            .context("run sudo")?;
        if status.success() {
            return Ok(String::new());
        }
        bail!("sudo command exited with status {status}");
    }

    #[cfg(not(unix))]
    {
        let _ = (exe_str, args, gui_auth);
        bail!("Windows UAC elevation is scheduled for v0.3")
    }
}

/// Sends a control request to `throne-sentineld`, escalating via Touch ID / sudo if not root.
pub fn dispatch_privileged_request(
    cfg: &SentinelConfig,
    req: &ControlRequest,
    self_args: &[String],
    gui_auth: bool,
) -> Result<String> {
    if is_root() {
        let resp = send_control_request(&cfg.sentinel.control_socket, req)?;
        if resp.ok {
            return Ok(resp.message);
        }
        bail!("daemon rejected request: {}", resp.message);
    }

    invoke_elevated_self(self_args, gui_auth)
}
