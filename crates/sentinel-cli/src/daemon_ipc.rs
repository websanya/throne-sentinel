#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, bail};
#[cfg(not(windows))]
use sentinel_core::ControlResponse;
use sentinel_core::{ControlRequest, SentinelConfig};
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

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{
    send_control_request, send_control_request_until, sweep_stale_uac_results, write_uac_result,
};

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
static UAC_NOTICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn record_uac_notice(msg: impl Into<String>) {
    let text = msg.into();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut notices) = UAC_NOTICES.lock() {
        notices.push(trimmed.to_string());
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn take_uac_notices() -> String {
    match UAC_NOTICES.lock() {
        Ok(mut notices) => std::mem::take(&mut *notices).join("\n"),
        Err(_) => String::new(),
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_valid_uac_result_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn format_uac_result(ok: bool, message: &str) -> String {
    let trimmed = truncate_utf8_bytes(message.trim(), 8192);
    serde_json::json!({
        "ok": ok,
        "message": trimmed,
    })
    .to_string()
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn parse_uac_result(raw: &[u8]) -> Option<(bool, String)> {
    if raw.is_empty() || raw.len() > 16 * 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let ok = value.get("ok")?.as_bool()?;
    let message = value.get("message")?.as_str()?.trim().to_string();
    Some((ok, message))
}

#[cfg(windows)]
pub fn is_root() -> bool {
    sentinel_core::config::is_running_as_root()
}

#[cfg(not(any(unix, windows)))]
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

#[cfg(not(any(unix, windows)))]
pub fn send_control_request(_socket_path: &str, _req: &ControlRequest) -> Result<ControlResponse> {
    bail!("daemon IPC is unavailable on this platform")
}

#[cfg(any(windows, test))]
fn strip_verbatim_disk_prefix(path: &[u16]) -> &[u16] {
    const BACKSLASH: u16 = b'\\' as u16;
    const COLON: u16 = b':' as u16;
    const PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];

    if let Some(disk @ [drive, COLON, BACKSLASH, ..]) = path.strip_prefix(&PREFIX)
        && u8::try_from(*drive).is_ok_and(|letter| letter.is_ascii_alphabetic())
    {
        return disk;
    }
    path
}

#[cfg(any(windows, test))]
pub(crate) fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        let count = if ch == '"' {
            2 * backslashes + 1
        } else {
            backslashes
        };
        quoted.extend(std::iter::repeat_n('\\', count));
        quoted.push(ch);
        backslashes = 0;
    }
    quoted.extend(std::iter::repeat_n('\\', 2 * backslashes));
    quoted.push('"');
    quoted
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
/// - On Windows: prompts for UAC elevation.
#[cfg(unix)]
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

#[cfg(windows)]
pub fn invoke_elevated_self(args: &[String], _gui_auth: bool) -> Result<String> {
    windows::invoke_elevated_self(args)
}

#[cfg(not(any(unix, windows)))]
pub fn invoke_elevated_self(_args: &[String], _gui_auth: bool) -> Result<String> {
    bail!("privilege elevation is unavailable on this platform")
}

/// Sends a control request to `throne-sentineld`, elevating if necessary.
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

#[cfg(test)]
mod tests {
    use super::{quote_win32_arg, strip_verbatim_disk_prefix};

    #[test]
    fn strips_only_verbatim_disk_prefix() {
        let exe = r"C:\Program Files\Throne Sentinel\bin\throne-sentinel.exe";
        let path: Vec<_> = format!(r"\\?\{exe}").encode_utf16().chain([0]).collect();
        let expected: Vec<_> = exe.encode_utf16().chain([0]).collect();
        assert_eq!(strip_verbatim_disk_prefix(&path), expected);

        for path in [
            exe,
            r"\\server\share\sentinel.exe",
            r"\\?\UNC\server\share\sentinel.exe",
            r"\\?\Volume{guid}\sentinel.exe",
            r"\\?\C:sentinel.exe",
            r"\\?\1:\sentinel.exe",
        ] {
            let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
            assert_eq!(strip_verbatim_disk_prefix(&wide), wide, "{path}");
        }
    }

    const CASES: &[(&str, &str)] = &[
        ("abc", "abc"),
        ("", r#""""#),
        ("two words", r#""two words""#),
        ("two\twords", "\"two\twords\""),
        (r#"one"two"#, r#""one\"two""#),
        (r#"one\"two"#, r#""one\\\"two""#),
        (r"C:\Program Files\", r#""C:\Program Files\\""#),
        (r"C:\short\", r"C:\short\"),
    ];

    #[test]
    fn quotes_windows_arguments() {
        for &(arg, expected) in CASES {
            assert_eq!(quote_win32_arg(arg), expected, "{arg:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn quoted_arguments_round_trip_through_windows() {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt, slice};
        use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};

        let params: Vec<_> = CASES.iter().map(|(arg, _)| quote_win32_arg(arg)).collect();
        let command = format!("sentinel.exe {}", params.join(" "));
        let wide: Vec<_> = command.encode_utf16().chain([0]).collect();
        let mut argc = 0;
        // SAFETY: Command is NUL-terminated, and argc is writable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut argc) };
        assert!(!argv.is_null());
        // SAFETY: Windows returns argc pointers to NUL-terminated strings in one allocation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let actual: Vec<OsString> = unsafe {
            let values = slice::from_raw_parts(argv, argc as usize);
            let actual = values[1..]
                .iter()
                .map(|&ptr| {
                    let length = (0..).find(|&n| *ptr.add(n) == 0).unwrap();
                    OsString::from_wide(slice::from_raw_parts(ptr, length))
                })
                .collect();
            LocalFree(argv.cast());
            actual
        };
        assert_eq!(
            actual,
            CASES.iter().map(|(arg, _)| *arg).collect::<Vec<_>>()
        );
    }

    #[test]
    fn validates_uac_result_id() {
        let empty = String::new();
        let valid = format!("{}{}", "0123456789abcdef", "0123456789ABCDEF");
        let short = "a".repeat(16);
        let bad_char = format!("{}g", "0".repeat(31));
        let traversal = format!("../{}", "0".repeat(29));
        assert!(super::is_valid_uac_result_id(&valid));
        assert!(!super::is_valid_uac_result_id(&empty));
        assert!(!super::is_valid_uac_result_id(&short));
        assert!(!super::is_valid_uac_result_id(&bad_char));
        assert!(!super::is_valid_uac_result_id(&traversal));
    }

    #[test]
    fn truncates_uac_message_on_utf8_boundary() {
        let s = "привет мир";
        assert_eq!(super::truncate_utf8_bytes(s, 0), "");
        assert_eq!(super::truncate_utf8_bytes(s, 1), "");
        assert_eq!(super::truncate_utf8_bytes(s, 2), "п");
        assert_eq!(super::truncate_utf8_bytes(s, 3), "п");
        assert_eq!(super::truncate_utf8_bytes(s, 100), s);
    }

    #[test]
    fn round_trips_and_rejects_invalid_uac_results() {
        let ok_json = super::format_uac_result(true, "  updated  ");
        assert_eq!(
            super::parse_uac_result(ok_json.as_bytes()),
            Some((true, "updated".to_string()))
        );
        let err_json = super::format_uac_result(false, &"я".repeat(5000));
        let (ok, msg) = super::parse_uac_result(err_json.as_bytes()).unwrap();
        assert!(!ok);
        assert!(msg.len() <= 8192);
        assert!(super::parse_uac_result(b"").is_none());
        assert!(super::parse_uac_result(b"not-json").is_none());
        assert!(super::parse_uac_result(br#"{"ok":true}"#).is_none());
        let oversized = vec![b' '; 16 * 1024 + 1];
        assert!(super::parse_uac_result(&oversized).is_none());
    }

    #[test]
    fn collects_and_round_trips_uac_success_notices() {
        let _ = super::take_uac_notices();
        super::record_uac_notice("  Switched to Throne desktop GUI  ");
        super::record_uac_notice("local API is off in GUI settings");
        let drained = super::take_uac_notices();
        let json = super::format_uac_result(true, &drained);
        assert_eq!(
            super::parse_uac_result(json.as_bytes()),
            Some((
                true,
                "Switched to Throne desktop GUI\nlocal API is off in GUI settings".to_string()
            ))
        );
        assert_eq!(super::take_uac_notices(), "");
    }
}
