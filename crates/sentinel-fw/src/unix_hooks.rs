use anyhow::{Context, Result, bail};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub(crate) const MAX_HOOK_STDOUT_BYTES: u64 = 64 * 1024;
pub(crate) const HOOK_TIMEOUT: Duration = Duration::from_secs(3);

/// Ensures a file or hook executable is root-owned, not a symlink, and not group/world writable
/// (including its parent directory).
#[cfg(unix)]
pub(crate) fn verify_root_owned_safe(path: &Path, require_exec: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("lstat coexistence path {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlink coexistence path: {}", path.display());
    }
    if !meta.is_file() {
        bail!("coexistence path is not a regular file: {}", path.display());
    }
    if meta.uid() != 0 {
        bail!(
            "refusing non-root coexistence file {} (uid={})",
            path.display(),
            meta.uid()
        );
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 {
        bail!(
            "refusing group/world-writable coexistence file {} (mode={:o})",
            path.display(),
            mode & 0o777
        );
    }
    if require_exec && (mode & 0o100) == 0 {
        bail!(
            "coexistence dynamic_rules_command is not executable: {}",
            path.display()
        );
    }
    if let Some(parent) = path.parent()
        && let Ok(pmeta) = std::fs::symlink_metadata(parent)
        && (pmeta.uid() != 0 || (pmeta.mode() & 0o022) != 0)
    {
        bail!(
            "refusing coexistence path inside unsafe parent {} (uid={}, mode={:o})",
            parent.display(),
            pmeta.uid(),
            pmeta.mode() & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn verify_root_owned_safe(_path: &Path, _require_exec: bool) -> Result<()> {
    Ok(())
}

pub(crate) fn run_hook_with_timeout(path: &Path) -> Result<String> {
    run_hook_with_timeout_duration(path, HOOK_TIMEOUT)
}

pub(crate) fn run_hook_with_timeout_duration(path: &Path, timeout: Duration) -> Result<String> {
    use std::io::Read;
    use std::time::Instant;

    // ETXTBSY ("text file busy") flakes when a hook executable is rewritten and exec'd in
    // quick succession (e.g. parallel test threads); retry briefly before giving up.
    let spawn_ctx = || format!("spawn coexistence command {}", path.display());
    let mut child = None;
    let mut last_err = None;
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(15));
        }
        match Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => {
                child = Some(c);
                break;
            }
            Err(e) => {
                let busy = e.kind() == std::io::ErrorKind::ExecutableFileBusy || {
                    #[cfg(unix)]
                    {
                        e.raw_os_error() == Some(26)
                    }
                    #[cfg(not(unix))]
                    {
                        false
                    }
                };
                if !busy {
                    return Err(e).with_context(spawn_ctx);
                }
                last_err = Some(e);
            }
        }
    }
    let Some(mut child) = child else {
        let e = last_err.expect("spawn retry loop ended without a recorded error");
        return Err(e).with_context(spawn_ctx);
    };

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe.take() {
            let _ = r.take(MAX_HOOK_STDOUT_BYTES + 1).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe.take() {
            let _ = r.take(8 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!(
                        "coexistence command {} timed out after {}ms",
                        path.display(),
                        timeout.as_millis()
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if stdout_bytes.len() as u64 > MAX_HOOK_STDOUT_BYTES {
        bail!(
            "coexistence command {} output exceeded {} KiB limit",
            path.display(),
            MAX_HOOK_STDOUT_BYTES / 1024
        );
    }
    if !status.success() {
        bail!(
            "coexistence command {} exited {}: {}",
            path.display(),
            status,
            String::from_utf8_lossy(&stderr_bytes).trim()
        );
    }
    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}
