use super::staging::{PROGRAM_DIR_ACL, backup_name, copy_tree, is_link, restore_binaries};
use super::{evaluate_upgrade_contract, find_file_recursive};
use crate::install_windows::{
    launch_gui, service_running, start_service, stop_service, wait_for_api, wait_for_pipe,
    wait_for_throne_exit,
};
use anyhow::{Context, Result, bail};
use sentinel_api::{
    ThroneClient, ThroneStatus, effective_proxy_addr, extract_zip_safe, probe_egress_with_endpoints,
};
use sentinel_core::{SentinelConfig, windows_trust};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};

struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

struct StagedApp(PathBuf);

impl Drop for StagedApp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: Each handle is owned and closed exactly once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

fn session_id(process: windows_sys::Win32::Foundation::HANDLE) -> Option<u32> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenSessionId};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    // SAFETY: The token is closed and the output buffer matches the TokenSessionId type.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = ProcessHandle(token);
        let mut session = 0u32;
        let mut returned = 0;
        (GetTokenInformation(
            token.0,
            TokenSessionId,
            (&mut session as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        ) != 0)
            .then_some(session)
    }
}

fn running_trays(dirs: &[PathBuf]) -> Result<Vec<ProcessHandle>> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, QueryFullProcessImageNameW,
    };
    // SAFETY: Process handles and the snapshot are owned, buffers are sized, and calls are checked.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let current_session =
            session_id(GetCurrentProcess()).context("identify current desktop session")?;
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error()).context("snapshot tray processes");
        }
        let snapshot = ProcessHandle(snapshot);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut present = Process32FirstW(snapshot.0, &mut entry) != 0;
        let mut processes = Vec::new();
        while present {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            if String::from_utf16_lossy(&entry.szExeFile[..len])
                .eq_ignore_ascii_case("throne-sentinel-tray.exe")
            {
                let handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
                    0,
                    entry.th32ProcessID,
                );
                if !handle.is_null() {
                    let handle = ProcessHandle(handle);
                    let mut buffer = vec![0u16; 32768];
                    let mut len = buffer.len() as u32;
                    if session_id(handle.0) == Some(current_session)
                        && QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut len)
                            != 0
                        && let Ok(exe) = fs::canonicalize(PathBuf::from(String::from_utf16_lossy(
                            &buffer[..len as usize],
                        )))
                        && exe.parent().is_some_and(|parent| {
                            dirs.iter().any(|dir| {
                                parent
                                    .as_os_str()
                                    .to_string_lossy()
                                    .eq_ignore_ascii_case(&dir.as_os_str().to_string_lossy())
                            })
                        })
                    {
                        processes.push(handle);
                    }
                }
            }
            present = Process32NextW(snapshot.0, &mut entry) != 0;
        }
        Ok(processes)
    }
}

fn copy_portable_data(source: &Path, target: &Path) -> Result<()> {
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetNamedSecurityInfoW},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
            PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
            UNPROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        },
    };

    let mut input = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(source)
        .with_context(|| format!("open portable data {}", source.display()))?;
    let metadata = input.metadata()?;
    if is_link(&metadata) {
        bail!("refusing reparse point at {}", source.display());
    }
    if metadata.is_dir() {
        crate::install_windows::create_directory_with_acl(
            target,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        )?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_portable_data(&entry.path(), &target.join(entry.file_name()))?;
        }
    } else {
        let mut output = crate::install_windows::create_file_with_acl(
            target,
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        )?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    }

    let target: Vec<u16> = target.as_os_str().encode_wide().chain([0]).collect();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: Input is still open without write or delete sharing. The target is inside our
    // protected staging tree and both API output pointers are writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = GetSecurityInfo(
            input.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .context("read portable data ACL");
        }
        if descriptor.is_null() {
            bail!("portable data security descriptor is null");
        }
        let status = if acl.is_null() {
            0
        } else {
            let mut control = 0;
            let mut revision = 0;
            if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
                let error = std::io::Error::last_os_error();
                LocalFree(descriptor);
                return Err(error).context("read portable ACL inheritance");
            }
            let inheritance = if control & SE_DACL_PROTECTED != 0 {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            SetNamedSecurityInfoW(
                target.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | inheritance,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        LocalFree(descriptor);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .context("restore portable data ACL");
        }
    }
    Ok(())
}

fn start_throne(cfg: &SentinelConfig, headless: bool) -> Result<()> {
    if headless {
        start_service("ThroneHeadless")
    } else {
        launch_gui(cfg)
    }
}

fn stop_throne(cfg: &SentinelConfig, headless: bool) -> Result<()> {
    if headless {
        stop_service("ThroneHeadless")?;
    } else if let Ok(client) = ThroneClient::from_config(cfg) {
        let _ = client.shutdown();
    }
    wait_for_throne_exit(15)
}

fn terminate_updated_throne(target: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess,
    };
    // SAFETY: Snapshot and process handles are closed, and all Win32 output buffers are sized.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error()).context("snapshot Throne processes");
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut present = Process32FirstW(snapshot, &mut entry) != 0;
        while present {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if [
                "Throne.exe",
                "ThroneCore.exe",
                "Core.exe",
                "sing-box.exe",
                "xray.exe",
            ]
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
            {
                let process = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    0,
                    entry.th32ProcessID,
                );
                if !process.is_null() {
                    let mut buffer = vec![0u16; 32768];
                    let mut len = buffer.len() as u32;
                    let matches =
                        QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) != 0
                            && fs::canonicalize(PathBuf::from(String::from_utf16_lossy(
                                &buffer[..len as usize],
                            )))
                            .is_ok_and(|path| path.starts_with(target));
                    if matches && TerminateProcess(process, 1) == 0 {
                        let error = std::io::Error::last_os_error();
                        CloseHandle(process);
                        CloseHandle(snapshot);
                        return Err(error).context("terminate failed Throne update");
                    }
                    CloseHandle(process);
                }
            }
            present = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    wait_for_throne_exit(15)
}

fn verify_throne(cfg: &SentinelConfig, previous: &ThroneStatus, headless: bool) -> Result<()> {
    let initial = wait_for_api(cfg)?;
    let was_running = previous.state == "running" && previous.core;
    if was_running {
        let client = ThroneClient::from_config(cfg)?;
        if initial.kill_switch != "armed" {
            client.set_kill_switch(true)?;
        }
        if !initial.core || initial.state != "running" {
            if let Some(profile) = &previous.profile {
                client.connect_profile(profile.id, false)?;
            } else {
                client.connect_last(false)?;
            }
        }
        if previous.tun && !initial.tun {
            client.set_tun(true)?;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let result = ThroneClient::from_config(cfg)
            .and_then(|client| client.status())
            .and_then(|status| {
                let egress = if was_running {
                    let proxy = effective_proxy_addr(cfg, Some(&status));
                    Some(probe_egress_with_endpoints(
                        Some(&proxy),
                        &cfg.throne.egress_endpoints,
                    ))
                } else {
                    None
                };
                let native_guard = if was_running {
                    Some(
                        sentinel_fw::windows_wfp::WindowsWfpBackend::new()
                            .native_guard_present()?,
                    )
                } else {
                    None
                };
                evaluate_upgrade_contract(
                    &status,
                    headless,
                    was_running,
                    native_guard,
                    egress.as_ref(),
                )
            });
        if result.is_ok() || Instant::now() >= deadline {
            return result;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub(super) fn preflight_throne_target(cfg: &SentinelConfig) -> Result<PathBuf> {
    let configured = Path::new(&cfg.throne.app_path);
    let target = if configured
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        configured.parent().context("missing Throne directory")?
    } else {
        configured
    };
    if !target.join("Throne.exe").is_file() {
        if let Some(user_dir) = crate::install_windows::find_user_throne_dir(&cfg.sentinel.user) {
            bail!(
                "update-throne only upgrades a system headless install at {} (not found). Detected per-user GUI install at {}. Update it directly or via WinGet, or run 'throne-sentinel install --with-headless' to install the headless service copy.",
                target.display(),
                user_dir.display()
            );
        }
        bail!(
            "installed Throne directory does not contain Throne.exe: {}",
            target.display()
        );
    }
    let _target_guard = windows_trust::validate_directory_path(target)?;
    let parent = target.parent().context("Throne install has no parent")?;
    let _parent_guard = windows_trust::validate_directory_path(parent)?;
    let target = fs::canonicalize(target).context("resolve installed Throne directory")?;
    if !target.join("Throne.exe").is_file() {
        bail!("installed directory does not contain Throne.exe");
    }
    for shared in [
        std::env::var_os("ProgramFiles"),
        std::env::var_os("ProgramFiles(x86)"),
        std::env::var_os("SystemRoot"),
    ] {
        if shared.and_then(|path| fs::canonicalize(path).ok()).as_ref() == Some(&target) {
            bail!(
                "refusing to replace shared Windows directory {}",
                target.display()
            );
        }
    }
    Ok(target)
}

pub(super) fn upgrade_throne(cfg: &SentinelConfig, zip: &Path, stage: &Path) -> Result<()> {
    let target = preflight_throne_target(cfg)?;
    let target_guard = windows_trust::validate_directory_path(&target)?;
    let parent = target.parent().context("Throne install has no parent")?;
    let _parent_guard = windows_trust::validate_directory_path(parent)?;
    extract_zip_safe(zip, stage)?;
    let exe = find_file_recursive(stage, "Throne.exe", 3)
        .context("archive does not contain Throne.exe")?;
    let source = exe
        .parent()
        .context("missing archive application directory")?;
    let backup = backup_name(&target);
    if backup.exists() {
        bail!("backup already exists: {}", backup.display());
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staged_path = parent.join(format!(".throne-update-{}-{nonce}", std::process::id()));
    if staged_path.exists() {
        bail!("update staging directory already exists");
    }
    crate::install_windows::create_directory_with_acl(&staged_path, PROGRAM_DIR_ACL)?;
    let staged = StagedApp(staged_path);
    copy_tree(source, &staged.0, true)?;
    let headless = service_running("ThroneHeadless")? == Some(true);
    let previous = match ThroneClient::from_config(cfg).and_then(|client| client.status()) {
        Ok(status) => status,
        Err(error) if headless => return Err(error).context("save current headless Throne state"),
        Err(error) => {
            wait_for_throne_exit(0)
                .with_context(|| format!("save current Throne state: {error:#}"))?;
            ThroneStatus::default()
        }
    };
    if let Err(error) = stop_throne(cfg, headless) {
        if headless && service_running("ThroneHeadless")? == Some(false) {
            start_throne(cfg, true).context("restart Throne after stop failed")?;
        }
        return Err(error).context("stop Throne before update");
    }
    let copy_data = (|| -> Result<()> {
        if target.join("config").exists() {
            let incoming = staged.0.join("config");
            if incoming.exists() {
                fs::remove_dir_all(&incoming)?;
            }
            copy_portable_data(&target.join("config"), &incoming)?;
        }
        Ok(())
    })();
    if let Err(error) = copy_data {
        start_throne(cfg, headless).context("restart Throne after data copy failed")?;
        return Err(error).context("preserve Throne configuration");
    }
    drop(target_guard);
    if let Err(error) = fs::rename(&target, &backup) {
        let _ = start_throne(cfg, headless);
        return Err(error).context("back up Throne installation");
    }
    if let Err(error) = fs::rename(&staged.0, &target) {
        fs::rename(&backup, &target).with_context(|| {
            format!("restore {} after install failed: {error}", backup.display())
        })?;
        start_throne(cfg, headless).context("restart previous Throne after install failed")?;
        return Err(error).context("install Throne update");
    }
    let install =
        start_throne(cfg, headless).and_then(|()| verify_throne(cfg, &previous, headless));
    if let Err(error) = install {
        if let Err(stop_error) = stop_throne(cfg, headless) {
            if headless {
                return Err(stop_error).context("stop failed Throne service before rollback");
            }
            terminate_updated_throne(&target).with_context(|| {
                format!(
                    "stop failed Throne update before restoring {} (original error: {error:#})",
                    backup.display()
                )
            })?;
        }
        if target.exists() {
            fs::remove_dir_all(&target).context("remove failed Throne update")?;
        }
        fs::rename(&backup, &target).context("restore previous Throne installation")?;
        start_throne(cfg, headless).context("restart previous Throne after rollback")?;
        verify_throne(cfg, &previous, headless)
            .context("restore the previous Throne session after rollback")?;
        bail!("Throne update rolled back: {error:#}");
    }
    if let Err(err) = fs::remove_dir_all(&backup) {
        eprintln!(
            "Warning: could not remove previous Throne backup {}: {err}",
            backup.display()
        );
    }
    println!("Throne updated successfully.");
    Ok(())
}

pub(super) fn self_update(cfg: &SentinelConfig, stage: &Path) -> Result<()> {
    let cli = find_file_recursive(stage, "throne-sentinel.exe", 3)
        .context("archive does not contain throne-sentinel.exe")?;
    let daemon = find_file_recursive(stage, "throne-sentineld.exe", 3);
    let tray = find_file_recursive(stage, "throne-sentinel-tray.exe", 3);
    let smoke = std::process::Command::new(&cli)
        .arg("--version")
        .output()
        .context("test updated CLI")?;
    if !smoke.status.success() {
        bail!("updated CLI failed its version check");
    }
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("resolve current CLI")?;
    let mut dirs = vec![
        exe.parent()
            .context("CLI has no parent directory")?
            .to_path_buf(),
    ];
    let system = PathBuf::from(r"C:\Program Files\Throne Sentinel\bin");
    if system.is_dir() {
        let system = fs::canonicalize(system)?;
        if !dirs.contains(&system) {
            dirs.push(system);
        }
    }
    let pairs = [
        ("throne-sentinel.exe", Some(&cli)),
        ("throne-sentineld.exe", daemon.as_ref()),
        ("throne-sentinel-tray.exe", tray.as_ref()),
    ];
    let _dir_guards = dirs
        .iter()
        .map(|dir| windows_trust::validate_directory_path(dir))
        .collect::<Result<Vec<_>>>()?;
    for dir in &dirs {
        for (name, source) in pairs {
            let target = dir.join(name);
            if target.exists() {
                if source.is_none() {
                    bail!("update archive is missing {name}");
                }
                windows_trust::validate_config_path(&target)?;
            }
            if backup_name(&dir.join(name)).exists() {
                bail!("backup already exists for {name}");
            }
        }
    }
    let old_trays = running_trays(&dirs)?;
    let running = service_running("ThroneSentinel")? == Some(true);
    let headless = running && service_running("ThroneHeadless")? == Some(true);
    if headless {
        stop_service("ThroneHeadless")?;
    }
    if running && let Err(error) = stop_service("ThroneSentinel") {
        if headless {
            start_service("ThroneHeadless").context("restart Throne after Sentinel stop failed")?;
        }
        return Err(error).context("stop Sentinel before update");
    }
    let mut swapped = Vec::new();
    let result = (|| -> Result<()> {
        for dir in &dirs {
            for (name, source) in pairs {
                let target = dir.join(name);
                let Some(source) = source.filter(|_| target.exists()) else {
                    continue;
                };
                let metadata = fs::symlink_metadata(&target)?;
                if is_link(&metadata) || !metadata.is_file() {
                    bail!("refusing non-file or symlink {}", target.display());
                }
                let backup = backup_name(&target);
                fs::rename(&target, &backup)
                    .with_context(|| format!("back up {}", target.display()))?;
                swapped.push((target.clone(), backup));
                let mut input = fs::File::open(source)?;
                let mut output = crate::install_windows::create_protected_file(&target, true)
                    .with_context(|| format!("create {}", target.display()))?;
                std::io::copy(&mut input, &mut output)
                    .with_context(|| format!("install {}", target.display()))?;
                output.sync_all()?;
            }
        }
        if swapped.is_empty() {
            bail!("no installed Sentinel binaries found");
        }
        if running {
            start_service("ThroneSentinel")?;
            wait_for_pipe(cfg)?;
        }
        if headless {
            start_service("ThroneHeadless")?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        if headless {
            stop_service("ThroneHeadless").context("stop Throne before Sentinel rollback")?;
        }
        if running {
            stop_service("ThroneSentinel").with_context(|| format!("stop failed Sentinel update before restoring backups (original error: {error:#})"))?;
        }
        restore_binaries(&swapped).context("restore Sentinel binaries after failed update")?;
        if running {
            start_service("ThroneSentinel").context("restart Sentinel after rollback")?;
        }
        if headless {
            start_service("ThroneHeadless").context("restart Throne after rollback")?;
        }
        bail!("Sentinel update rolled back: {error:#}");
    }
    if !old_trays.is_empty()
        && let Some(path) = dirs
            .iter()
            .map(|dir| dir.join("throne-sentinel-tray.exe"))
            .find(|path| path.is_file())
    {
        let mut all_exited = true;
        for tray in &old_trays {
            // SAFETY: Each handle identifies an old tray in this session and installation directory.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let terminated = unsafe { TerminateProcess(tray.0, 0) };
            let terminate_error = (terminated == 0).then(std::io::Error::last_os_error);
            // SAFETY: The handle stays open and was opened with PROCESS_SYNCHRONIZE.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let wait = unsafe { WaitForSingleObject(tray.0, 3000) };
            match wait {
                WAIT_OBJECT_0 => continue,
                WAIT_TIMEOUT => match terminate_error {
                    Some(error) => eprintln!("Could not close the previous tray: {error}"),
                    None => eprintln!("Timed out waiting for the previous tray to exit"),
                },
                _ => eprintln!(
                    "Could not wait for the previous tray: {}",
                    std::io::Error::last_os_error()
                ),
            }
            all_exited = false;
        }
        if all_exited
            && let Err(error) = crate::install_windows::launch_desktop_process(&path, None)
        {
            eprintln!("Updated tray could not start: {error:#}");
        }
    }
    for (_, backup) in &swapped {
        match fs::remove_file(backup) {
            Ok(()) => {}
            Err(err) if matches!(err.raw_os_error(), Some(5 | 32 | 33)) => {
                if let Err(delete_err) = crate::install_windows::delete_after_reboot(backup) {
                    eprintln!(
                        "Warning: could not schedule backup {} for deletion after reboot: {delete_err}",
                        backup.display()
                    );
                }
            }
            Err(err) => eprintln!(
                "Warning: could not remove previous Sentinel backup {}: {err}",
                backup.display()
            ),
        }
    }
    Ok(())
}
