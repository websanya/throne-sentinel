use anyhow::{Context, Result, bail};
use sentinel_api::{ThroneClient, probe_egress_for_config};
use sentinel_core::{ControlRequest, DaemonStatus, SentinelConfig};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
pub(crate) fn service_running(name: &str) -> Result<Option<bool>> {
    match open_service(name, SERVICE_QUERY_STATUS)? {
        Some(service) => Ok(Some(query_state(&service)? == SERVICE_RUNNING)),
        None => Ok(None),
    }
}

pub fn run_verify(cfg: &SentinelConfig) -> Result<()> {
    let mut failures = Vec::new();
    let status = ThroneClient::from_config(cfg).and_then(|client| client.status());
    if let Err(error) = &status {
        failures.push(format!("Throne API: {error}"));
    }
    if DaemonStatus::load(&cfg.sentinel.status_file).is_none() {
        failures.push(format!("missing status file: {}", cfg.sentinel.status_file));
    }
    match ping_pipe(cfg, Instant::now() + Duration::from_secs(5)) {
        Ok(response) if response.ok => {}
        Ok(_) => failures.push("daemon ping failed".to_string()),
        Err(error) => failures.push(format!("daemon ping: {error}")),
    }
    for (name, required) in [("ThroneSentinel", true), ("ThroneHeadless", false)] {
        match service_running(name) {
            Ok(state) => {
                println!(
                    "{name}: {}",
                    match state {
                        Some(true) => "running",
                        Some(false) => "stopped",
                        None => "not installed",
                    }
                );
                if required && state != Some(true) {
                    failures.push(format!("{name} service is not running"));
                }
            }
            Err(error) => failures.push(format!("{name} service: {error}")),
        }
    }
    let egress = probe_egress_for_config(cfg, status.as_ref().ok());
    if !egress.ok && !egress.offline {
        failures.push(format!("egress: {}", egress.error.unwrap_or_default()));
    }
    if !failures.is_empty() {
        bail!("verification failed: {}", failures.join("; "));
    }
    println!("Throne, Sentinel service, and control pipe are available.");
    Ok(())
}

use crate::daemon_ipc::{invoke_elevated_self, is_root, send_control_request};
use sentinel_fw::{FirewallBackend, windows_wfp::WindowsWfpBackend};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::*;

const BIN_DIR: &str = r"C:\Program Files\Throne Sentinel\bin";
const DATA_DIR: &str = r"C:\ProgramData\Throne Sentinel";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct ServiceHandle(SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: The handle is owned by this wrapper and closed exactly once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Result<ServiceHandle> {
    // SAFETY: Null names select the local service manager.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error()).context("open service manager");
    }
    Ok(ServiceHandle(handle))
}

fn open_service(name: &str, access: u32) -> Result<Option<ServiceHandle>> {
    let mgr = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: The service name is a terminated UTF-16 string and the manager handle is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { OpenServiceW(mgr.0, wide(name).as_ptr(), access) };
    if handle.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(error).with_context(|| format!("open service {name}"));
    }
    Ok(Some(ServiceHandle(handle)))
}

fn query_state(service: &ServiceHandle) -> Result<u32> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: The service handle and status output are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(std::io::Error::last_os_error()).context("query service status");
    }
    Ok(status.dwCurrentState)
}

pub(crate) fn set_service_start(name: &str, automatic: bool) -> Result<()> {
    let service = open_service(name, SERVICE_CHANGE_CONFIG)?.context("service not installed")?;
    // SAFETY: Null optional arguments leave the service configuration unchanged.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ok = unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            if automatic {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            },
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("configure {name}"));
    }
    Ok(())
}

pub(crate) fn start_service(name: &str) -> Result<()> {
    start_service_tracked(name, &mut false)
}

fn start_service_tracked(name: &str, started: &mut bool) -> Result<()> {
    let service = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS)?
        .context("service not installed")?;
    // SAFETY: Service handle is valid; no service arguments are supplied.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(error).with_context(|| format!("start {name}"));
        }
    } else {
        *started = true;
    }
    wait_service(&service, SERVICE_RUNNING, name)
}

pub(crate) fn stop_service(name: &str) -> Result<()> {
    let Some(service) = open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    let mut status = SERVICE_STATUS::default();
    // SAFETY: Service handle and status output are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            return Err(error).with_context(|| format!("stop {name}"));
        }
    }
    wait_service(&service, SERVICE_STOPPED, name)
}

fn wait_service(service: &ServiceHandle, target: u32, name: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if query_state(service)? == target {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!("timed out waiting for {name} service")
}

fn ping_pipe(cfg: &SentinelConfig, deadline: Instant) -> Result<sentinel_core::ControlResponse> {
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    let name = wide(&cfg.sentinel.control_socket);
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(500);
    if timeout == 0 {
        bail!("timed out waiting for control pipe");
    }
    // SAFETY: The pipe name is a valid null-terminated UTF-16 string.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { WaitNamedPipeW(name.as_ptr(), timeout as u32) } == 0 {
        return Err(std::io::Error::last_os_error()).context("wait for control pipe");
    }
    crate::daemon_ipc::send_control_request_until(
        &cfg.sentinel.control_socket,
        &ControlRequest::Ping,
        deadline,
    )
}

pub(crate) fn wait_for_pipe(cfg: &SentinelConfig) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(resp) = ping_pipe(cfg, deadline)
            && resp.ok
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!("Sentinel control pipe did not respond")
}

fn is_throne_core_image(image: &Path) -> bool {
    if let Some(parent) = image.parent() {
        if parent.join("Throne.exe").is_file() {
            return true;
        }
        if parent
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("core"))
            && parent
                .parent()
                .is_some_and(|grand| grand.join("Throne.exe").is_file())
        {
            return true;
        }
    }
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        let prefix = PathBuf::from(program_files)
            .join("Throne Core")
            .to_string_lossy()
            .to_ascii_lowercase();
        let text = image.to_string_lossy().to_ascii_lowercase();
        if let Some(rest) = text.strip_prefix(&prefix)
            && (rest.is_empty() || rest.starts_with('\\'))
        {
            return true;
        }
    }
    false
}

pub(crate) fn wait_for_throne_exit(timeout_secs: u64) -> Result<()> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        // SAFETY: The snapshot and process handles are closed after use; output buffers are sized.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let running = unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error()).context("snapshot processes");
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut present = Process32FirstW(snapshot, &mut entry) != 0;
            let mut error = if present {
                None
            } else {
                Some(std::io::Error::last_os_error())
            };
            let mut found = false;
            while present {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if name.eq_ignore_ascii_case("Throne.exe")
                    || name.eq_ignore_ascii_case("ThroneCore.exe")
                {
                    found = true;
                    break;
                }
                if name.eq_ignore_ascii_case("Core.exe") {
                    let process =
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                    if !process.is_null() {
                        let mut buffer = vec![0u16; 32768];
                        let mut size = buffer.len() as u32;
                        let is_throne_core =
                            QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size)
                                != 0
                                && is_throne_core_image(&PathBuf::from(String::from_utf16_lossy(
                                    &buffer[..size as usize],
                                )));
                        CloseHandle(process);
                        if is_throne_core {
                            found = true;
                            break;
                        }
                    }
                }
                present = Process32NextW(snapshot, &mut entry) != 0;
                if !present {
                    error = Some(std::io::Error::last_os_error());
                }
            }
            CloseHandle(snapshot);
            if let Some(error) = error
                && error.raw_os_error()
                    != Some(windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES as i32)
            {
                return Err(error).context("enumerate processes");
            }
            found
        };
        if !running {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("Throne processes did not exit");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

pub(crate) fn protect_tmp(path: &Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    if std::fs::symlink_metadata(path)?.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        bail!(
            "refusing reparse point at staging directory {}",
            path.display()
        );
    }
    let path = wide(&path.to_string_lossy());
    let sddl = wide("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    // SAFETY: The descriptor is created from valid SDDL, used with a valid path, and freed once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("parse staging ACL");
        }
        if descriptor.is_null() {
            bail!("staging security descriptor is null");
        }
        let ok = SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 {
            return Err(error).context("protect staging directory");
        }
    }
    Ok(())
}

fn install_service(name: &str, command: &str, dependencies: &[&str], delays: &[u32]) -> Result<()> {
    let mgr = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let name_w = wide(name);
    let command_w = wide(command);
    let mut deps: Vec<u16> = dependencies
        .iter()
        .flat_map(|d| d.encode_utf16().chain(Some(0)))
        .collect();
    deps.push(0);
    // SAFETY: All strings are terminated, dependencies are double-terminated, and handles are owned.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut handle = CreateServiceW(
            mgr.0,
            name_w.as_ptr(),
            name_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            deps.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        );
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error()
                != Some(windows_sys::Win32::Foundation::ERROR_SERVICE_EXISTS as i32)
            {
                return Err(error).with_context(|| format!("create {name} service"));
            }
            handle = OpenServiceW(mgr.0, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if handle.is_null() {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("open {name} service"));
            }
            let service = ServiceHandle(handle);
            if ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                deps.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("update {name} service"));
            }
            configure_recovery(&service, delays)?;
        } else {
            let service = ServiceHandle(handle);
            configure_recovery(&service, delays)?;
        }
    }
    Ok(())
}

fn configure_recovery(service: &ServiceHandle, delays: &[u32]) -> Result<()> {
    let mut actions: Vec<SC_ACTION> = delays
        .iter()
        .map(|delay| SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: *delay,
        })
        .collect();
    let config = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    // SAFETY: Both configuration structures and their action buffers remain valid during the calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&config as *const SERVICE_FAILURE_ACTIONSW).cast(),
        ) == 0
            || ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
            ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("configure service recovery");
        }
    }
    Ok(())
}

fn delete_service(name: &str) -> Result<()> {
    let Some(service) = open_service(name, windows_sys::Win32::Storage::FileSystem::DELETE)? else {
        return Ok(());
    };
    // SAFETY: The service handle is valid and has DELETE access.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("delete {name} service"));
    }
    Ok(())
}

fn throne_exe(cfg: &SentinelConfig) -> PathBuf {
    let path = PathBuf::from(&cfg.throne.app_path);
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        path
    } else {
        path.join("Throne.exe")
    }
}

fn protected_throne_dir() -> PathBuf {
    sentinel_core::config::windows_program_files_dir().join("Throne")
}

fn explicit_config_user(path: &Path) -> Result<Option<String>> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
    let val: toml::Value =
        toml::from_str(&raw).with_context(|| format!("parse config {}", path.display()))?;
    let Some(user_val) = val.get("sentinel").and_then(|s| s.get("user")) else {
        return Ok(None);
    };
    let Some(raw_user) = user_val.as_str() else {
        bail!("sentinel.user in {} must be a string", path.display());
    };
    let user = raw_user.trim();
    if user.is_empty() {
        return Ok(None);
    }
    if user.eq_ignore_ascii_case("SYSTEM")
        || user.eq_ignore_ascii_case("root")
        || !sentinel_core::config::is_safe_username(user)
    {
        bail!("invalid sentinel.user '{user}' in {}", path.display());
    }
    Ok(Some(user.to_string()))
}

fn is_allowed_runtime_root_file(name: &str) -> Option<bool> {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "throne.exe" | "thronecore.exe" | "core.exe" | "sing-box.exe" | "xray.exe" | "updater.exe"
    ) || lower.ends_with(".dll")
    {
        Some(true)
    } else if lower == "qt.conf" || lower.ends_with(".qm") {
        Some(false)
    } else {
        None
    }
}

fn is_allowed_runtime_subdir_file(subdir: &str, name: &str) -> Option<bool> {
    let dir = subdir.to_ascii_lowercase();
    let lower = name.to_ascii_lowercase();
    match dir.as_str() {
        "core" => {
            if matches!(
                lower.as_str(),
                "thronecore.exe" | "core.exe" | "sing-box.exe" | "xray.exe"
            ) || lower.ends_with(".dll")
            {
                Some(true)
            } else {
                None
            }
        }
        "rule-sets" => {
            if [".srs", ".db", ".dat", ".json", ".mmdb"]
                .iter()
                .any(|ext| lower.ends_with(ext))
            {
                Some(false)
            } else {
                None
            }
        }
        "platforms" | "styles" | "iconengines" | "imageformats" | "tls" | "networkinformation"
        | "generic" | "bearer" => {
            if lower.ends_with(".dll") {
                Some(true)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_allowed_runtime_subdir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "core"
            | "rule-sets"
            | "platforms"
            | "styles"
            | "iconengines"
            | "imageformats"
            | "tls"
            | "networkinformation"
            | "generic"
            | "bearer"
    )
}

fn is_valid_throne_source_dir(dir: &Path) -> bool {
    dir.join("Throne.exe").is_file()
        && (dir.join("ThroneCore.exe").is_file()
            || dir.join("core").join("ThroneCore.exe").is_file()
            || dir.join("Core.exe").is_file()
            || dir.join("core").join("Core.exe").is_file())
}

pub(crate) fn find_user_throne_dir(user: &str) -> Option<PathBuf> {
    if !sentinel_core::config::is_safe_username(user) || user.eq_ignore_ascii_case("SYSTEM") {
        return None;
    }
    let candidates =
        if let Some(profile) = sentinel_core::windows_trust::resolve_user_profile_dir(user) {
            [
                profile.join("AppData").join("Roaming").join("Throne"),
                profile
                    .join("AppData")
                    .join("Local")
                    .join("Programs")
                    .join("Throne"),
            ]
        } else {
            let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
            let drive = drive.trim_end_matches(['\\', '/']);
            [
                PathBuf::from(format!(r"{drive}\Users\{user}\AppData\Roaming\Throne")),
                PathBuf::from(format!(
                    r"{drive}\Users\{user}\AppData\Local\Programs\Throne"
                )),
            ]
        };
    candidates
        .into_iter()
        .find(|candidate| candidate.join("Throne.exe").is_file())
}

struct StagedRuntime {
    path: PathBuf,
    armed: bool,
}

impl StagedRuntime {
    fn remove(&mut self) -> Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                Err(err).with_context(|| format!("remove staged runtime {}", self.path.display()))
            }
        }
    }
}

impl Drop for StagedRuntime {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn pin_directory_no_reparse(path: &Path) -> Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING,
    };
    let name = wide(&path.to_string_lossy());
    // SAFETY: `name` is NUL-terminated; FILE_LIST_DIRECTORY enforces omitted FILE_SHARE_DELETE on NTFS.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("pin directory {}", path.display()));
    }
    // SAFETY: CreateFileW returned a newly owned handle.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        GetFileInformationByHandle(
            std::os::windows::io::AsRawHandle::as_raw_handle(&handle),
            &mut info,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect directory {}", path.display()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        bail!("expected directory at {}", path.display());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("refusing reparse point at {}", path.display());
    }
    Ok(handle)
}

fn normalized_final_handle_path(
    raw_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<String> {
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `raw_handle` is live and `buf` holds `buf.len()` writable UTF-16 code units.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let len =
            unsafe { GetFinalPathNameByHandleW(raw_handle, buf.as_mut_ptr(), buf.len() as u32, 0) }
                as usize;
        if len == 0 {
            return Err(std::io::Error::last_os_error())
                .context("resolve final path for pinned handle");
        }
        if len < buf.len() {
            let text = String::from_utf16_lossy(&buf[..len]);
            let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
            return Ok(stripped.trim_end_matches(['\\', '/']).to_ascii_lowercase());
        }
        buf.resize(len + 1, 0);
    }
}

fn pin_ancestors_no_reparse(path: &Path) -> Result<Vec<std::os::windows::io::OwnedHandle>> {
    let mut ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors.reverse();
    let mut handles = Vec::with_capacity(ancestors.len());
    for dir in ancestors {
        handles.push(pin_directory_no_reparse(dir)?);
    }
    Ok(handles)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn copy_allowlisted_file(
    src_path: &Path,
    dst_path: &Path,
    executable: bool,
    expected_final_path: &str,
    hash_label: Option<&str>,
) -> Result<Option<(String, String)>> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };
    let mut input = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(src_path)
        .with_context(|| format!("open {}", src_path.display()))?;
    let meta = input.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!(
            "refusing non-file or reparse point at {}",
            src_path.display()
        );
    }
    let actual_final_path = normalized_final_handle_path(input.as_raw_handle())?;
    if actual_final_path != expected_final_path {
        bail!(
            "source file final path mismatch for {} (expected {}, got {})",
            src_path.display(),
            expected_final_path,
            actual_final_path
        );
    }
    let mut output = create_protected_file(dst_path, executable)
        .with_context(|| format!("create {}", dst_path.display()))?;
    let mut hasher = hash_label.map(|_| Sha256::new());
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = input
            .read(&mut buf)
            .with_context(|| format!("read {}", src_path.display()))?;
        if n == 0 {
            break;
        }
        output
            .write_all(&buf[..n])
            .with_context(|| format!("write {}", dst_path.display()))?;
        if let Some(h) = &mut hasher {
            h.update(&buf[..n]);
        }
    }
    output.sync_all()?;
    Ok(hash_label
        .zip(hasher)
        .map(|(label, h)| (label.to_string(), hex_lower(&h.finalize()))))
}

fn copy_runtime_tree(src: &Path, dst: &Path) -> Result<Vec<(String, String)>> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    let pinned_roots = pin_ancestors_no_reparse(src)?;
    let expected_src_root = normalized_final_handle_path(
        pinned_roots
            .last()
            .context("missing pinned runtime source root")?
            .as_raw_handle(),
    )?;
    let mut subdir_guards = Vec::new();
    let mut hashes = Vec::new();
    create_protected_data_dir(dst)?;
    for entry in std::fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let src_path = entry.path();
        let dst_path = dst.join(&name_os);
        let meta = std::fs::symlink_metadata(&src_path)?;
        if meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            continue;
        }
        if meta.is_file() {
            if let Some(executable) = is_allowed_runtime_root_file(&name) {
                let expected_file = format!(r"{expected_src_root}\{}", name.to_ascii_lowercase());
                let label = executable.then(|| name.to_string());
                if let Some(digest) = copy_allowlisted_file(
                    &src_path,
                    &dst_path,
                    executable,
                    &expected_file,
                    label.as_deref(),
                )? {
                    hashes.push(digest);
                }
            }
        } else if meta.is_dir() && is_allowed_runtime_subdir(&name) {
            subdir_guards.push(pin_directory_no_reparse(&src_path)?);
            create_protected_data_dir(&dst_path)?;
            for sub_entry in std::fs::read_dir(&src_path)
                .with_context(|| format!("read {}", src_path.display()))?
            {
                let sub_entry = sub_entry?;
                let sub_name_os = sub_entry.file_name();
                let sub_name = sub_name_os.to_string_lossy();
                let sub_src = sub_entry.path();
                let sub_dst = dst_path.join(&sub_name_os);
                let sub_meta = std::fs::symlink_metadata(&sub_src)?;
                if !sub_meta.is_file()
                    || sub_meta.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        != 0
                {
                    continue;
                }
                if let Some(executable) = is_allowed_runtime_subdir_file(&name, &sub_name) {
                    let rel = format!("{name}/{sub_name}");
                    let expected_file = format!(
                        r"{expected_src_root}\{}\{}",
                        name.to_ascii_lowercase(),
                        sub_name.to_ascii_lowercase()
                    );
                    let label = executable.then_some(rel.as_str());
                    if let Some(digest) = copy_allowlisted_file(
                        &sub_src,
                        &sub_dst,
                        executable,
                        &expected_file,
                        label,
                    )? {
                        hashes.push(digest);
                    }
                }
            }
        }
    }
    hashes.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(hashes)
}

fn write_protected_config_bytes(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let tmp = path.with_extension(format!("toml.tmp.{}", std::process::id()));
    if tmp.exists() {
        let _ = std::fs::remove_file(&tmp);
    }
    let write_res = (|| -> Result<()> {
        let mut file = create_protected_file(&tmp, false)?;
        file.write_all(body)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let tmp_w = wide(&tmp.to_string_lossy());
    let dst_w = wide(&path.to_string_lossy());
    // SAFETY: Both paths are NUL-terminated UTF-16 strings; replaces atomically on NTFS.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replace {}", path.display()));
    }
    Ok(())
}

fn write_protected_config(path: &Path, cfg: &SentinelConfig) -> Result<()> {
    let body = toml::to_string_pretty(cfg)?;
    write_protected_config_bytes(path, body.as_bytes())
}

fn ensure_protected_headless_runtime(
    cfg: &mut SentinelConfig,
    config_file: &Path,
    yes: bool,
) -> Result<(Option<StagedRuntime>, bool)> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, MoveFileExW};

    let protected_dir = protected_throne_dir();
    let protected_str = protected_dir.to_string_lossy();
    let protected_norm = protected_str
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let current_exe = throne_exe(cfg);
    let current_parent_is_protected = current_exe.parent().is_some_and(|p| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .eq_ignore_ascii_case(&protected_norm)
    });
    if current_exe.is_file()
        && current_parent_is_protected
        && let Err(err) = ensure_throne_executables_not_user_writable(cfg)
    {
        bail!(
            "{} has untrusted ownership or writable ACLs ({err}); inspect or reinstall it as administrator before running install --with-headless",
            protected_dir.display()
        );
    }
    let src_dir = if !current_exe.is_file() {
        find_user_throne_dir(&cfg.sentinel.user)
    } else if ensure_throne_executables_not_user_writable(cfg).is_err() {
        current_exe.parent().map(Path::to_path_buf)
    } else {
        None
    };
    let Some(src_dir) = src_dir else {
        return Ok((None, false));
    };
    if !is_valid_throne_source_dir(&src_dir) {
        bail!(
            "refusing to stage incomplete or non-Throne directory {} (expected Throne.exe and ThroneCore.exe or Core.exe at the root or under core/)",
            src_dir.display()
        );
    }
    if protected_dir.exists() {
        if !protected_dir.join("Throne.exe").is_file() {
            bail!(
                "refusing to overwrite existing directory {} while staging protected Throne runtime from {}",
                protected_dir.display(),
                src_dir.display()
            );
        }
        bail!(
            "Throne at {} is not admin-protected and {} already exists; set throne.app_path to {} or remove it first",
            src_dir.display(),
            protected_dir.display(),
            protected_dir.display()
        );
    }
    let caller_sid = sentinel_core::windows_trust::current_process_user_sid()?;
    let owner_sid = sentinel_core::windows_trust::resolve_local_user_sid(&cfg.sentinel.user)?;
    let _parent_guard = sentinel_core::windows_trust::validate_parent_path(&protected_dir)?;
    let staging_dir =
        protected_dir.with_file_name(format!("Throne.staging-{}", std::process::id()));
    if let Ok(meta) = std::fs::symlink_metadata(&staging_dir) {
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("refusing reparse point at {}", staging_dir.display());
        }
        std::fs::remove_dir_all(&staging_dir)
            .with_context(|| format!("clean stale staging directory {}", staging_dir.display()))?;
    }
    create_protected_data_dir(&staging_dir)?;
    let mut staged = StagedRuntime {
        path: staging_dir.clone(),
        armed: true,
    };
    println!(
        "Staging allowlisted Throne runtime from {} (account {}) to {} for ThroneHeadless...",
        src_dir.display(),
        cfg.sentinel.user,
        protected_dir.display()
    );
    let hashes = copy_runtime_tree(&src_dir, &staging_dir)?;
    if !staging_dir.join("Throne.exe").is_file() {
        bail!(
            "staged runtime in {} is missing Throne.exe",
            staging_dir.display()
        );
    }
    for (name, digest) in &hashes {
        println!("Staged {name} SHA-256: {digest}");
    }
    println!(
        "Note: staged files come from a user-writable directory and are not authenticated against a signed manifest."
    );
    if !yes {
        use std::io::{IsTerminal, Write};
        let same_user = sentinel_core::windows_trust::sids_equal(&caller_sid, &owner_sid);
        let interactive_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if same_user && interactive_tty {
            print!(
                "Promote staged runtime into {} for LocalSystem service ThroneHeadless? [y/N]: ",
                protected_dir.display()
            );
            std::io::stdout().flush()?;
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            let trimmed = answer.trim().to_ascii_lowercase();
            if trimmed != "y" && trimmed != "yes" {
                bail!("aborted staging user-writable Throne runtime");
            }
        } else {
            bail!(
                "refusing to promote user-writable Throne runtime from {} (account '{}') into LocalSystem service without --yes; review the printed SHA-256 digests and re-run 'throne-sentinel install --with-headless --yes', or install Throne directly into {}",
                src_dir.display(),
                cfg.sentinel.user,
                protected_dir.display()
            );
        }
    }
    let src_w = wide(&staging_dir.to_string_lossy());
    let dst_w = wide(&protected_str);
    // SAFETY: Both paths are NUL-terminated; flag 0 fails closed if destination appeared concurrently.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } == 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "move staged runtime {} to {}",
                staging_dir.display(),
                protected_dir.display()
            )
        });
    }
    staged.path = protected_dir.clone();
    let normalized_current = cfg
        .throne
        .app_path
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let mut config_rewritten = false;
    if normalized_current != protected_norm {
        cfg.throne.app_path = protected_str.into_owned();
        write_protected_config(config_file, cfg)?;
        config_rewritten = true;
    }
    Ok((Some(staged), config_rewritten))
}

unsafe fn token_user_account(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(String, String, Vec<u8>, bool)> {
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountSidW, TOKEN_USER, TokenUser,
    };
    let mut size = 0;
    // SAFETY: Caller passed a valid token opened with TOKEN_QUERY; buffer is aligned for TOKEN_USER.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
        if size == 0 {
            return Err(std::io::Error::last_os_error()).context("query token size");
        }
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("query token user");
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if sid.is_null() || IsValidSid(sid) == 0 {
            bail!("token user SID is invalid");
        }
        let sid_len = GetLengthSid(sid) as usize;
        if sid_len == 0 || sid_len > buffer.len() * std::mem::size_of::<usize>() {
            bail!("token user SID length is out of range");
        }
        let sid_bytes = std::slice::from_raw_parts(sid.cast::<u8>(), sid_len).to_vec();
        let is_service = sentinel_core::windows_trust::is_service_well_known_sid(sid);
        let (mut name_len, mut domain_len, mut kind) = (0, 0, 0);
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        );
        if name_len == 0 {
            return Err(std::io::Error::last_os_error()).context("query account name size");
        }
        let mut name = vec![0u16; name_len as usize];
        let mut domain = vec![0u16; domain_len as usize];
        if LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("resolve account name");
        }
        Ok((
            String::from_utf16_lossy(&name[..name_len as usize]),
            String::from_utf16_lossy(&domain[..domain_len as usize]),
            sid_bytes,
            is_service,
        ))
    }
}

enum ExplorerLookup {
    None,
    Unique((String, String)),
    Ambiguous(String),
}

fn explorer_session_account() -> ExplorerLookup {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenSessionId};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    let expected_explorer =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
            .join("explorer.exe")
            .to_string_lossy()
            .to_ascii_lowercase();
    // SAFETY: Snapshot and opened process/token handles are closed before return.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return ExplorerLookup::Ambiguous(
                "cannot enumerate running processes to detect desktop user".to_string(),
            );
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut present = Process32FirstW(snapshot, &mut entry) != 0;
        let mut found: Option<(String, String, Vec<u8>)> = None;
        while present {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if exe.eq_ignore_ascii_case("explorer.exe") {
                let proc_handle =
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if proc_handle.is_null() {
                    CloseHandle(snapshot);
                    return ExplorerLookup::Ambiguous(format!(
                        "cannot inspect explorer.exe process {}; pass --config with sentinel.user set",
                        entry.th32ProcessID
                    ));
                }
                let mut image_buf = vec![0u16; 1024];
                let mut image_len = image_buf.len() as u32;
                let has_image = QueryFullProcessImageNameW(
                    proc_handle,
                    0,
                    image_buf.as_mut_ptr(),
                    &mut image_len,
                ) != 0;
                if !has_image {
                    CloseHandle(proc_handle);
                    CloseHandle(snapshot);
                    return ExplorerLookup::Ambiguous(format!(
                        "cannot query image path for explorer.exe process {}; pass --config with sentinel.user set",
                        entry.th32ProcessID
                    ));
                }
                let image_path =
                    String::from_utf16_lossy(&image_buf[..image_len as usize]).to_ascii_lowercase();
                let image_norm = image_path.strip_prefix(r"\\?\").unwrap_or(&image_path);
                if image_norm != expected_explorer {
                    CloseHandle(proc_handle);
                    present = Process32NextW(snapshot, &mut entry) != 0;
                    continue;
                }
                let mut token = std::ptr::null_mut();
                let opened = OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) != 0;
                CloseHandle(proc_handle);
                if !opened {
                    CloseHandle(snapshot);
                    return ExplorerLookup::Ambiguous(format!(
                        "cannot open token for explorer.exe process {}; pass --config with sentinel.user set",
                        entry.th32ProcessID
                    ));
                }
                let mut session_id = 0u32;
                let mut ret = 0u32;
                let has_session = GetTokenInformation(
                    token,
                    TokenSessionId,
                    (&mut session_id as *mut u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                    &mut ret,
                ) != 0;
                if !has_session {
                    CloseHandle(token);
                    CloseHandle(snapshot);
                    return ExplorerLookup::Ambiguous(format!(
                        "cannot query session ID for explorer.exe process {}; pass --config with sentinel.user set",
                        entry.th32ProcessID
                    ));
                }
                if session_id == 0 {
                    CloseHandle(token);
                    present = Process32NextW(snapshot, &mut entry) != 0;
                    continue;
                }
                let account = token_user_account(token);
                CloseHandle(token);
                let (name, domain, sid_bytes, is_service) = match account {
                    Ok(acct) => acct,
                    Err(err) => {
                        CloseHandle(snapshot);
                        return ExplorerLookup::Ambiguous(format!(
                            "cannot resolve owner of explorer.exe process {} ({err}); pass --config with sentinel.user set",
                            entry.th32ProcessID
                        ));
                    }
                };
                if !is_service {
                    match &found {
                        None => found = Some((name, domain, sid_bytes)),
                        Some((_, _, prev_sid))
                            if sentinel_core::windows_trust::sids_equal(prev_sid, &sid_bytes) => {}
                        Some(_) => {
                            CloseHandle(snapshot);
                            return ExplorerLookup::Ambiguous(
                                "multiple interactive desktop users are signed in; pass --config with sentinel.user set"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
            present = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        match found {
            Some((name, domain, _)) => ExplorerLookup::Unique((name, domain)),
            None => ExplorerLookup::None,
        }
    }
}

fn desktop_account() -> Result<(String, String)> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    // SAFETY: All Win32 handles are checked and closed cleanly.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        // Tier 1: interactive desktop shell window.
        let shell = GetShellWindow();
        if !shell.is_null() {
            let mut pid = 0;
            if GetWindowThreadProcessId(shell, &mut pid) != 0 {
                let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !process.is_null() {
                    let mut token = std::ptr::null_mut();
                    let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0;
                    CloseHandle(process);
                    if ok {
                        let account = token_user_account(token);
                        CloseHandle(token);
                        if let Ok((name, domain, _, is_service)) = account
                            && !is_service
                        {
                            return Ok((name, domain));
                        }
                    }
                }
            }
        }
        // Tier 2: unique non-Session-0 %SystemRoot%\explorer.exe owner (works over SSH Session 0).
        match explorer_session_account() {
            ExplorerLookup::Unique(account) => return Ok(account),
            ExplorerLookup::Ambiguous(msg) => bail!("{msg}"),
            ExplorerLookup::None => {}
        }
        // Tier 3: current elevated process token (reject service SIDs regardless of Windows locale).
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error()).context("open current process token");
        }
        let account = token_user_account(token);
        CloseHandle(token);
        let (name, domain, _, is_service) = account?;
        if is_service {
            bail!(
                "could not determine desktop user in Session 0; pass --config with sentinel.user set"
            );
        }
        Ok((name, domain))
    }
}

pub(crate) fn launch_gui(cfg: &SentinelConfig) -> Result<()> {
    let exe = throne_exe(cfg);
    let target = if exe.is_file() {
        exe
    } else {
        find_user_throne_dir(&cfg.sentinel.user)
            .map(|dir| dir.join("Throne.exe"))
            .unwrap_or(exe)
    };
    launch_desktop_process(&target, Some(&cfg.sentinel.user))
}

fn find_active_explorer_pid(expected_user: Option<&str>) -> Result<u32> {
    use std::collections::BTreeMap;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenSessionId};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    struct Handle(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: Each handle is valid, owned and closed exactly once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { CloseHandle(self.0) };
        }
    }
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let expected = format!(
        r"{}\explorer.exe",
        system_root.trim_end_matches(['\\', '/'])
    )
    .to_ascii_lowercase();
    let mut groups: BTreeMap<(u32, Vec<u8>), Vec<u32>> = BTreeMap::new();
    // SAFETY: Snapshot, process, and token handles are closed once; output buffers are sized.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error()).context("snapshot processes for explorer");
        }
        let snapshot = Handle(snapshot);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut present = Process32FirstW(snapshot.0, &mut entry) != 0;
        while present {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if name.eq_ignore_ascii_case("explorer.exe") {
                let proc_handle =
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if !proc_handle.is_null() {
                    let proc_handle = Handle(proc_handle);
                    let mut buffer = vec![0u16; 32768];
                    let mut size = buffer.len() as u32;
                    let image_ok = QueryFullProcessImageNameW(
                        proc_handle.0,
                        0,
                        buffer.as_mut_ptr(),
                        &mut size,
                    ) != 0;
                    if image_ok {
                        let image = String::from_utf16_lossy(&buffer[..size as usize]);
                        let normalized = image
                            .strip_prefix(r"\\?\")
                            .unwrap_or(&image)
                            .to_ascii_lowercase();
                        if normalized == expected {
                            let mut token = std::ptr::null_mut();
                            if OpenProcessToken(proc_handle.0, TOKEN_QUERY, &mut token) != 0 {
                                let token = Handle(token);
                                let mut session_id = 0u32;
                                let mut ret_len = 0u32;
                                if GetTokenInformation(
                                    token.0,
                                    TokenSessionId,
                                    (&mut session_id as *mut u32).cast(),
                                    std::mem::size_of::<u32>() as u32,
                                    &mut ret_len,
                                ) != 0
                                    && session_id != 0
                                    && let Ok((account, _, sid_bytes, is_service)) =
                                        token_user_account(token.0)
                                    && !is_service
                                    && expected_user
                                        .is_none_or(|user| account.eq_ignore_ascii_case(user))
                                {
                                    groups
                                        .entry((session_id, sid_bytes))
                                        .or_default()
                                        .push(entry.th32ProcessID);
                                }
                            }
                        }
                    }
                }
            }
            present = Process32NextW(snapshot.0, &mut entry) != 0;
        }
    }
    match groups.len() {
        0 => bail!("desktop shell is unavailable; launch Throne from the desktop session"),
        1 => Ok(groups.into_values().next().unwrap()[0]),
        _ => bail!(
            "multiple active desktop shells detected; launch Throne from the target desktop session"
        ),
    }
}

pub(crate) fn launch_desktop_process(exe: &Path, expected_user: Option<&str>) -> Result<()> {
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_PRIVILEGES,
        TOKEN_QUERY, TokenPrimary,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, GetCurrentProcess, OpenProcess,
        OpenProcessToken, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    struct Handle(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: Each handle is valid, owned and closed exactly once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { CloseHandle(self.0) };
        }
    }
    if !exe.is_file() {
        bail!("Throne executable not found: {}", exe.display());
    }
    let exe_w = wide(&exe.to_string_lossy());
    let mut command = wide(&crate::daemon_ipc::quote_win32_arg(&exe.to_string_lossy()));
    let desktop = wide(r"winsta0\default");
    let cwd_w: Option<Vec<u16>> = exe.parent().map(|parent| wide(&parent.to_string_lossy()));
    // SAFETY: All handles and output buffers are checked and closed; environment is freed after process creation.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let shell = GetShellWindow();
        let pid = if shell.is_null() {
            find_active_explorer_pid(expected_user)?
        } else {
            let mut pid = 0;
            if GetWindowThreadProcessId(shell, &mut pid) == 0 {
                return Err(std::io::Error::last_os_error()).context("identify desktop shell");
            }
            pid
        };
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(std::io::Error::last_os_error()).context("open desktop shell");
        }
        let process = Handle(process);
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_DUPLICATE | TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error()).context("open desktop user token");
        }
        let token = Handle(token);
        let mut current = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut current,
        ) != 0
        {
            let current = Handle(current);
            for name in ["SeIncreaseQuotaPrivilege", "SeImpersonatePrivilege"] {
                let name_w = wide(name);
                let mut privileges = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES::default()],
                };
                if LookupPrivilegeValueW(
                    std::ptr::null(),
                    name_w.as_ptr(),
                    &mut privileges.Privileges[0].Luid,
                ) != 0
                {
                    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                    AdjustTokenPrivileges(
                        current.0,
                        0,
                        &privileges,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        let mut primary = std::ptr::null_mut();
        if DuplicateTokenEx(
            token.0,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("duplicate desktop user token");
        }
        let primary = Handle(primary);
        let mut environment = std::ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, primary.0, 0) == 0 {
            return Err(std::io::Error::last_os_error()).context("create desktop user environment");
        }
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop.as_ptr() as *mut u16,
            ..Default::default()
        };
        let mut child = PROCESS_INFORMATION::default();
        let ok = CreateProcessWithTokenW(
            primary.0,
            0,
            exe_w.as_ptr(),
            command.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT,
            environment,
            cwd_w.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            &startup,
            &mut child,
        );
        let error = std::io::Error::last_os_error();
        DestroyEnvironmentBlock(environment);
        if ok == 0 {
            return Err(error).context("launch Throne as desktop user");
        }
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    Ok(())
}

pub(crate) fn wait_for_api_within(
    cfg: &SentinelConfig,
    timeout: Duration,
) -> Result<sentinel_api::ThroneStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(status) = ThroneClient::from_config(cfg).and_then(|client| client.status()) {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!("Throne API did not become ready")
}

pub(crate) fn wait_for_api(cfg: &SentinelConfig) -> Result<sentinel_api::ThroneStatus> {
    wait_for_api_within(cfg, Duration::from_secs(25))
}

fn elevate(
    cfg: &SentinelConfig,
    command: &str,
    extra: &[&str],
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<bool> {
    if is_root() {
        return Ok(false);
    }
    let mut args = vec![
        command.to_string(),
        "--user".to_string(),
        cfg.sentinel.user.clone(),
    ];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    if let Some(path) = config_path {
        args.insert(0, path.to_string_lossy().to_string());
        args.insert(0, "--config".to_string());
    }
    let output = invoke_elevated_self(&args, gui_auth)?;
    if !output.is_empty() {
        println!("{output}");
    }
    Ok(true)
}

fn disarm(cfg: &SentinelConfig) -> Result<()> {
    if let Ok(client) = ThroneClient::from_config(cfg)
        && client.status().is_ok()
    {
        let kill_switch = client.set_kill_switch(false);
        let tun = client.set_tun(false);
        kill_switch?;
        tun?;
    }
    Ok(())
}

fn disarm_before_cleanup(cfg: &SentinelConfig) {
    if let Err(error) = disarm(cfg) {
        eprintln!("Could not disarm Throne over its API: {error:#}");
    }
}

fn flush_firewall() -> Result<()> {
    let mut firewall = WindowsWfpBackend::new();
    firewall.flush_all()?;
    firewall.flush_native_guards()?;
    firewall.verify_flushed()?;
    Ok(())
}

pub fn run_rollback(cfg: &SentinelConfig) -> Result<()> {
    if !is_root() {
        bail!("run rollback as an elevated administrator");
    }
    disarm_before_cleanup(cfg);
    stop_service("ThroneHeadless")?;
    stop_service("ThroneSentinel")?;
    flush_firewall()
}

pub fn run_unlock_direct(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if elevate(cfg, "unlock-direct", &[], gui_auth, config_path)? {
        return Ok(());
    }
    disarm_before_cleanup(cfg);
    if !matches!(send_control_request(&cfg.sentinel.control_socket, &ControlRequest::PauseDirect), Ok(response) if response.ok)
    {
        stop_service("ThroneHeadless")?;
        stop_service("ThroneSentinel")?;
        flush_firewall()?;
    }
    Ok(())
}

pub fn run_stop_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if elevate(cfg, "stop", &[], gui_auth, config_path)? {
        return Ok(());
    }
    disarm_before_cleanup(cfg);
    let headless_running = service_running("ThroneHeadless")? == Some(true);
    for name in ["ThroneHeadless", "ThroneSentinel"] {
        if service_running(name)?.is_some() {
            set_service_start(name, false)?;
            stop_service(name)?;
        }
    }
    if !headless_running && let Ok(client) = ThroneClient::from_config(cfg) {
        let _ = client.shutdown();
    }
    let wait_res = wait_for_throne_exit(15);
    flush_firewall()?;
    if wait_res.is_ok() {
        let status_path = Path::new(&cfg.sentinel.status_file);
        let trusted_parent = status_path.parent().is_some_and(|parent| {
            let Ok(_guard) = sentinel_core::windows_trust::validate_directory_path(parent) else {
                return false;
            };
            std::fs::canonicalize(parent).ok().is_some_and(|canonical| {
                std::fs::canonicalize(Path::new(DATA_DIR))
                    .ok()
                    .is_some_and(|data| canonical == data)
            })
        });
        if trusted_parent {
            let _ = std::fs::remove_file(status_path);
        }
    }
    wait_res
}

pub fn run_start_daemons(
    cfg: &SentinelConfig,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if elevate(cfg, "start", &[], gui_auth, config_path)? {
        return Ok(());
    }
    set_service_start("ThroneSentinel", true)?;
    start_service("ThroneSentinel")?;
    wait_for_pipe(cfg)?;
    if service_running("ThroneHeadless")?.is_some() {
        let _app_guard = ensure_throne_executables_not_user_writable(cfg)?;
        set_service_start("ThroneHeadless", true)?;
        start_service("ThroneHeadless")?;
        wait_for_api(cfg)?;
    }
    let response = send_control_request(&cfg.sentinel.control_socket, &ControlRequest::Lock)?;
    if !response.ok {
        bail!("daemon failed to arm the guard");
    }
    Ok(())
}

fn retry_throne_api_409<T>(deadline: Instant, mut call: impl FnMut() -> Result<T>) -> Result<T> {
    loop {
        match call() {
            Ok(value) => return Ok(value),
            Err(error)
                if format!("{error:#}").contains("Throne API 409") && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(error) => return Err(error),
        }
    }
}

fn resume_profile(cfg: &SentinelConfig, previous: &sentinel_api::ThroneStatus) -> Result<()> {
    if previous.state != "running" {
        return Ok(());
    }
    let client = ThroneClient::from_config(cfg)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut status = client.status()?;
    while matches!(status.state.as_str(), "starting" | "stopping") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        status = client.status()?;
    }
    let same_profile = previous
        .profile
        .as_ref()
        .is_none_or(|want| status.profile.as_ref().is_some_and(|cur| cur.id == want.id));
    let already_running = status.core && status.state == "running" && same_profile;
    if previous.kill_switch == "armed" {
        retry_throne_api_409(deadline, || client.set_kill_switch(true))?;
    }
    if !already_running {
        if let Some(profile) = &previous.profile {
            retry_throne_api_409(deadline, || client.connect_profile(profile.id, false))?;
        } else {
            retry_throne_api_409(deadline, || client.connect_last(false))?;
        }
    }
    if previous.tun {
        retry_throne_api_409(deadline, || client.set_tun(true))?;
    }
    Ok(())
}

pub fn run_switch_mode(
    cfg: &SentinelConfig,
    target: &str,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    if target != "gui" && target != "headless" {
        bail!("mode must be 'gui' or 'headless'");
    }
    if elevate(cfg, "mode", &[target], gui_auth, config_path)? {
        return Ok(());
    }
    let previous = ThroneClient::from_config(cfg)
        .and_then(|client| client.status())
        .ok();
    if previous
        .as_ref()
        .is_some_and(|status| status.capabilities.headless == (target == "headless"))
    {
        return Ok(());
    }
    let mut api_ready = true;
    let mut gui_offline_notice = false;
    if target == "gui" {
        let headless_snapshot = snapshot_service("ThroneHeadless")?;
        let headless_was_running = service_running("ThroneHeadless")? == Some(true);
        let gui_res = (|| -> Result<bool> {
            if headless_snapshot.is_some() {
                set_service_start("ThroneHeadless", false)?;
                stop_service("ThroneHeadless")?;
            }
            wait_for_throne_exit(15)?;
            allow_user_data_access(cfg)?;
            launch_gui(cfg).context("launch Throne GUI")?;
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut alive = false;
            let mut api_ok = false;
            let mut exit_misses = 0u32;
            while Instant::now() < deadline && !api_ok {
                if let Ok(status) =
                    ThroneClient::from_config(cfg).and_then(|client| client.status())
                    && !status.capabilities.headless
                {
                    api_ok = true;
                    break;
                }
                if wait_for_throne_exit(0).is_ok() {
                    if alive {
                        exit_misses += 1;
                        if exit_misses >= 2 {
                            bail!("Throne GUI exited immediately after launch");
                        }
                    }
                } else {
                    alive = true;
                    exit_misses = 0;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if !api_ok && !alive {
                bail!("Throne GUI exited immediately after launch");
            }
            Ok(api_ok)
        })();
        match gui_res {
            Ok(api_ok) => {
                api_ready = api_ok;
                if !api_ok {
                    gui_offline_notice = true;
                    let notice = "Switched to Throne desktop GUI (local API is off in GUI settings; connect VPN in the Throne window; fail-closed guard remains armed).";
                    crate::daemon_ipc::record_uac_notice(notice);
                    println!("{notice}");
                }
            }
            Err(err) => {
                let mut restore_notes = Vec::new();
                if let Some(snap) = &headless_snapshot
                    && let Err(restore_err) = restore_service("ThroneHeadless", snap)
                {
                    restore_notes.push(format!("restore ThroneHeadless config: {restore_err:#}"));
                }
                if headless_was_running {
                    if let Err(start_err) = start_service("ThroneHeadless") {
                        restore_notes.push(format!("restart ThroneHeadless: {start_err:#}"));
                    } else if let Err(api_err) = wait_for_api(cfg) {
                        restore_notes.push(format!("wait for restored Throne API: {api_err:#}"));
                    } else if let Some(prev) = &previous
                        && let Err(resume_err) = resume_profile(cfg, prev)
                    {
                        restore_notes.push(format!("resume previous VPN profile: {resume_err:#}"));
                    }
                }
                if restore_notes.is_empty() {
                    return Err(err);
                }
                bail!("{err:#}; restore warnings: {}", restore_notes.join("; "));
            }
        }
    } else {
        if !throne_exe(cfg).is_file() {
            bail!(
                "Throne executable not found at {}; run 'throne-sentinel install --with-headless' to stage an admin-protected runtime",
                throne_exe(cfg).display()
            );
        }
        let _app_guard = ensure_throne_executables_not_user_writable(cfg).with_context(|| {
            format!(
                "Throne runtime at {} is not admin-protected; run 'throne-sentinel install --with-headless' first",
                throne_exe(cfg).display()
            )
        })?;
        let headless_state = service_running("ThroneHeadless")?;
        let headless_exists = headless_state.is_some();
        let headless_was_running = headless_state == Some(true);
        let mut gui_stopped = false;
        let switch_res = (|| -> Result<()> {
            if headless_was_running {
                stop_service("ThroneHeadless")?;
            } else if previous.is_some()
                && let Ok(client) = ThroneClient::from_config(cfg)
            {
                let _ = client.shutdown();
                gui_stopped = true;
            }
            wait_for_throne_exit(15)?;
            set_service_start("ThroneHeadless", true)?;
            start_service("ThroneHeadless")?;
            let status = wait_for_api(cfg)?;
            if !status.capabilities.headless {
                bail!("Throne API is not headless");
            }
            Ok(())
        })();
        if let Err(err) = switch_res {
            if headless_exists && !headless_was_running {
                let _ = stop_service("ThroneHeadless");
                let _ = set_service_start("ThroneHeadless", false);
            }
            if gui_stopped {
                let _ = launch_gui(cfg);
            }
            return Err(err);
        }
    }
    if api_ready && let Some(previous) = &previous {
        resume_profile(cfg, previous)?;
    }
    if !gui_offline_notice {
        println!(
            "Switched to Throne {}.",
            if target == "gui" {
                "desktop GUI"
            } else {
                "headless service"
            }
        );
    }
    Ok(())
}

fn registry_integration(install: bool, tray_exists: bool) -> Result<()> {
    use windows_sys::Win32::System::Registry::*;
    fn edit(
        key_path: &str,
        value_name: &str,
        update: impl FnOnce(Option<String>) -> Option<String>,
        value_type: u32,
    ) -> Result<(Option<String>, u32)> {
        let key_name = wide(key_path);
        let value_name = wide(value_name);
        // SAFETY: All strings are terminated, registry buffers have the queried size, and the key is closed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut key = std::ptr::null_mut();
            let result = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                key_name.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut key,
            );
            if result != 0 {
                return Err(std::io::Error::from_raw_os_error(result as i32))
                    .context("open registry key");
            }
            let mut bytes = 0u32;
            let mut kind = 0;
            let result = RegQueryValueExW(
                key,
                value_name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::null_mut(),
                &mut bytes,
            );
            let current = if result == 0 {
                if kind != REG_SZ && kind != REG_EXPAND_SZ {
                    RegCloseKey(key);
                    bail!("registry value has unexpected type");
                }
                let mut data = vec![0u16; (bytes as usize).div_ceil(2)];
                let result = RegQueryValueExW(
                    key,
                    value_name.as_ptr(),
                    std::ptr::null(),
                    &mut kind,
                    data.as_mut_ptr().cast(),
                    &mut bytes,
                );
                if result != 0 {
                    RegCloseKey(key);
                    return Err(std::io::Error::from_raw_os_error(result as i32))
                        .context("read registry value");
                }
                let len = data.iter().position(|c| *c == 0).unwrap_or(data.len());
                Some(String::from_utf16_lossy(&data[..len]))
            } else if result == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND {
                None
            } else {
                RegCloseKey(key);
                return Err(std::io::Error::from_raw_os_error(result as i32))
                    .context("query registry value");
            };
            let previous = current.clone();
            let result = if let Some(value) = update(current) {
                let data = wide(&value);
                RegSetValueExW(
                    key,
                    value_name.as_ptr(),
                    0,
                    value_type,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            } else {
                let result = RegDeleteValueW(key, value_name.as_ptr());
                if result == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND {
                    0
                } else {
                    result
                }
            };
            RegCloseKey(key);
            if result != 0 {
                return Err(std::io::Error::from_raw_os_error(result as i32))
                    .context("write registry value");
            }
            Ok((previous, kind))
        }
    }
    let (previous_path, previous_kind) = edit(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "Path",
        |current| {
            let current = current.unwrap_or_default();
            let mut entries: Vec<&str> = current
                .split(';')
                .filter(|entry| {
                    !entry
                        .trim()
                        .trim_end_matches('\\')
                        .eq_ignore_ascii_case(BIN_DIR)
                })
                .filter(|entry| !entry.is_empty())
                .collect();
            if install {
                entries.push(BIN_DIR);
            }
            Some(entries.join(";"))
        },
        REG_EXPAND_SZ,
    )?;
    let result = edit(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "ThroneSentinelTray",
        |_| {
            if install && tray_exists {
                Some(format!("\"{BIN_DIR}\\throne-sentinel-tray.exe\""))
            } else {
                None
            }
        },
        REG_SZ,
    );
    if let Err(error) = result {
        if let Err(restore_error) = edit(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "Path",
            |_| previous_path,
            previous_kind,
        ) {
            return Err(error).context(format!("also failed to restore PATH: {restore_error}"));
        }
        return Err(error);
    }
    Ok(())
}

struct ServiceConfigSnapshot {
    config: Vec<usize>,
    recovery: Vec<usize>,
    recovery_flag: Vec<usize>,
}

fn snapshot_service(name: &str) -> Result<Option<ServiceConfigSnapshot>> {
    let Some(service) = open_service(name, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };
    fn read(service: &ServiceHandle, level: Option<u32>) -> Result<Vec<usize>> {
        let mut size = 0;
        // SAFETY: The first call requests only the buffer size; the second writes into an aligned buffer of that size.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            match level {
                Some(level) => {
                    QueryServiceConfig2W(service.0, level, std::ptr::null_mut(), 0, &mut size);
                }
                None => {
                    QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &mut size);
                }
            }
            if size == 0 {
                return Err(std::io::Error::last_os_error())
                    .context("query service configuration size");
            }
            let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
            let ok = match level {
                Some(level) => QueryServiceConfig2W(
                    service.0,
                    level,
                    buffer.as_mut_ptr().cast(),
                    size,
                    &mut size,
                ),
                None => QueryServiceConfigW(service.0, buffer.as_mut_ptr().cast(), size, &mut size),
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error()).context("query service configuration");
            }
            Ok(buffer)
        }
    }
    let config = read(&service, None)?;
    // SAFETY: SCM supplies a valid null-terminated account name inside the configuration buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let account = unsafe {
        let ptr = (*config.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()).lpServiceStartName;
        let mut len = 0;
        while !ptr.is_null() && *ptr.add(len) != 0 {
            len += 1;
        }
        if ptr.is_null() {
            String::new()
        } else {
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    };
    if !account.eq_ignore_ascii_case("LocalSystem")
        && !account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
    {
        bail!("existing {name} service uses unsupported account {account}");
    }
    Ok(Some(ServiceConfigSnapshot {
        config,
        recovery: read(&service, Some(SERVICE_CONFIG_FAILURE_ACTIONS))?,
        recovery_flag: read(&service, Some(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG))?,
    }))
}

fn restore_service(name: &str, snapshot: &ServiceConfigSnapshot) -> Result<()> {
    let service = open_service(name, SERVICE_CHANGE_CONFIG | SERVICE_START)?
        .context("service not installed")?;
    // SAFETY: SCM populated the aligned buffers and their pointers; they remain allocated until these calls return.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let config = &*snapshot.config.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if ChangeServiceConfigW(
            service.0,
            config.dwServiceType,
            config.dwStartType,
            config.dwErrorControl,
            config.lpBinaryPathName,
            config.lpLoadOrderGroup,
            std::ptr::null_mut(),
            config.lpDependencies,
            std::ptr::null(),
            std::ptr::null(),
            config.lpDisplayName,
        ) == 0
            || ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                snapshot.recovery.as_ptr().cast(),
            ) == 0
            || ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                snapshot.recovery_flag.as_ptr().cast(),
            ) == 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("restore {name} service configuration"));
        }
    }
    Ok(())
}

struct InstallRollback {
    swapped: Vec<(PathBuf, Option<PathBuf>)>,
    config_path: PathBuf,
    original_config_bytes: Option<Vec<u8>>,
    original_cfg: SentinelConfig,
    staged_runtime: Option<StagedRuntime>,
    app_guard: Option<sentinel_core::windows_trust::TrustGuard>,
    config_guard: Option<sentinel_core::windows_trust::TrustGuard>,
    sentinel_config: Option<ServiceConfigSnapshot>,
    sentinel_running: bool,
    headless_config: Option<ServiceConfigSnapshot>,
    headless_running: bool,
    gui_stopped: bool,
    guard_touched: bool,
    previous: Option<sentinel_api::ThroneStatus>,
    committed: bool,
}

impl Drop for InstallRollback {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut errors = Vec::new();
        for name in ["ThroneHeadless", "ThroneSentinel"] {
            if let Err(error) = stop_service(name) {
                errors.push(error.to_string());
            }
        }
        // Release directory/file handles before deleting staged files or restoring config.toml.
        drop(self.app_guard.take());
        drop(self.config_guard.take());
        if let Some(mut staged) = self.staged_runtime.take()
            && let Err(error) = staged.remove()
        {
            errors.push(error.to_string());
        }
        if let Some(bytes) = &self.original_config_bytes {
            if let Err(error) = write_protected_config_bytes(&self.config_path, bytes) {
                errors.push(format!(
                    "restore config {}: {error}",
                    self.config_path.display()
                ));
            }
        } else if let Err(error) = std::fs::remove_file(&self.config_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(format!(
                "remove created config {}: {error}",
                self.config_path.display()
            ));
        }
        for (destination, backup) in self.swapped.iter().rev() {
            let failed = destination.with_extension(format!("failed.{}", std::process::id()));
            if destination.exists()
                && let Err(error) = std::fs::rename(destination, &failed)
            {
                errors.push(format!("move {} aside: {error}", destination.display()));
                continue;
            }
            if let Some(backup) = backup
                && let Err(error) = std::fs::rename(backup, destination)
            {
                errors.push(format!("restore {}: {error}", destination.display()));
            }
            let _ = std::fs::remove_file(failed);
        }
        for (name, config, running) in [
            (
                "ThroneSentinel",
                self.sentinel_config.as_ref(),
                self.sentinel_running,
            ),
            (
                "ThroneHeadless",
                self.headless_config.as_ref(),
                self.headless_running,
            ),
        ] {
            let result = if let Some(config) = config {
                restore_service(name, config)
                    .and_then(|()| if running { start_service(name) } else { Ok(()) })
            } else {
                delete_service(name)
            };
            if let Err(error) = result {
                errors.push(error.to_string());
            }
        }
        if self.sentinel_config.is_none() && self.guard_touched {
            let mut firewall = WindowsWfpBackend::new();
            if let Err(error) = firewall.flush_all() {
                errors.push(error.to_string());
            }
        }
        if self.gui_stopped {
            let result = launch_gui(&self.original_cfg)
                .and_then(|()| wait_for_api(&self.original_cfg))
                .and_then(|_| {
                    if let Some(previous) = &self.previous {
                        resume_profile(&self.original_cfg, previous)
                    } else {
                        Ok(())
                    }
                });
            if let Err(error) = result {
                errors.push(error.to_string());
            }
        }
        if !errors.is_empty() {
            eprintln!("Installation rollback incomplete: {}", errors.join("; "));
        }
    }
}

pub fn run_install(
    cfg: &SentinelConfig,
    with_headless: bool,
    yes: bool,
    explicit_config: Option<&Path>,
) -> Result<()> {
    if !is_root() {
        bail!("run install as an elevated administrator");
    }
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::fs::canonicalize(std::env::current_exe().context("resolve executable")?)?;
    let source = exe.parent().context("resolve executable directory")?;
    if !source.join("throne-sentineld.exe").is_file() {
        bail!("throne-sentineld.exe must be next to the CLI");
    }
    let bin = Path::new(BIN_DIR);
    let data = Path::new(DATA_DIR);
    let bin_parent = bin.parent().context("binary directory has no parent")?;
    let _bin_ancestors = sentinel_core::windows_trust::validate_parent_path(bin_parent)?;
    create_protected_data_dir(bin_parent)?;
    let _bin_parent_guard = sentinel_core::windows_trust::validate_directory_path(bin_parent)?;
    create_protected_data_dir(bin)?;
    let _bin_guard = sentinel_core::windows_trust::validate_directory_path(bin)?;
    for name in [
        "throne-sentinel.exe",
        "throne-sentineld.exe",
        "throne-sentinel-tray.exe",
    ] {
        let path = bin.join(name);
        if std::fs::symlink_metadata(&path).is_ok() {
            sentinel_core::windows_trust::validate_config_path(&path)?;
        }
    }
    let _parent_guard = sentinel_core::windows_trust::validate_parent_path(data)?;
    create_protected_data_dir(data)?;
    let mut data_guards = vec![sentinel_core::windows_trust::validate_directory_path(data)?];
    for child in ["logs", "tmp"] {
        let path = data.join(child);
        if std::fs::symlink_metadata(&path).is_ok() {
            data_guards.push(sentinel_core::windows_trust::validate_directory_path(
                &path,
            )?);
        }
    }
    let config = data.join("config.toml");
    let existing_config_guard = if std::fs::symlink_metadata(&config).is_ok() {
        Some(sentinel_core::windows_trust::validate_config_path(&config)?)
    } else {
        None
    };
    let original_config_bytes = if existing_config_guard.is_some() {
        Some(
            std::fs::read(&config)
                .with_context(|| format!("snapshot config {}", config.display()))?,
        )
    } else {
        None
    };
    protect_data_dir(data)?;
    std::fs::create_dir_all(data.join("logs"))?;
    let _staging_guard = ensure_private_staging_parent(&data.join("tmp"))?;
    if existing_config_guard.is_none() {
        let mut initial = cfg.clone();
        initial.firewall.interface = "auto".to_string();
        initial.sentinel.user = if let Some(user) = explicit_config
            .map(explicit_config_user)
            .transpose()?
            .flatten()
        {
            user
        } else {
            desktop_account()
                .context("identify the desktop user for the initial configuration")?
                .0
        };
        if !sentinel_core::config::is_safe_username(&initial.sentinel.user) {
            bail!("desktop account name is not supported by sentinel.user");
        }
        use std::io::Write;
        let mut file = create_protected_file(&config, false)?;
        file.write_all(toml::to_string_pretty(&initial)?.as_bytes())?;
    }
    let config_guard = Some(if let Some(guard) = existing_config_guard {
        guard
    } else {
        sentinel_core::windows_trust::validate_config_path(&config)?
    });
    let mut effective = SentinelConfig::load_for_daemon(Some(&config))?;
    let original_cfg = effective.clone();
    let previous = if with_headless {
        ThroneClient::from_config(&effective)
            .and_then(|client| client.status())
            .ok()
    } else {
        None
    };
    let headless_state = service_running("ThroneHeadless")?;
    let sentinel_state = service_running("ThroneSentinel")?;
    let headless_running = headless_state == Some(true);
    let mut rollback = InstallRollback {
        swapped: Vec::new(),
        config_path: config.clone(),
        original_config_bytes,
        original_cfg,
        staged_runtime: None,
        app_guard: None,
        config_guard,
        sentinel_config: snapshot_service("ThroneSentinel")?,
        sentinel_running: sentinel_state == Some(true),
        headless_config: snapshot_service("ThroneHeadless")?,
        headless_running,
        gui_stopped: false,
        guard_touched: false,
        previous: previous.clone(),
        committed: false,
    };
    stop_service("ThroneHeadless")?;
    stop_service("ThroneSentinel")?;
    if with_headless {
        if !headless_running
            && previous.is_some()
            && let Ok(client) = ThroneClient::from_config(&effective)
        {
            client.shutdown()?;
            rollback.gui_stopped = true;
        }
        wait_for_throne_exit(15)?;
        drop(rollback.config_guard.take());
        let (staged, config_rewritten) =
            ensure_protected_headless_runtime(&mut effective, &config, yes)?;
        rollback.staged_runtime = staged;
        rollback.config_guard = Some(sentinel_core::windows_trust::validate_config_path(&config)?);
        if config_rewritten {
            effective = SentinelConfig::load_for_daemon(Some(&config))?;
        }
    }
    let cfg = &effective;
    let throne = throne_exe(cfg);
    if with_headless && !throne.is_file() {
        bail!("Throne executable not found: {}", throne.display());
    }
    if with_headless {
        rollback.app_guard = Some(ensure_throne_executables_not_user_writable(cfg)?);
    }
    for name in [
        "throne-sentinel.exe",
        "throne-sentineld.exe",
        "throne-sentinel-tray.exe",
    ] {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let src = if name == "throne-sentinel.exe" {
            exe.clone()
        } else {
            source.join(name)
        };
        let dst = bin.join(name);
        let mut source_file = match std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&src)
        {
            Ok(file) => file,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && name == "throne-sentinel-tray.exe" =>
            {
                continue;
            }
            Err(error) => return Err(error).with_context(|| format!("open {}", src.display())),
        };
        let metadata = source_file.metadata()?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("refusing non-file or reparse point {}", src.display());
        }
        if std::fs::canonicalize(&src).ok() == std::fs::canonicalize(&dst).ok() {
            continue;
        }
        let prev = bin.join(format!("{name}.prev"));
        if prev.exists() {
            std::fs::remove_file(&prev)?;
        }
        let backup = if dst.exists() {
            std::fs::rename(&dst, &prev)?;
            Some(prev)
        } else {
            None
        };
        rollback.swapped.push((dst.clone(), backup));
        let mut destination_file = create_protected_file(&dst, true)?;
        std::io::copy(&mut source_file, &mut destination_file)
            .with_context(|| format!("install {}", dst.display()))?;
        destination_file.sync_all()?;
    }
    let daemon = bin.join("throne-sentineld.exe");
    let cmd = format!(
        "{} --config {} --service",
        crate::daemon_ipc::quote_win32_arg(&daemon.to_string_lossy()),
        crate::daemon_ipc::quote_win32_arg(&config.to_string_lossy())
    );
    install_service("ThroneSentinel", &cmd, &["BFE"], &[2000, 5000, 10000])?;
    start_service_tracked("ThroneSentinel", &mut rollback.guard_touched)?;
    wait_for_pipe(cfg)?;
    if !with_headless && headless_running {
        let _app_guard = ensure_throne_executables_not_user_writable(cfg)?;
        start_service("ThroneHeadless")?;
        wait_for_api(cfg)?;
    }
    if with_headless {
        let command = format!(
            "{} --config {} --run-throne-service",
            crate::daemon_ipc::quote_win32_arg(&daemon.to_string_lossy()),
            crate::daemon_ipc::quote_win32_arg(&config.to_string_lossy())
        );
        (|| -> Result<()> {
            install_service(
                "ThroneHeadless",
                &command,
                &["ThroneSentinel", "Tcpip"],
                &[3000, 3000, 3000],
            )?;
            start_service("ThroneHeadless")?;
            let status = wait_for_api(cfg)?;
            if !status.capabilities.headless {
                bail!("Throne API is not headless");
            }
            if let Some(previous) = &previous
                && let Err(err) = resume_profile(cfg, previous)
            {
                let msg = format!(
                    "Warning: services installed and guard armed, but could not resume previous VPN profile: {err:#}"
                );
                crate::daemon_ipc::record_uac_notice(&msg);
                eprintln!("{msg}");
            }
            Ok(())
        })()
        .context("headless service installation failed")?;
    }
    registry_integration(true, bin.join("throne-sentinel-tray.exe").is_file())?;
    if let Some(staged) = &mut rollback.staged_runtime {
        staged.armed = false;
    }
    rollback.committed = true;
    for backup in rollback
        .swapped
        .iter()
        .rev()
        .filter_map(|(_, backup)| backup.as_ref())
    {
        if let Err(error) = std::fs::remove_file(backup)
            && matches!(error.raw_os_error(), Some(5 | 32 | 33))
        {
            let _ = delete_after_reboot(backup);
        }
    }
    Ok(())
}

pub fn run_uninstall(
    cfg: &SentinelConfig,
    purge_config: bool,
    gui_auth: bool,
    config_path: Option<&Path>,
) -> Result<()> {
    let extra: &[&str] = if purge_config {
        &["--purge-config"]
    } else {
        &[]
    };
    if elevate(cfg, "uninstall", extra, gui_auth, config_path)? {
        return Ok(());
    }
    run_stop_daemons(cfg, gui_auth, config_path)?;
    delete_service("ThroneHeadless")?;
    delete_service("ThroneSentinel")?;
    registry_integration(false, false)?;
    if !cfg!(feature = "packaged")
        && Path::new(BIN_DIR).exists()
        && std::fs::remove_dir_all(BIN_DIR).is_err()
    {
        let mut deferred = false;
        for entry in std::fs::read_dir(BIN_DIR)? {
            let path = entry?.path();
            if path.is_dir() {
                bail!("cannot remove directory {}", path.display());
            }
            if let Err(error) = std::fs::remove_file(&path) {
                match error.raw_os_error() {
                    Some(5 | 32 | 33) => {
                        delete_after_reboot(&path)?;
                        deferred = true;
                    }
                    _ => {
                        return Err(error).with_context(|| format!("remove {}", path.display()));
                    }
                }
            }
        }
        if deferred {
            delete_after_reboot(Path::new(BIN_DIR))?;
            eprintln!("Running binaries will be removed after Windows restarts.");
        } else {
            std::fs::remove_dir(BIN_DIR)?;
        }
    }
    if purge_config && Path::new(DATA_DIR).exists() {
        std::fs::remove_dir_all(DATA_DIR)?;
    }
    Ok(())
}

fn allow_user_data_access(cfg: &SentinelConfig) -> Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Security::SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
        WRITE_DAC,
    };
    let data = cfg.resolve_windows_throne_data_dir();
    if !data.is_dir() {
        return Ok(());
    }
    let app = throne_exe(cfg);
    let app_dir = app
        .parent()
        .context("missing Throne application directory")?;
    let data_path = std::fs::canonicalize(&data)?;
    let app_path = std::fs::canonicalize(app_dir)?;
    if data_path != app_path
        && (data_path.starts_with(&app_path) || app_path.starts_with(&data_path))
    {
        bail!("refusing to modify data permissions overlapping the Throne application tree");
    }
    let Ok(_parent) = sentinel_core::windows_trust::validate_directory_path(&data) else {
        // A desktop profile already belongs to that user. Do not edit its ACL as administrator.
        return Ok(());
    };
    let config = data.join("config");
    if !config.join("api.key").is_file() && !config.join("throne.db").is_file() {
        return Ok(());
    }
    let pinned_config = pin_ancestors_no_reparse(&config)?;
    let expected_config_final = normalized_final_handle_path(
        pinned_config
            .last()
            .context("missing pinned Throne config directory")?
            .as_raw_handle(),
    )?;
    let path = wide(&config.to_string_lossy());
    if !sentinel_core::config::is_safe_username(&cfg.sentinel.user) {
        bail!("invalid sentinel.user: {}", cfg.sentinel.user);
    }
    let sid_bytes = sentinel_core::windows_trust::resolve_local_user_sid(&cfg.sentinel.user)?;
    let mut sid_words = vec![0u32; sid_bytes.len().div_ceil(std::mem::size_of::<u32>())];
    // SAFETY: `sid_words` owns at least `sid_bytes.len()` u32-aligned bytes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::ptr::copy_nonoverlapping(
            sid_bytes.as_ptr(),
            sid_words.as_mut_ptr().cast::<u8>(),
            sid_bytes.len(),
        );
    }
    // SAFETY: Path is NUL-terminated. Open the directory itself without following a reparse point.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error()).context("open shared Throne config directory");
    }
    // SAFETY: CreateFileW returned a newly owned handle.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is live and info is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("inspect shared Throne config directory");
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        != FILE_ATTRIBUTE_DIRECTORY
    {
        bail!("shared Throne config path must be a directory without reparse points");
    }
    let actual_config_final = normalized_final_handle_path(handle.as_raw_handle())?;
    if actual_config_final != expected_config_final {
        bail!(
            "shared Throne config final path mismatch (expected {}, got {})",
            expected_config_final,
            actual_config_final
        );
    }
    // SAFETY: The handle remains live. Security APIs allocate descriptors and ACLs freed with LocalFree.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        let mut old_acl = std::ptr::null_mut();
        let result = GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_acl,
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result as i32))
                .context("read Throne data ACL");
        }
        if descriptor.is_null() {
            bail!("Throne data security descriptor is null");
        }
        if old_acl.is_null() {
            LocalFree(descriptor);
            return Ok(());
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_GENERIC_READ
                | FILE_GENERIC_WRITE
                | FILE_GENERIC_EXECUTE
                | DELETE,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid_words.as_mut_ptr().cast(),
                ..Default::default()
            },
        };
        let mut new_acl = std::ptr::null_mut();
        let result = SetEntriesInAclW(1, &entry, old_acl, &mut new_acl);
        if result != 0 {
            LocalFree(descriptor);
            return Err(std::io::Error::from_raw_os_error(result as i32))
                .context("grant Throne data access");
        }
        if new_acl.is_null() {
            LocalFree(descriptor);
            bail!("SetEntriesInAclW returned a null Throne data ACL");
        }
        let result = SetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_acl,
            std::ptr::null(),
        );
        LocalFree(new_acl.cast());
        LocalFree(descriptor);
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result as i32))
                .context("update Throne data ACL");
        }
    }
    Ok(())
}

pub(crate) fn delete_after_reboot(path: &Path) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    let path_w = wide(&path.to_string_lossy());
    // SAFETY: The path is null-terminated; a null destination requests deletion after restart.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        MoveFileExW(
            path_w.as_ptr(),
            std::ptr::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("schedule deletion of {}", path.display()));
    }
    Ok(())
}

fn ensure_throne_executables_not_user_writable(
    cfg: &SentinelConfig,
) -> Result<sentinel_core::windows_trust::TrustGuard> {
    sentinel_core::windows_trust::validate_app_tree(
        &throne_exe(cfg),
        &cfg.resolve_windows_throne_data_dir(),
    )
}

pub(crate) fn create_protected_file(path: &Path, executable: bool) -> Result<std::fs::File> {
    let acl = if executable {
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
    } else {
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;BU)"
    };
    create_file_with_acl(path, acl)
}

pub(crate) fn create_file_with_acl(path: &Path, acl: &str) -> Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    };
    let path_w = wide(&path.to_string_lossy());
    let sddl = wide(acl);
    // SAFETY: Security attributes and UTF-16 path remain valid through CreateFileW; ownership of the handle is transferred to File.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("parse config ACL");
        }
        if descriptor.is_null() {
            bail!("config security descriptor is null");
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
        Ok(std::fs::File::from_raw_handle(handle.cast()))
    }
}

fn create_protected_data_dir(path: &Path) -> Result<()> {
    create_directory_with_acl(
        path,
        "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
    )
}

pub(crate) fn create_directory_with_acl(path: &Path, acl: &str) -> Result<()> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let path_w = wide(&path.to_string_lossy());
    let sddl = wide(acl);
    // SAFETY: The security descriptor and attributes are valid for the duration of CreateDirectoryW.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("parse data directory ACL");
        }
        if descriptor.is_null() {
            bail!("data directory security descriptor is null");
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(path_w.as_ptr(), &attributes);
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0
            && error.raw_os_error()
                != Some(windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS as i32)
        {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
    }
    Ok(())
}

pub(crate) fn ensure_private_staging_parent(
    path: &Path,
) -> Result<sentinel_core::windows_trust::TrustGuard> {
    let data = Path::new(DATA_DIR);
    if path != data.join("tmp") {
        bail!("unexpected staging directory {}", path.display());
    }
    let _parent_guard = sentinel_core::windows_trust::validate_parent_path(data)?;
    create_protected_data_dir(data)?;
    let _data_guard = sentinel_core::windows_trust::validate_directory_path(data)?;
    create_directory_with_acl(path, "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    let guard = sentinel_core::windows_trust::validate_directory_path(path)?;
    protect_tmp(path)?;
    Ok(guard)
}

fn protect_data_dir(path: &Path) -> Result<()> {
    let path_w = wide(&path.to_string_lossy());
    let sddl = wide("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");
    // SAFETY: The descriptor is created from valid SDDL, used with a valid path, and freed once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("parse data directory ACL");
        }
        if descriptor.is_null() {
            bail!("data directory security descriptor is null");
        }
        let ok = SetFileSecurityW(
            path_w.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 {
            return Err(error).context("protect data directory");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlists_only_runtime_files_and_known_subdirs() {
        for exe in [
            "Throne.exe",
            "ThroneCore.exe",
            "Core.exe",
            "sing-box.exe",
            "xray.exe",
            "updater.exe",
            "libcronet.dll",
        ] {
            assert_eq!(is_allowed_runtime_root_file(exe), Some(true), "root {exe}");
        }
        assert_eq!(is_allowed_runtime_root_file("qt.conf"), Some(false));
        assert_eq!(is_allowed_runtime_root_file("throne_ru.qm"), Some(false));
        for skip in [
            "Throne.pdb",
            "unins000.exe",
            "unins000.dat",
            ".lock",
            "setup.ps1",
            "helper.bat",
            "notes.txt",
        ] {
            assert_eq!(is_allowed_runtime_root_file(skip), None, "skip {skip}");
        }
        assert_eq!(
            is_allowed_runtime_subdir_file("core", "ThroneCore.exe"),
            Some(true)
        );
        assert_eq!(
            is_allowed_runtime_subdir_file("rule-sets", "geoip.srs"),
            Some(false)
        );
        assert_eq!(
            is_allowed_runtime_subdir_file("platforms", "qwindows.dll"),
            Some(true)
        );
        assert_eq!(is_allowed_runtime_subdir_file("config", "throne.db"), None);
        assert_eq!(
            is_allowed_runtime_subdir_file("platforms", "evil.exe"),
            None
        );
    }

    #[test]
    fn staged_runtime_cleans_up_only_when_armed() {
        let root = tempfile::tempdir().unwrap();
        let armed_dir = root.path().join("armed");
        std::fs::create_dir(&armed_dir).unwrap();
        std::fs::write(armed_dir.join("Throne.exe"), b"x").unwrap();
        {
            let _guard = StagedRuntime {
                path: armed_dir.clone(),
                armed: true,
            };
        }
        assert!(!armed_dir.exists());

        let disarmed_dir = root.path().join("disarmed");
        std::fs::create_dir(&disarmed_dir).unwrap();
        {
            let _guard = StagedRuntime {
                path: disarmed_dir.clone(),
                armed: false,
            };
        }
        assert!(disarmed_dir.exists());
    }

    #[test]
    fn explicit_config_user_filters_invalid_values() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cfg.toml");
        std::fs::write(&file, "[throne]\napi_addr = \"127.0.0.1:9095\"\n").unwrap();
        assert_eq!(explicit_config_user(&file).unwrap(), None);
        std::fs::write(&file, "[sentinel]\nuser = \"\"\n").unwrap();
        assert_eq!(explicit_config_user(&file).unwrap(), None);
        std::fs::write(&file, "[sentinel]\nuser = \"Admin\"\n").unwrap();
        assert_eq!(
            explicit_config_user(&file).unwrap().as_deref(),
            Some("Admin")
        );
        for bad in ["SYSTEM", "system", "root", "../bad"] {
            std::fs::write(&file, format!("[sentinel]\nuser = \"{bad}\"\n")).unwrap();
            assert!(explicit_config_user(&file).is_err(), "must reject {bad}");
        }
        std::fs::write(&file, "not valid toml = [").unwrap();
        assert!(explicit_config_user(&file).is_err());
    }

    #[test]
    fn pinned_directory_blocks_rename() {
        let root = tempfile::tempdir().unwrap();
        let sub = root.path().join("leaf");
        let renamed = root.path().join("moved");
        std::fs::create_dir(&sub).unwrap();
        let pin = pin_directory_no_reparse(&sub).expect("pin leaf directory");
        assert!(
            std::fs::rename(&sub, &renamed).is_err(),
            "rename must fail while pinned without FILE_SHARE_DELETE"
        );
        drop(pin);
        std::fs::rename(&sub, &renamed).expect("rename succeeds after dropping pin");
    }
}
