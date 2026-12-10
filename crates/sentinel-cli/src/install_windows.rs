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

pub(crate) fn wait_for_throne_exit(timeout_secs: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        // SAFETY: The snapshot is closed after enumeration; PROCESSENTRY32W has the required size.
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

fn desktop_account() -> Result<(String, String)> {
    use windows_sys::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    // SAFETY: Token buffers are aligned, Win32 outputs are checked, and opened handles are closed.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            bail!("desktop shell is unavailable");
        }
        let mut pid = 0;
        if GetWindowThreadProcessId(shell, &mut pid) == 0 {
            return Err(std::io::Error::last_os_error()).context("identify desktop shell");
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(std::io::Error::last_os_error()).context("open desktop shell");
        }
        let mut token = std::ptr::null_mut();
        let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let error = std::io::Error::last_os_error();
        CloseHandle(process);
        if ok == 0 {
            return Err(error).context("open desktop user token");
        }
        let mut size = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
        if size == 0 {
            let error = std::io::Error::last_os_error();
            CloseHandle(token);
            return Err(error).context("query desktop token size");
        }
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        );
        let error = std::io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(error).context("query desktop token");
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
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
            return Err(std::io::Error::last_os_error()).context("query desktop account name size");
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
            return Err(std::io::Error::last_os_error()).context("resolve desktop account name");
        }
        Ok((
            String::from_utf16_lossy(&name[..name_len as usize]),
            String::from_utf16_lossy(&domain[..domain_len as usize]),
        ))
    }
}

pub(crate) fn launch_gui(cfg: &SentinelConfig) -> Result<()> {
    launch_desktop_process(&throne_exe(cfg))
}

pub(crate) fn launch_desktop_process(exe: &Path) -> Result<()> {
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY, TokenPrimary,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, OpenProcess, OpenProcessToken,
        PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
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
    // SAFETY: All handles and output buffers are checked and closed; environment is freed after process creation.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            bail!("desktop shell is unavailable; launch Throne from the desktop session");
        }
        let mut pid = 0;
        if GetWindowThreadProcessId(shell, &mut pid) == 0 {
            return Err(std::io::Error::last_os_error()).context("identify desktop shell");
        }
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
        let mut primary = std::ptr::null_mut();
        if DuplicateTokenEx(
            token.0,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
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
            std::ptr::null(),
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

pub(crate) fn wait_for_api(cfg: &SentinelConfig) -> Result<sentinel_api::ThroneStatus> {
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        if let Ok(status) = ThroneClient::from_config(cfg).and_then(|client| client.status()) {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!("Throne API did not become ready")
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
    wait_for_throne_exit(15)?;
    flush_firewall()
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

fn resume_profile(cfg: &SentinelConfig, previous: &sentinel_api::ThroneStatus) -> Result<()> {
    if previous.state != "running" {
        return Ok(());
    }
    let client = ThroneClient::from_config(cfg)?;
    if previous.kill_switch == "armed" {
        client.set_kill_switch(true)?;
    }
    if let Some(profile) = &previous.profile {
        client.connect_profile(profile.id, false)?;
    } else {
        client.connect_last(false)?;
    }
    if previous.tun {
        client.set_tun(true)?;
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
    if target == "gui" {
        if service_running("ThroneHeadless")?.is_some() {
            set_service_start("ThroneHeadless", false)?;
            stop_service("ThroneHeadless")?;
        }
        wait_for_throne_exit(15)?;
        allow_user_data_access(cfg)?;
        launch_gui(cfg)?;
    } else {
        let _app_guard = ensure_throne_executables_not_user_writable(cfg)?;
        if service_running("ThroneHeadless")? == Some(true) {
            stop_service("ThroneHeadless")?;
        } else if let Ok(client) = ThroneClient::from_config(cfg) {
            let _ = client.shutdown();
        }
        wait_for_throne_exit(15)?;
        set_service_start("ThroneHeadless", true)?;
        start_service("ThroneHeadless")?;
    }
    let status = wait_for_api(cfg)?;
    if target == "headless" && !status.capabilities.headless {
        bail!("Throne API is not headless");
    }
    if let Some(previous) = &previous {
        resume_profile(cfg, previous)?;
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
    sentinel_config: Option<ServiceConfigSnapshot>,
    sentinel_running: bool,
    headless_config: Option<ServiceConfigSnapshot>,
    headless_running: bool,
    gui_stopped: bool,
    guard_touched: bool,
    previous: Option<sentinel_api::ThroneStatus>,
    cfg: SentinelConfig,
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
            let result = launch_gui(&self.cfg)
                .and_then(|()| wait_for_api(&self.cfg))
                .and_then(|_| {
                    if let Some(previous) = &self.previous {
                        resume_profile(&self.cfg, previous)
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

pub fn run_install(cfg: &SentinelConfig, with_headless: bool, _yes: bool) -> Result<()> {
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
    protect_data_dir(data)?;
    std::fs::create_dir_all(data.join("logs"))?;
    let _staging_guard = ensure_private_staging_parent(&data.join("tmp"))?;
    if existing_config_guard.is_none() {
        let mut initial = cfg.clone();
        initial.firewall.interface = "auto".to_string();
        initial.sentinel.user = desktop_account()
            .context("identify the desktop user for the initial configuration")?
            .0;
        if !sentinel_core::config::is_safe_username(&initial.sentinel.user) {
            bail!("desktop account name is not supported by sentinel.user");
        }
        use std::io::Write;
        let mut file = create_protected_file(&config, false)?;
        file.write_all(toml::to_string_pretty(&initial)?.as_bytes())?;
    }
    let _config_guard = if let Some(guard) = existing_config_guard {
        guard
    } else {
        sentinel_core::windows_trust::validate_config_path(&config)?
    };
    let effective = SentinelConfig::load_for_daemon(Some(&config))?;
    let cfg = &effective;
    let throne = throne_exe(cfg);
    if with_headless && !throne.is_file() {
        bail!("Throne executable not found: {}", throne.display());
    }
    let _app_guard = if with_headless {
        Some(ensure_throne_executables_not_user_writable(cfg)?)
    } else {
        None
    };
    let previous = if with_headless {
        ThroneClient::from_config(cfg)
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
        sentinel_config: snapshot_service("ThroneSentinel")?,
        sentinel_running: sentinel_state == Some(true),
        headless_config: snapshot_service("ThroneHeadless")?,
        headless_running,
        gui_stopped: false,
        guard_touched: false,
        previous: previous.clone(),
        cfg: cfg.clone(),
        committed: false,
    };
    stop_service("ThroneHeadless")?;
    stop_service("ThroneSentinel")?;
    if with_headless {
        if !headless_running
            && previous.is_some()
            && let Ok(client) = ThroneClient::from_config(cfg)
        {
            client.shutdown()?;
            rollback.gui_stopped = true;
        }
        wait_for_throne_exit(15)?;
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
            if let Some(previous) = &previous {
                resume_profile(cfg, previous)?;
            }
            Ok(())
        })()
        .context("headless service installation failed")?;
    }
    registry_integration(true, bin.join("throne-sentinel-tray.exe").is_file())?;
    rollback.committed = true;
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
        FILE_SHARE_READ, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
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
    let path = wide(&config.to_string_lossy());
    let (name, domain) = desktop_account()?;
    if !name.eq_ignore_ascii_case(&cfg.sentinel.user) {
        bail!("desktop account does not match sentinel.user");
    }
    let account = if domain.is_empty() {
        name
    } else {
        format!(r"{domain}\{name}")
    };
    let mut user = wide(&account);
    // SAFETY: Path is NUL-terminated. Open the directory itself without following a reparse point.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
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
                TrusteeForm: TRUSTEE_IS_NAME,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user.as_mut_ptr(),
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

fn delete_after_reboot(path: &Path) -> Result<()> {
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
