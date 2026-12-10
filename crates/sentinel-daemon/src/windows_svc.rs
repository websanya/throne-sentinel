use anyhow::{Context, Result};
use std::{
    mem::size_of,
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_NOT_ACTIVE, GetLastError},
    System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
        SERVICE_STOPPED, StartServiceW,
    },
};

struct ServiceHandle(SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: The handle belongs to this wrapper and is closed once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(super) fn restart_throne_service() -> Result<String> {
    // SAFETY: Null selects the local machine and default database.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(std::io::Error::last_os_error()).context("open service manager");
    }
    let manager = ServiceHandle(manager);
    let name: Vec<u16> = "ThroneHeadless\0".encode_utf16().collect();
    // SAFETY: Manager is valid and name is NUL terminated.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let service = unsafe {
        OpenServiceW(
            manager.0,
            name.as_ptr(),
            SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
        )
    };
    if service.is_null() {
        return Err(std::io::Error::last_os_error()).context("open ThroneHeadless service");
    }
    let service = ServiceHandle(service);
    let mut status = SERVICE_STATUS::default();
    // SAFETY: Service and status buffer are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        // SAFETY: GetLastError reads the calling thread's last error.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { GetLastError() } != ERROR_SERVICE_NOT_ACTIVE {
            return Err(std::io::Error::last_os_error()).context("stop ThroneHeadless");
        }
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut current = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: Buffer matches SERVICE_STATUS_PROCESS and its size is supplied.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut current as *mut SERVICE_STATUS_PROCESS).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).context("query ThroneHeadless");
        }
        if current.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "timed out waiting for ThroneHeadless to stop"
        );
        thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: Service handle is valid and no service arguments are supplied.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("start ThroneHeadless");
    }
    Ok("restarted ThroneHeadless".to_string())
}

use super::{SharedState, ThroneHook};
use std::{
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_EXCEPTION_IN_SERVICE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Services::{
            RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
            SERVICE_CONTROL_SHUTDOWN, SERVICE_RUNNING, SERVICE_START_PENDING,
            SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
            SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateEventW, CreateProcessW, INFINITE,
            PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, SetEvent, TerminateProcess,
            WaitForMultipleObjects, WaitForSingleObject,
        },
    },
};

static OPTIONS: OnceLock<(Option<PathBuf>, bool)> = OnceLock::new();
const SENTINEL_NAME: &str = "ThroneSentinel";
const HEADLESS_NAME: &str = "ThroneHeadless";
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
struct Event(HANDLE);
impl Event {
    fn new() -> Result<Self> {
        // SAFETY: Null arguments create an unnamed manual-reset event.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            Err(std::io::Error::last_os_error().into())
        } else {
            Ok(Self(event))
        }
    }
}
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: This object owns its event handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct ListenerGuard {
    stop: HANDLE,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for ListenerGuard {
    fn drop(&mut self) {
        // SAFETY: Stop event is live until this listener has joined.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetEvent(self.stop);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
pub(super) struct ConsoleServer {
    _listener: ListenerGuard,
    _stop: Event,
}

pub(super) fn start_console_pipe(
    path: String,
    state: Arc<Mutex<SharedState>>,
    hook: Arc<dyn ThroneHook>,
) -> Result<ConsoleServer> {
    let stop = Event::new()?;
    let (thread, _) = super::windows_pipe::start_windows_control_server_with_sddl(
        path,
        state,
        hook,
        stop.0,
        Some(super::windows_pipe::CONTROL_SDDL),
    )?;
    Ok(ConsoleServer {
        _listener: ListenerGuard {
            stop: stop.0,
            thread: Some(thread),
        },
        _stop: stop,
    })
}
pub(super) fn dispatch(config: Option<PathBuf>, headless: bool) -> Result<()> {
    OPTIONS
        .set((config, headless))
        .map_err(|_| anyhow::anyhow!("service dispatcher already started"))?;
    let mut name = wide(if headless {
        HEADLESS_NAME
    } else {
        SENTINEL_NAME
    });
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: Table and name remain alive until the dispatcher returns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("start service dispatcher");
    }
    Ok(())
}
struct Handler {
    stop: HANDLE,
    status: SERVICE_STATUS_HANDLE,
}
fn report(handle: SERVICE_STATUS_HANDLE, state: u32, exit: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            15000
        } else {
            0
        },
    };
    // SAFETY: SCM status handle and status structure are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetServiceStatus(handle, &status);
    }
}
unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        // SAFETY: Context is the live Handler passed during registration.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let handler = unsafe { &*(context as *const Handler) };
        report(handler.status, SERVICE_STOP_PENDING, 0);
        // SAFETY: Handler owns a live stop event.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetEvent(handler.stop);
        }
    }
    0
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let Some((config, headless)) = OPTIONS.get() else {
        return;
    };
    let Ok(stop) = Event::new() else { return };
    let mut handler = Handler {
        stop: stop.0,
        status: ptr::null_mut(),
    };
    let name = wide(if *headless {
        HEADLESS_NAME
    } else {
        SENTINEL_NAME
    });
    // SAFETY: Handler lives until service_main returns and name is NUL terminated.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        RegisterServiceCtrlHandlerExW(
            name.as_ptr(),
            Some(control),
            (&mut handler as *mut Handler).cast(),
        )
    };
    if status.is_null() {
        return;
    }
    handler.status = status;
    report(handler.status, SERVICE_START_PENDING, 0);
    let result = if *headless {
        run_headless(config.as_deref(), stop.0, status)
    } else {
        run_guard(config.as_deref(), stop.0, status)
    };
    if let Err(e) = &result {
        eprintln!("[sentineld] service failed: {e:#}");
    }
    report(
        status,
        SERVICE_STOPPED,
        if result.is_ok() {
            0
        } else {
            ERROR_EXCEPTION_IN_SERVICE
        },
    );
}
pub(super) fn load_service_config(
    path: Option<&std::path::Path>,
) -> Result<sentinel_core::SentinelConfig> {
    let default_path = sentinel_core::config::default_config_path();
    let config_path = path.unwrap_or(&default_path);
    if path.is_none() && !config_path.exists() {
        let cfg = sentinel_core::SentinelConfig::default();
        cfg.validate()?;
        return Ok(cfg);
    }
    let _guard = sentinel_core::windows_trust::validate_config_path(config_path)?;
    sentinel_core::SentinelConfig::load_for_daemon(Some(config_path))
}

fn run_guard(
    path: Option<&std::path::Path>,
    stop: HANDLE,
    status: SERVICE_STATUS_HANDLE,
) -> Result<()> {
    let cfg = load_service_config(path)?;
    let fw = sentinel_fw::create_platform_backend_for_config(&cfg);
    let poll = cfg.sentinel.poll_interval_secs;
    let socket = cfg.sentinel.control_socket.clone();
    let initial = sentinel_core::DaemonStatus {
        at: sentinel_core::ipc::unix_now(),
        version: sentinel_core::APP_VERSION.to_string(),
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
        cfg_path: path.map(std::path::Path::to_path_buf),
        bypass_until: None,
        bypass_reason: None,
        paused_direct: false,
        restore_kill_switch: false,
        restore_tun: false,
        last_status: initial,
        fw,
    }));
    let hook: Arc<dyn ThroneHook> = Arc::new(super::LiveThroneHook);
    let (thread, _) = super::windows_pipe::start_windows_control_server_with_sddl(
        socket,
        Arc::clone(&state),
        Arc::clone(&hook),
        stop,
        Some(super::windows_pipe::CONTROL_SDDL),
    )?;
    let _listener = ListenerGuard {
        stop,
        thread: Some(thread),
    };
    let initial = super::reconcile_with_hook(&state, hook.as_ref());
    if let Some(error) = initial.last_error {
        anyhow::bail!("initial firewall reconcile: {error}");
    }
    report(status, SERVICE_RUNNING, 0);
    loop {
        // SAFETY: Stop event is live for the duration of this function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe {
            WaitForSingleObject(
                stop,
                poll.saturating_mul(1000).min(u32::MAX as u64 - 1) as u32,
            )
        } {
            WAIT_OBJECT_0 => break,
            WAIT_TIMEOUT => {
                if _listener
                    .thread
                    .as_ref()
                    .is_some_and(thread::JoinHandle::is_finished)
                {
                    anyhow::bail!("control pipe listener exited unexpectedly");
                }
                super::reconcile_with_hook(&state, hook.as_ref());
            }
            _ => return Err(std::io::Error::last_os_error()).context("wait for service stop"),
        }
    }
    Ok(())
}
fn run_headless(
    path: Option<&std::path::Path>,
    stop: HANDLE,
    status: SERVICE_STATUS_HANDLE,
) -> Result<()> {
    let cfg = load_service_config(path)?;
    let app = std::path::PathBuf::from(&cfg.throne.app_path);
    let executable = if app
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        app
    } else {
        app.join("Throne.exe")
    };
    let data_dir = cfg.resolve_windows_throne_data_dir();
    let app_guard = sentinel_core::windows_trust::validate_app_tree(&executable, &data_dir)?;
    // SAFETY: The empty wide string removes the working directory from DLL lookup in the
    // SCM wrapper and its child, including when Throne changes into the writable data directory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW([0].as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("secure Throne DLL search order");
    }
    // SAFETY: Creates an unnamed job with default security.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    anyhow::ensure!(
        !job.is_null(),
        "create job object: {}",
        std::io::Error::last_os_error()
    );
    let job = Event(job);
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: Job and limits buffer are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let configured = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    anyhow::ensure!(
        configured != 0,
        "configure job object: {}",
        std::io::Error::last_os_error()
    );
    let mut command = Vec::new();
    let api_addr = cfg.resolve_api_addr();
    let args: [&std::ffi::OsStr; 8] = [
        executable.as_os_str(),
        "--headless".as_ref(),
        "--data-dir".as_ref(),
        data_dir.as_os_str(),
        "--api-listen".as_ref(),
        api_addr.as_ref(),
        "--restart-mode".as_ref(),
        "exit".as_ref(),
    ];
    for arg in args {
        if !command.is_empty() {
            command.push(b' ' as u16);
        }
        let mut slashes = 0;
        command.push(b'"' as u16);
        for c in arg.encode_wide() {
            anyhow::ensure!(c != 0, "NUL in Throne command argument");
            if c == b'\\' as u16 {
                slashes += 1;
                continue;
            }
            command.extend(std::iter::repeat_n(
                b'\\' as u16,
                if c == b'"' as u16 {
                    slashes * 2 + 1
                } else {
                    slashes
                },
            ));
            command.push(c);
            slashes = 0;
        }
        command.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
        command.push(b'"' as u16);
    }
    command.push(0);
    let app: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: Command line is mutable and terminated; startup and output buffers are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        CreateProcessW(
            app.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut info,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("start Throne");
    }
    let process = Event(info.hProcess);
    let primary_thread = Event(info.hThread);
    // SAFETY: The job and suspended process handles are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: The suspended process is owned by this service.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            TerminateProcess(process.0, 1);
        }
        return Err(error).context("assign Throne to job");
    }
    // SAFETY: The primary thread belongs to the job-assigned process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let resumed = unsafe { ResumeThread(primary_thread.0) };
    anyhow::ensure!(
        resumed != u32::MAX,
        "resume Throne: {}",
        std::io::Error::last_os_error()
    );
    drop(app_guard);
    report(status, SERVICE_RUNNING, 0);
    let handles = [stop, process.0];
    // SAFETY: Both handles remain open while waiting.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    if result != WAIT_OBJECT_0 {
        anyhow::bail!("Throne exited unexpectedly");
    }
    thread::spawn(move || {
        if let Ok(client) = sentinel_api::ThroneClient::from_config(&cfg) {
            let _ = client.shutdown();
        }
    });
    // SAFETY: Child process handle remains valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { WaitForSingleObject(process.0, 6000) } != WAIT_OBJECT_0 {
        // SAFETY: Job handle is valid and owns the Throne process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            TerminateJobObject(job.0, 1);
        }
    }
    Ok(())
}
