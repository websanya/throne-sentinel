use super::{quote_win32_arg, strip_verbatim_disk_prefix};
use anyhow::{Context, Result, bail};
use sentinel_core::{ControlRequest, ControlResponse};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{
        ERROR_CANCELLED, ERROR_IO_PENDING, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, RPC_E_CHANGED_MODE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::WaitNamedPipeW,
        Threading::{CreateEventW, GetExitCodeProcess, INFINITE, WaitForSingleObject},
    },
    UI::{
        Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_HIDE,
    },
};
use windows_sys::core::w;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn time_left_ms(deadline: Instant) -> u32 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u32
}

fn connect(pipe_path: &str, deadline: Instant) -> Result<OwnedHandle> {
    const PREFIX: &str = r"\\.\pipe\";
    if !pipe_path
        .get(..PREFIX.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(PREFIX))
        || pipe_path.len() == PREFIX.len()
        || pipe_path.contains('\0')
    {
        bail!("invalid local named pipe path");
    }

    let wide: Vec<u16> = pipe_path.encode_utf16().chain([0]).collect();
    let deadline = deadline.min(Instant::now() + PIPE_CONNECT_TIMEOUT);
    loop {
        // SAFETY: wide is NUL-terminated. No security attributes or template are needed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pipe = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if pipe != INVALID_HANDLE_VALUE {
            // SAFETY: CreateFileW returned a new pipe handle owned by this process.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            return Ok(unsafe { OwnedHandle::from_raw_handle(pipe) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(error).with_context(|| format!("connect to daemon pipe {pipe_path}"));
        }
        let timeout = time_left_ms(deadline).min(500);
        if timeout == 0 {
            bail!("timed out connecting to daemon pipe {pipe_path}");
        }
        // SAFETY: wide is NUL-terminated and remains alive for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { WaitNamedPipeW(wide.as_ptr(), timeout) };
    }
}

fn transfer(
    pipe: HANDLE,
    deadline: Instant,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<usize> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    // SAFETY: Null attributes and name create a new, unnamed manual-reset event.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The newly created event is owned by this call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    let mut op = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };
    if start(&mut op) == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(error);
        }
        // SAFETY: The event is live for the duration of the wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let wait = unsafe { WaitForSingleObject(op.hEvent, time_left_ms(deadline)) };
        if wait != WAIT_OBJECT_0 {
            let error = if wait == WAIT_TIMEOUT {
                io::ErrorKind::TimedOut.into()
            } else {
                io::Error::last_os_error()
            };
            // SAFETY: Drain completion after cancellation before the buffer or OVERLAPPED drops.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let mut ignored = 0;
                CancelIoEx(pipe, &op);
                GetOverlappedResult(pipe, &op, &mut ignored, 1);
            }
            return Err(error);
        }
    }
    let mut transferred = 0;
    // SAFETY: The operation has completed and transferred is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { GetOverlappedResult(pipe, &op, &mut transferred, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(transferred as usize)
}

pub(crate) fn send_control_request(
    pipe_path: &str,
    req: &ControlRequest,
) -> Result<ControlResponse> {
    send_control_request_until(pipe_path, req, Instant::now() + Duration::from_secs(55))
}

pub(crate) fn send_control_request_until(
    pipe_path: &str,
    req: &ControlRequest,
    end: Instant,
) -> Result<ControlResponse> {
    let pipe = connect(pipe_path, end)?;
    let handle = pipe.as_raw_handle();
    let mut request = serde_json::to_vec(req)?;
    request.push(b'\n');
    let mut pending = request.as_slice();
    let deadline = end.min(Instant::now() + Duration::from_secs(5));
    while !pending.is_empty() {
        let count = u32::try_from(pending.len()).context("daemon request too large")?;
        let written = transfer(handle, deadline, |op| {
            // SAFETY: The buffer is readable and transfer drains the operation before returning.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { WriteFile(handle, pending.as_ptr(), count, null_mut(), op) }
        })
        .context("write daemon control request")?;
        if written == 0 {
            bail!("daemon pipe wrote zero bytes");
        }
        pending = &pending[written..];
    }

    let deadline = end.min(Instant::now() + Duration::from_secs(45));
    let mut line = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let read = transfer(handle, deadline, |op| {
            // SAFETY: The buffer is writable and transfer drains the operation before returning.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                ReadFile(
                    handle,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    null_mut(),
                    op,
                )
            }
        })
        .context("read daemon control response")?;
        if read == 0 {
            bail!("daemon closed control pipe before a complete response");
        }
        let chunk = &buffer[..read];
        let end = chunk.iter().position(|&b| b == b'\n');
        let chunk = &chunk[..end.unwrap_or(read)];
        if line.len() + chunk.len() > MAX_RESPONSE_BYTES {
            bail!("daemon control response exceeds 64 KiB");
        }
        line.extend_from_slice(chunk);
        if end.is_some() {
            return serde_json::from_slice(&line).context("decode daemon control response");
        }
    }
}

pub(super) fn invoke_elevated_self(args: &[String]) -> Result<String> {
    if args.iter().any(|arg| arg.contains('\0')) {
        bail!("refusing argument containing NUL byte");
    }
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("canonicalize current executable path")?;
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let params: Vec<_> = args.iter().map(|arg| quote_win32_arg(arg)).collect();
    let params: Vec<u16> = params.join(" ").encode_utf16().chain([0]).collect();
    let mut exec = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: strip_verbatim_disk_prefix(&exe).as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: Initializes COM for this thread with a null reserved argument.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let com = unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    if com < 0 && com != RPC_E_CHANGED_MODE {
        bail!("initialize COM for UAC prompt: HRESULT {com:#x}");
    }
    // SAFETY: exec and the NUL-terminated strings it references are live throughout the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let launched = unsafe { ShellExecuteExW(&mut exec) };
    let error = (launched == 0).then(io::Error::last_os_error);
    if com >= 0 {
        // SAFETY: Balances our successful CoInitializeEx on the same thread.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { CoUninitialize() };
    }
    if let Some(error) = error {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("UAC elevation cancelled by user");
        }
        return Err(error).context("run UAC privilege prompt");
    }
    if exec.hProcess.is_null() {
        bail!("UAC did not return an elevated process handle");
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS transfers the returned handle to the caller.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let child = unsafe { OwnedHandle::from_raw_handle(exec.hProcess) };
    // SAFETY: The child handle stays open throughout the wait.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { WaitForSingleObject(child.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error()).context("wait for elevated command");
    }
    let mut code = 0;
    // SAFETY: The child handle is live and code is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut code) } == 0 {
        return Err(io::Error::last_os_error()).context("read elevated command exit code");
    }
    if code != 0 {
        bail!("elevated command exited with code {code}");
    }
    Ok(String::new())
}
