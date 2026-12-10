use super::{
    MAX_CONTROL_CONNS, MAX_CONTROL_REQ_BYTES, SharedState, ThroneHook, handle_request,
    read_bounded_line,
};
use anyhow::{Context, Result};
use sentinel_core::{ControlRequest, ControlResponse};
use std::{
    io::{self, Read, Write},
    mem,
    os::windows::io::AsRawHandle,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers, PIPE_ACCESS_DUPLEX,
        ReadFile, WriteFile,
    },
    System::{
        IO::{CancelIoEx, CancelSynchronousIo, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{CreateEventW, INFINITE, WaitForMultipleObjects, WaitForSingleObject},
    },
};

pub(super) const CONTROL_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the valid handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct SecurityDescriptor(*mut core::ffi::c_void);
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: The descriptor was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: Null attributes and name create an unnamed manual-reset event.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(OwnedHandle(handle))
    }
}
fn cancel_pending(handle: HANDLE, ov: Box<OVERLAPPED>, ev: OwnedHandle, buffer: Vec<u8>) {
    // SAFETY: Cancels only the operation represented by this live OVERLAPPED.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        CancelIoEx(handle, &*ov);
    }
    let raw_ov = Box::into_raw(ov) as usize;
    let raw_event = ev.0 as usize;
    mem::forget(ev);
    thread::spawn(move || {
        let event = OwnedHandle(raw_event as HANDLE);
        // SAFETY: The event and operation storage remain live until completion.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { WaitForSingleObject(event.0, INFINITE) } == WAIT_OBJECT_0 {
            // SAFETY: Completion has signaled and this thread owns the allocation.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                drop(Box::from_raw(raw_ov as *mut OVERLAPPED));
            }
        } else {
            // A failed wait cannot prove the kernel has released either allocation.
            mem::forget(buffer);
            mem::forget(event);
        }
    });
}
struct Pipe {
    handle: OwnedHandle,
    deadline: Instant,
}
impl Pipe {
    fn io(&self, buf: *mut u8, len: usize, write: bool) -> io::Result<usize> {
        let ev = event()?;
        let mut ov = Box::new(OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        });
        let mut buffer = vec![0u8; len];
        if write {
            // SAFETY: Caller supplies a readable buffer of len bytes.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                ptr::copy_nonoverlapping(buf, buffer.as_mut_ptr(), len);
            }
        }
        let mut count = 0;
        // SAFETY: I/O uses owned storage kept alive through completion or cancellation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ok = unsafe {
            if write {
                WriteFile(
                    self.handle.0,
                    buffer.as_ptr(),
                    len as u32,
                    ptr::null_mut(),
                    &mut *ov,
                )
            } else {
                ReadFile(
                    self.handle.0,
                    buffer.as_mut_ptr(),
                    len as u32,
                    ptr::null_mut(),
                    &mut *ov,
                )
            }
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(err);
            }
            let timeout = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u32::MAX as u128) as u32;
            // SAFETY: The event belongs to this pending operation.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { WaitForSingleObject(ev.0, timeout) } != WAIT_OBJECT_0 {
                cancel_pending(self.handle.0, ov, ev, buffer);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pipe I/O timed out",
                ));
            }
        }
        // SAFETY: The operation has completed and count is writable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { GetOverlappedResult(self.handle.0, &*ov, &mut count, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if !write {
            // SAFETY: Caller supplies a writable buffer of len bytes and count is bounded by len.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                ptr::copy_nonoverlapping(buffer.as_ptr(), buf, count as usize);
            }
        }
        Ok(count as usize)
    }
}
impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io(buf.as_mut_ptr(), buf.len(), false)
    }
}
impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io(buf.as_ptr() as *mut u8, buf.len(), true)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: The pipe handle remains open until this method returns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            DisconnectNamedPipe(self.handle.0);
        }
    }
}
fn create_pipe(name: &[u16], sddl: Option<&str>, first: bool) -> Result<OwnedHandle> {
    let descriptor = sddl.map(parse_descriptor).transpose()?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ref().map_or(ptr::null_mut(), |d| d.0),
        bInheritHandle: 0,
    };
    // SAFETY: Name and security attributes are valid for the duration of this call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX
                | FILE_FLAG_OVERLAPPED
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            32,
            8192,
            8192,
            0,
            if descriptor.is_some() {
                &attrs
            } else {
                ptr::null()
            },
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error()).context("create control pipe")
    } else {
        Ok(OwnedHandle(handle))
    }
}

fn parse_descriptor(sddl: &str) -> Result<SecurityDescriptor> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut ptr = ptr::null_mut();
    // SAFETY: The string is terminated and the output pointer is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut ptr,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("parse pipe security descriptor");
    }
    anyhow::ensure!(!ptr.is_null(), "pipe security descriptor is null");
    Ok(SecurityDescriptor(ptr))
}

#[cfg(test)]
#[test]
fn parses_service_pipe_sddl() {
    assert!(parse_descriptor(CONTROL_SDDL).is_ok());
    assert!(parse_descriptor("invalid SDDL").is_err());
}

pub(super) fn start_windows_control_server_with_sddl(
    path: String,
    state: Arc<Mutex<SharedState>>,
    hook: Arc<dyn ThroneHook>,
    stop: HANDLE,
    sddl: Option<&str>,
) -> Result<(thread::JoinHandle<()>, Arc<AtomicUsize>)> {
    anyhow::ensure!(!path.contains('\0'), "control pipe path contains NUL");
    let name: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let first = create_pipe(&name, sddl, true)?;
    let raw_first = first.0 as usize;
    // The listener thread takes ownership of the first pipe.
    mem::forget(first);
    let stop = stop as usize;
    let sddl = sddl.map(str::to_owned);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active = Arc::clone(&active_conns);
    let listener = thread::spawn(move || {
        let mut next = OwnedHandle(raw_first as HANDLE);
        'listen: loop {
            // SAFETY: Stop event is live until this listener exits.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { WaitForSingleObject(stop as HANDLE, 0) } == WAIT_OBJECT_0 {
                break;
            }
            let pipe = next;
            let ev = match event() {
                Ok(e) => e,
                Err(_) => break,
            };
            let mut ov = Box::new(OVERLAPPED {
                hEvent: ev.0,
                ..Default::default()
            });
            // SAFETY: Pipe and overlapped structure remain valid until connect completes or is cancelled.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let connected = unsafe { ConnectNamedPipe(pipe.0, &mut *ov) };
            if connected == 0 {
                // SAFETY: GetLastError reads the calling thread's last error.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let error = unsafe { GetLastError() };
                if error == ERROR_IO_PENDING {
                    let events = [stop as HANDLE, ev.0];
                    // SAFETY: Both event handles remain valid while the listener is running.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    let wait = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) };
                    if wait != WAIT_OBJECT_0 + 1 {
                        cancel_pending(pipe.0, ov, ev, Vec::new());
                        break;
                    }
                    let mut count = 0;
                    // SAFETY: The connect operation has signaled and all pointers are valid.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    if unsafe { GetOverlappedResult(pipe.0, &*ov, &mut count, 0) } == 0 {
                        // SAFETY: Re-arm the same live instance after a failed connection.
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        unsafe { DisconnectNamedPipe(pipe.0) };
                        next = pipe;
                        continue;
                    }
                } else if error != ERROR_PIPE_CONNECTED {
                    // SAFETY: Re-arm the same instance if a client disconnects before accept.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { DisconnectNamedPipe(pipe.0) };
                    next = pipe;
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
            }
            next = loop {
                match create_pipe(&name, sddl.as_deref(), false) {
                    Ok(p) => break p,
                    Err(e)
                        if e.downcast_ref::<io::Error>()
                            .and_then(io::Error::raw_os_error)
                            == Some(ERROR_PIPE_BUSY as i32) =>
                    {
                        // SAFETY: Stop stays open for this listener. Existing instances can drain
                        // while we hold on to the last listener handle.
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        if unsafe { WaitForSingleObject(stop as HANDLE, 25) } != WAIT_TIMEOUT {
                            break 'listen;
                        }
                    }
                    Err(e) => {
                        eprintln!("[sentineld] pipe creation failed: {e:#}");
                        break 'listen;
                    }
                }
            };
            let raw = pipe.0 as usize;
            mem::forget(pipe);
            let state = Arc::clone(&state);
            let hook = Arc::clone(&hook);
            let active = Arc::clone(&active);
            let admitted = active.fetch_add(1, Ordering::AcqRel) < MAX_CONTROL_CONNS;
            if !admitted {
                active.fetch_sub(1, Ordering::AcqRel);
            }
            thread::spawn(move || {
                struct Guard(Arc<AtomicUsize>, bool);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        if self.1 {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                }
                let guard = Guard(active, admitted);
                let mut pipe = Pipe {
                    handle: OwnedHandle(raw as HANDLE),
                    deadline: Instant::now() + Duration::from_secs(5),
                };
                let response = if !admitted {
                    ControlResponse::err("too many concurrent control connections")
                } else {
                    match read_bounded_line(&mut pipe, MAX_CONTROL_REQ_BYTES) {
                        Ok(None) => return,
                        Ok(Some(line)) => match serde_json::from_str::<ControlRequest>(line.trim())
                        {
                            Ok(req) => handle_request(&state, hook.as_ref(), req),
                            Err(e) => ControlResponse::err(format!("invalid request JSON: {e}")),
                        },
                        Err(e) => ControlResponse::err(format!("read error: {e}")),
                    }
                };
                pipe.deadline = Instant::now() + Duration::from_secs(5);
                if let Ok(encoded) = serde_json::to_string(&response)
                    && writeln!(pipe, "{encoded}").is_ok()
                {
                    let raw = pipe.handle.0 as usize;
                    mem::forget(pipe);
                    let flush = thread::spawn(move || {
                        let _guard = guard;
                        let pipe = Pipe {
                            handle: OwnedHandle(raw as HANDLE),
                            deadline: Instant::now(),
                        };
                        // SAFETY: Pipe stays alive until flushing ends or is cancelled.
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        unsafe {
                            FlushFileBuffers(pipe.handle.0);
                        }
                    });
                    // SAFETY: JoinHandle owns a live thread handle.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    if unsafe { WaitForSingleObject(flush.as_raw_handle() as HANDLE, 5000) }
                        != WAIT_OBJECT_0
                    {
                        // SAFETY: Cancel the synchronous flush on its owning thread.
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        unsafe {
                            CancelSynchronousIo(flush.as_raw_handle() as HANDLE);
                        }
                    }
                }
            });
        }
    });
    Ok((listener, active_conns))
}
