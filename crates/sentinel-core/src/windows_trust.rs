use anyhow::{Context, Result, bail};
use std::{
    ffi::{OsStr, OsString},
    mem::size_of,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, GENERIC_ALL, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
        Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT},
        CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE, IsValidSid, IsWellKnownSid,
        LookupAccountNameW, OWNER_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE, SidTypeUser,
        TOKEN_QUERY, TOKEN_USER, TokenUser, WinAnonymousSid, WinBuiltinAdministratorsSid,
        WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
        WRITE_DAC, WRITE_OWNER,
    },
    System::{
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
            RegOpenKeyExW, RegQueryValueExW,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Handle was opened by CreateFileW and is owned by this guard.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Pointer was allocated by a Windows security API and is owned here.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct RegistryKey(HKEY);
impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: The key handle was opened by RegOpenKeyExW and is owned by this guard.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Holds paths open without delete sharing so they cannot be replaced during use.
pub struct TrustGuard {
    handles: Vec<Handle>,
}
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

fn inspect(path: &Path, ancestors_only: bool, guard: &mut TrustGuard) -> Result<bool> {
    validate_path_form(path)?;
    let name = wide(path.as_os_str());
    // SAFETY: Path is terminated; flags open the reparse point itself and also permit directories.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open trusted path {}", path.display()));
    }
    let handle = Handle(raw);
    let mut file_info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: Handle and output structure are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { GetFileInformationByHandle(handle.0, &mut file_info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect {}", path.display()));
    }
    if file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("refusing reparse point in {}", path.display());
    }
    let mut descriptor = ptr::null_mut();
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    // SAFETY: Handle is valid and output pointers receive references owned by descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(std::io::Error::from_raw_os_error(result as i32))
            .with_context(|| format!("read permissions for {}", path.display()));
    }
    if descriptor.is_null() {
        bail!(
            "GetSecurityInfo returned a null descriptor for {}",
            path.display()
        );
    }
    let _descriptor = Local(descriptor);
    let mut system = [0usize; 16];
    let mut admins = [0usize; 16];
    let mut system_len = size_of::<[usize; 16]>() as u32;
    let mut admins_len = system_len;
    // SAFETY: Aligned arrays are large enough for well-known SIDs and lengths are valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            ptr::null_mut(),
            system.as_mut_ptr().cast(),
            &mut system_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("create SYSTEM SID");
    }
    // SAFETY: The second buffer has the same valid alignment and capacity.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            admins.as_mut_ptr().cast(),
            &mut admins_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("create Administrators SID");
    }
    let ti = wide(OsStr::new(
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ));
    let mut trusted_installer = ptr::null_mut();
    // SAFETY: String is terminated and output pointer is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { ConvertStringSidToSidW(ti.as_ptr(), &mut trusted_installer) } == 0 {
        return Err(std::io::Error::last_os_error()).context("create TrustedInstaller SID");
    }
    if trusted_installer.is_null() {
        bail!("ConvertStringSidToSidW returned null TrustedInstaller SID");
    }
    let _trusted_installer = Local(trusted_installer);
    let mut trusted = |sid| {
        // SAFETY: Each SID is supplied by the security descriptor or constructed above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            EqualSid(sid, system.as_mut_ptr().cast()) != 0
                || EqualSid(sid, admins.as_mut_ptr().cast()) != 0
                || EqualSid(sid, trusted_installer) != 0
        }
    };
    if owner.is_null() || acl.is_null() || !trusted(owner) {
        bail!("untrusted owner or missing DACL on {}", path.display());
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: ACL belongs to the live descriptor and info has the required size.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("inspect ACL");
    }
    for index in 0..info.AceCount {
        let mut raw = ptr::null_mut();
        // SAFETY: Index is bounded by the ACL entry count.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { GetAce(acl, index, &mut raw) } == 0 {
            return Err(std::io::Error::last_os_error()).context("inspect ACL entry");
        }
        let ace_ptr = std::ptr::NonNull::new(raw).ok_or_else(|| {
            anyhow::anyhow!("GetAce returned null ACE pointer for {}", path.display())
        })?;
        // SAFETY: GetAce returned a valid ACE within the descriptor.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let header = unsafe { ace_ptr.cast::<ACE_HEADER>().as_ref() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        match header.AceType {
            0 => {
                // SAFETY: Type 0 is an ACCESS_ALLOWED_ACE containing its SID at SidStart.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let ace = unsafe { ace_ptr.cast::<ACCESS_ALLOWED_ACE>().as_ref() };
                if allows_untrusted_write(ace.Mask, ancestors_only)
                    && !trusted((&ace.SidStart as *const u32).cast_mut().cast())
                {
                    bail!("untrusted account can modify {}", path.display());
                }
            }
            1 => {}
            _ => bail!("unsupported ACL entry on {}", path.display()),
        }
    }
    guard.handles.push(handle);
    Ok(file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0)
}

fn allows_untrusted_write(mask: u32, ancestor: bool) -> bool {
    let replace = GENERIC_ALL | DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER;
    let modify =
        GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
    mask & (replace | if ancestor { 0 } else { modify }) != 0
}

fn validate_path_form(path: &Path) -> Result<()> {
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || !matches!(components.next(), Some(Component::RootDir))
    {
        bail!(
            "trusted path must use an absolute local disk: {}",
            path.display()
        );
    }
    for component in components {
        match component {
            Component::Normal(name)
                if name != OsStr::new(".")
                    && name != OsStr::new("..")
                    && !name
                        .encode_wide()
                        .any(|c| c < 32 || c == 127 || c == b':' as u16) => {}
            _ => bail!("invalid component in trusted path: {}", path.display()),
        }
    }
    Ok(())
}

fn validate_ancestors(path: &Path) -> Result<(TrustGuard, PathBuf)> {
    validate_path_form(path)?;
    let mut ancestors: Vec<_> = path.ancestors().collect();
    ancestors.reverse();
    let mut guard = TrustGuard {
        handles: Vec::new(),
    };
    for parent in ancestors.iter().take(ancestors.len() - 1) {
        if !inspect(parent, true, &mut guard)? {
            bail!("path ancestor is not a directory: {}", parent.display());
        }
    }
    Ok((guard, path.to_path_buf()))
}

/// Validates the file and parents; keep the returned guard until the file is consumed.
pub fn validate_config_path(path: &Path) -> Result<TrustGuard> {
    let (mut guard, path) = validate_ancestors(path)?;
    if inspect(&path, false, &mut guard)? {
        bail!("expected a file: {}", path.display());
    }
    Ok(guard)
}

/// Holds the parents of a prospective path and checks that they cannot replace existing children.
pub fn validate_parent_path(path: &Path) -> Result<TrustGuard> {
    let (guard, _) = validate_ancestors(path)?;
    Ok(guard)
}

/// Validates a directory and its parents; keep the guard while using the directory.
pub fn validate_directory_path(path: &Path) -> Result<TrustGuard> {
    let (mut guard, path) = validate_ancestors(path)?;
    if !inspect(&path, false, &mut guard)? {
        bail!("expected a directory: {}", path.display());
    }
    Ok(guard)
}

/// Copies raw SID bytes into a `u32`-aligned buffer; Windows SIDs carry DWORD fields.
fn copy_aligned_sid(bytes: &[u8]) -> Vec<u32> {
    let mut words = vec![0u32; bytes.len().div_ceil(size_of::<u32>())];
    // SAFETY: `words` owns at least `bytes.len()` fresh bytes at u32 alignment; `bytes` is readable to that length.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), words.as_mut_ptr().cast::<u8>(), bytes.len());
    }
    words
}

/// True for the LocalSystem, LocalService, NetworkService and Anonymous well-known service SIDs.
///
/// # Safety
///
/// `sid` must be null or point to a readable, well-formed SID.
pub unsafe fn is_service_well_known_sid(sid: *mut core::ffi::c_void) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: the caller guarantees `sid` is a live SID pointer; IsWellKnownSid only reads it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinLocalServiceSid) != 0
            || IsWellKnownSid(sid, WinNetworkServiceSid) != 0
            || IsWellKnownSid(sid, WinAnonymousSid) != 0
    }
}

/// Compares two raw SID byte slices; empty or invalid slices never compare equal.
pub fn sids_equal(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let left = copy_aligned_sid(a);
    let right = copy_aligned_sid(b);
    let left_ptr = left.as_ptr().cast_mut().cast();
    let right_ptr = right.as_ptr().cast_mut().cast();
    // SAFETY: both buffers hold copies of the callers' SID bytes at the alignment IsValidSid and EqualSid require.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        IsValidSid(left_ptr) != 0
            && IsValidSid(right_ptr) != 0
            && EqualSid(left_ptr, right_ptr) != 0
    }
}

/// Raw SID bytes of the account the current process token runs as.
pub fn current_process_user_sid() -> Result<Vec<u8>> {
    let mut token = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo handle; OpenProcessToken writes a token handle into `token`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("OpenProcessToken");
    }
    let token = Handle(token);
    let mut buffer = [0usize;
        (size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut returned = 0u32;
    // SAFETY: `buffer` is pointer-aligned with room for a TOKEN_USER holding one SID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * size_of::<usize>()) as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("GetTokenInformation(TokenUser)");
    }
    // SAFETY: GetTokenInformation succeeded and wrote a complete TOKEN_USER into `buffer`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let sid_ptr = token_user.User.Sid;
    // SAFETY: `sid_ptr` comes from the freshly queried TOKEN_USER and is either null or a valid SID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if sid_ptr.is_null() || unsafe { IsValidSid(sid_ptr) } == 0 {
        bail!("process token user has no valid SID");
    }
    // SAFETY: `sid_ptr` passed IsValidSid; GetLengthSid only reads the SID header.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid_length = unsafe { GetLengthSid(sid_ptr) } as usize;
    if sid_length == 0 || sid_length > buffer.len() * size_of::<usize>() {
        bail!("process token user SID length is out of range");
    }
    // SAFETY: `sid_ptr` addresses `sid_length` initialized bytes inside the token buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { std::slice::from_raw_parts(sid_ptr.cast::<u8>(), sid_length) }.to_vec();
    Ok(sid)
}

/// Raw SID bytes for a local user account, rejecting unsafe names and service accounts.
pub fn resolve_local_user_sid(username: &str) -> Result<Vec<u8>> {
    if !crate::config::is_safe_username(username) || username.eq_ignore_ascii_case("SYSTEM") {
        bail!("refusing SID lookup for unsafe or service username: {username:?}");
    }
    let name_w = wide(OsStr::new(username));
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut account_type = 0;
    // SAFETY: probe pass with NUL-terminated `name_w`; null buffers query required sizes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let probe = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name_w.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut account_type,
        )
    };
    if probe == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || sid_len == 0 {
            return Err(error).context("probe account name for SID length");
        }
    }
    let mut sid_buf = vec![0u32; (sid_len as usize).div_ceil(size_of::<u32>())];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    let mut resolved_len = sid_len;
    let mut resolved_domain_len = domain_buf.len() as u32;
    // SAFETY: second pass with u32-aligned `sid_buf`, valid `domain_buf`, and NUL-terminated `name_w`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let resolved = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name_w.as_ptr(),
            sid_buf.as_mut_ptr().cast(),
            &mut resolved_len,
            domain_buf.as_mut_ptr(),
            &mut resolved_domain_len,
            &mut account_type,
        )
    };
    if resolved == 0 {
        return Err(std::io::Error::last_os_error()).context("resolve account name to SID");
    }
    if account_type != SidTypeUser {
        bail!("{username:?} does not resolve to a user account");
    }
    let sid_ptr = sid_buf.as_mut_ptr().cast();
    // SAFETY: LookupAccountNameW reported success and wrote the SID into the aligned `sid_buf`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { IsValidSid(sid_ptr) } == 0 {
        bail!("resolved SID for {username:?} is invalid");
    }
    // SAFETY: `sid_ptr` is a validated SID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { is_service_well_known_sid(sid_ptr) } {
        bail!("{username:?} resolves to a well-known service SID");
    }
    // SAFETY: `sid_ptr` is a validated SID; GetLengthSid only reads the SID header.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid_length = unsafe { GetLengthSid(sid_ptr) } as usize;
    if sid_length == 0 || sid_length > sid_buf.len() * size_of::<u32>() {
        bail!("resolved SID length for {username:?} is out of range");
    }
    // SAFETY: `sid_ptr` addresses `sid_length` initialized bytes inside `sid_buf`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { std::slice::from_raw_parts(sid_ptr.cast::<u8>(), sid_length) }.to_vec();
    Ok(sid)
}

/// Formats raw binary SID bytes into canonical SDDL string form without raw pointer reads.
fn format_sid_string(sid: &[u8]) -> Option<String> {
    if sid.len() < 8 {
        return None;
    }
    let rev = sid[0];
    let sub_count = usize::from(sid[1]);
    if sub_count > 15 || sid.len() != 8 + sub_count * 4 {
        return None;
    }
    let authority = u64::from_be_bytes([0, 0, sid[2], sid[3], sid[4], sid[5], sid[6], sid[7]]);
    let mut out = if authority >= (1u64 << 32) {
        format!("S-{rev}-0x{authority:012X}")
    } else {
        format!("S-{rev}-{authority}")
    };
    for chunk in sid[8..].chunks_exact(4) {
        let sub = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        use std::fmt::Write;
        let _ = write!(&mut out, "-{sub}");
    }
    Some(out)
}

/// Profile directory of a local user, read from HKLM ProfileList via the account SID.
pub fn resolve_user_profile_dir(username: &str) -> Option<PathBuf> {
    let sid = resolve_local_user_sid(username).ok()?;
    let sid_str = format_sid_string(&sid)?;
    let key_path = wide(OsStr::new(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid_str}"
    )));
    let mut key = ptr::null_mut();
    // SAFETY: `key_path` is NUL-terminated; `key` receives the opened key handle.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    } != 0
    {
        return None;
    }
    let key = RegistryKey(key);
    let value_name = wide(OsStr::new("ProfileImagePath"));
    let mut data = [0u16; 512];
    let mut data_len = (data.len() * size_of::<u16>()) as u32;
    let mut value_type = 0u32;
    // SAFETY: `data` is a live u16 buffer of `data_len` bytes; `key` stays open until the guard drops.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            data.as_mut_ptr().cast(),
            &mut data_len,
        )
    };
    if status != 0 || (value_type != REG_SZ && value_type != REG_EXPAND_SZ) {
        return None;
    }
    let data_len = (data_len as usize).min(data.len() * size_of::<u16>());
    let chars = data_len / size_of::<u16>();
    let end = data[..chars]
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(chars);
    let profile = expand_profile_path(&data[..end]);
    if profile.as_os_str().is_empty() {
        None
    } else {
        Some(profile)
    }
}

/// Expands a leading %SystemDrive% or %SystemRoot% (case-insensitive) from the environment.
fn expand_profile_path(wide_path: &[u16]) -> PathBuf {
    let text = String::from_utf16_lossy(wide_path);
    let lowered = text.to_ascii_lowercase();
    let (replacement, rest) = if lowered.starts_with("%systemdrive%") {
        (
            std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string()),
            &text["%SystemDrive%".len()..],
        )
    } else if lowered.starts_with("%systemroot%") {
        (
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
            &text["%SystemRoot%".len()..],
        )
    } else {
        return PathBuf::from(OsString::from_wide(wide_path));
    };
    PathBuf::from(format!("{replacement}{rest}"))
}

fn directory_identity(handle: HANDLE) -> Result<(u32, u32, u32)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: Handle is open and info is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error()).context("inspect data directory");
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        bail!("data path is not a regular directory");
    }
    if info.nFileIndexHigh == 0 && info.nFileIndexLow == 0 {
        bail!("filesystem does not expose a stable directory identity");
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn open_data_directory(path: &Path, share: u32) -> Result<Handle> {
    validate_path_form(path)?;
    let name = wide(path.as_os_str());
    // SAFETY: Name is terminated and the flags open the directory itself without following a reparse point.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_READ_ATTRIBUTES,
            share,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open data directory {}", path.display()));
    }
    Ok(Handle(handle))
}

/// Validates the executable and application tree; portable data may be writable in its config directory.
pub fn validate_app_tree(executable: &Path, data_dir: &Path) -> Result<TrustGuard> {
    validate_path_form(executable)?;
    validate_path_form(data_dir)?;
    let app = executable
        .parent()
        .context("Throne executable has no parent directory")?;
    if app.parent().is_none() {
        bail!("refusing filesystem root as Throne application directory");
    }
    let (mut guard, app) = validate_ancestors(app)?;
    if !inspect(&app, false, &mut guard)? {
        bail!("application path is not a directory");
    }
    let app_identity = directory_identity(guard.handles.last().expect("application handle").0)?;
    let portable = match open_data_directory(
        data_dir,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    ) {
        Ok(data) => directory_identity(data.0).is_ok_and(|id| id == app_identity),
        Err(_) => false,
    };
    let mut pending = Vec::new();
    for entry in std::fs::read_dir(&app).with_context(|| format!("read {}", app.display()))? {
        let entry = entry?;
        let path = entry.path();
        if portable
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("config")
        {
            let handle = open_data_directory(&path, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
            directory_identity(handle.0)
                .with_context(|| format!("inspect portable config {}", path.display()))?;
            guard.handles.push(handle);
        } else {
            pending.push(path);
        }
    }
    while let Some(path) = pending.pop() {
        if inspect(&path, false, &mut guard)? {
            for entry in
                std::fs::read_dir(&path).with_context(|| format!("read {}", path.display()))?
            {
                pending.push(entry?.path());
            }
        }
    }
    if !executable.is_file() {
        bail!("Throne executable not found: {}", executable.display());
    }
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_creation_is_allowed_but_replacement_is_not() {
        assert!(!allows_untrusted_write(
            FILE_WRITE_DATA | FILE_APPEND_DATA,
            true
        ));
        assert!(allows_untrusted_write(FILE_WRITE_DATA, false));
        assert!(allows_untrusted_write(FILE_DELETE_CHILD, true));
        assert!(allows_untrusted_write(WRITE_DAC | WRITE_OWNER, true));
        assert!(allows_untrusted_write(GENERIC_ALL, true));
    }

    #[test]
    fn accepts_only_local_paths_without_streams_or_controls() {
        assert!(validate_path_form(Path::new(r"C:\Program Files\Throne\Throne.exe")).is_ok());
        assert!(validate_path_form(Path::new(r"\\?\C:\Program Files\Throne.exe")).is_ok());
        assert!(validate_path_form(Path::new(r"\\server\share\Throne.exe")).is_err());
        assert!(validate_path_form(Path::new(r"C:\Throne.exe:evil")).is_err());
        assert!(validate_path_form(Path::new("C:\\Throne\u{1}\\Throne.exe")).is_err());
        assert!(validate_path_form(Path::new(r"C:\Throne\..\other.exe")).is_err());
    }

    #[test]
    fn directory_identity_distinguishes_data_dirs() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let a_handle = open_data_directory(
            a.path(),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .unwrap();
        let second_handle = open_data_directory(
            a.path(),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .unwrap();
        let b_handle = open_data_directory(
            b.path(),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .unwrap();
        assert_eq!(
            directory_identity(a_handle.0).unwrap(),
            directory_identity(second_handle.0).unwrap()
        );
        assert_ne!(
            directory_identity(a_handle.0).unwrap(),
            directory_identity(b_handle.0).unwrap()
        );
    }

    #[test]
    fn refuses_user_owned_temporary_config() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(&file, "").unwrap();
        assert!(validate_config_path(&file).is_err());
    }

    #[test]
    fn service_well_known_sid_detects_local_system() {
        let mut sid = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>())];
        let mut sid_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid` is a u32-aligned SECURITY_MAX_SID_SIZE buffer for CreateWellKnownSid.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinLocalSystemSid,
                    ptr::null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut sid_len,
                )
            },
            0
        );
        // SAFETY: `sid` holds a freshly created well-known SYSTEM SID.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert!(unsafe { is_service_well_known_sid(sid.as_mut_ptr().cast()) });
        sid_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: the same buffer is reused for the Administrators well-known SID.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    ptr::null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut sid_len,
                )
            },
            0
        );
        // SAFETY: `sid` now holds the Administrators well-known SID, not a service SID.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert!(!unsafe { is_service_well_known_sid(sid.as_mut_ptr().cast()) });
    }

    #[test]
    fn current_process_user_sid_matches_itself() {
        let sid = current_process_user_sid().expect("current process user SID");
        assert!(sids_equal(&sid, &sid));
    }

    #[test]
    fn resolve_local_user_sid_rejects_system_and_invalid() {
        assert!(resolve_local_user_sid("SYSTEM").is_err());
        assert!(resolve_local_user_sid("../bad").is_err());
        assert!(resolve_local_user_sid("").is_err());
    }

    #[test]
    fn format_sid_string_round_trips_current_user_sid() {
        let sid = current_process_user_sid().expect("current process user SID");
        let text = format_sid_string(&sid).expect("formatted SDDL SID");
        let text_w = wide(OsStr::new(&text));
        let mut parsed = ptr::null_mut();
        // SAFETY: `text_w` is NUL-terminated and `parsed` receives a LocalAlloc'd SID freed by Local.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_ne!(
            unsafe { ConvertStringSidToSidW(text_w.as_ptr(), &mut parsed) },
            0
        );
        assert!(!parsed.is_null());
        let _parsed = Local(parsed);
        let aligned = copy_aligned_sid(&sid);
        // SAFETY: `parsed` and `aligned` both point to live, valid, aligned SIDs.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_ne!(
            unsafe { EqualSid(parsed, aligned.as_ptr().cast_mut().cast()) },
            0
        );
        assert_eq!(format_sid_string(&[1, 1, 0, 0]), None);
        assert_eq!(format_sid_string(&[1, 16, 0, 0, 0, 0, 0, 5]), None);
        let _ = resolve_user_profile_dir("SYSTEM");
    }
}
