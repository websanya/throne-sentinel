use anyhow::{Context, Result, bail};
use std::{
    ffi::OsStr,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GENERIC_ALL, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
        Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT},
        CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
        WRITE_DAC, WRITE_OWNER,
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
}
