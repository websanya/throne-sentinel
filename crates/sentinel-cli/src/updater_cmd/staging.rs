use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub(super) const PROGRAM_DIR_ACL: &str =
    "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

pub(super) fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

pub(super) fn copy_tree(source: &Path, target: &Path, program: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if is_link(&metadata) || !metadata.is_dir() {
        bail!("refusing non-directory or symlink {}", source.display());
    }
    #[cfg(windows)]
    if program {
        crate::install_windows::create_directory_with_acl(target, PROGRAM_DIR_ACL)?;
    } else {
        fs::create_dir_all(target)?;
    }
    #[cfg(not(windows))]
    {
        let _ = program;
        fs::create_dir_all(target)?;
    }
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let dest = target.join(entry.file_name());
        if is_link(&metadata) {
            bail!("refusing symlink in {}", entry.path().display());
        }
        if metadata.is_dir() {
            copy_tree(&entry.path(), &dest, program)?;
        } else if metadata.is_file() {
            #[cfg(windows)]
            if program {
                let mut input = fs::File::open(entry.path())?;
                let mut output = crate::install_windows::create_protected_file(&dest, true)?;
                std::io::copy(&mut input, &mut output)?;
                output.sync_all()?;
                continue;
            }
            fs::copy(entry.path(), dest)?;
        } else {
            bail!("unsupported file in {}", source.display());
        }
    }
    Ok(())
}

pub(super) fn backup_name(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".prev.{}", std::process::id()));
    PathBuf::from(name)
}

pub(super) fn restore_binaries(swapped: &[(PathBuf, PathBuf)]) -> Result<()> {
    let mut failures = Vec::new();
    for (target, backup) in swapped.iter().rev() {
        if !fs::symlink_metadata(backup).is_ok_and(|m| m.is_file() && !is_link(&m)) {
            failures.push(format!("missing backup {}", backup.display()));
            continue;
        }
        if target.exists()
            && let Err(error) =
                fs::remove_file(target).with_context(|| format!("remove {}", target.display()))
        {
            failures.push(format!("{error:#}"));
            continue;
        }
        if let Err(error) =
            fs::rename(backup, target).with_context(|| format!("restore {}", target.display()))
        {
            failures.push(format!("{error:#}"));
        }
    }
    if !failures.is_empty() {
        bail!("{}", failures.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_portable_configuration_and_restores_files() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir_all(source.join("config")).unwrap();
        fs::write(source.join("config/api.key"), b"portable").unwrap();
        let staged = dir.path().join("stage");
        copy_tree(&source, &staged, false).unwrap();
        assert_eq!(
            fs::read(staged.join("config/api.key")).unwrap(),
            b"portable"
        );
        let target = dir.path().join("app.exe");
        fs::write(&target, b"old").unwrap();
        let backup = backup_name(&target);
        fs::rename(&target, &backup).unwrap();
        fs::write(&target, b"new").unwrap();
        restore_binaries(&[(target.clone(), backup)]).unwrap();
        assert_eq!(fs::read(target).unwrap(), b"old");
    }

    #[test]
    fn rollback_continues_when_one_backup_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let intact = dir.path().join("intact.exe");
        let restored = dir.path().join("restored.exe");
        let backup = dir.path().join("backup.exe");
        fs::write(&intact, b"new").unwrap();
        fs::write(&restored, b"new").unwrap();
        fs::write(&backup, b"old").unwrap();
        assert!(
            restore_binaries(&[
                (restored.clone(), backup),
                (intact.clone(), dir.path().join("missing"))
            ])
            .is_err()
        );
        assert_eq!(fs::read(intact).unwrap(), b"new");
        assert_eq!(fs::read(restored).unwrap(), b"old");
    }
}
