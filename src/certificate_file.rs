//! Validate the file we actually read. Never check a path and reopen it for PEM parsing.
use anyhow::{Result, ensure};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

/// Keep the trusted profile base with its CA path across async reconnects.
#[derive(Clone, Debug)]
pub struct CaFile {
    pub path: PathBuf,
    #[cfg(all(windows, feature = "msix"))]
    root: PathBuf,
}

impl CaFile {
    pub fn new(_base: &Path, path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(all(windows, feature = "msix"))]
            root: _base.to_path_buf(),
        }
    }

    pub fn open(&self) -> Result<File> {
        #[cfg(all(windows, feature = "msix"))]
        {
            package::open_under(&self.root, &self.path)
        }
        #[cfg(all(windows, not(feature = "msix")))]
        {
            let file = File::open(&self.path)?;
            ensure!(
                file.metadata()?.is_file(),
                "Expected a regular certificate file"
            );
            Ok(file)
        }
        #[cfg(target_os = "linux")]
        {
            open(&self.path)
        }
    }
}

#[cfg(all(test, any(target_os = "linux", feature = "msix")))]
#[test]
fn certificate_paths_reject_redirection() -> Result<()> {
    use std::{fs, io::Read};
    let root = std::env::temp_dir().join(format!("rustik-pem-{}", std::process::id()));
    fs::create_dir(&root)?;
    let dir = root.join("tls");
    fs::create_dir(&dir)?;
    let leaf = dir.join("é.pem");
    fs::write(&leaf, "fixture")?;
    #[cfg(target_os = "linux")]
    let checked = open;
    #[cfg(windows)]
    let checked = |p: &Path| package::open_under(&root, p);
    let mut data = String::new();
    checked(&leaf)?.read_to_string(&mut data)?;
    assert_eq!(data, "fixture");
    assert!(checked(&dir).is_err());
    assert!(checked(&dir.join("../tls/é.pem")).is_err());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        symlink(&dir, root.join("alias"))?;
        symlink(&leaf, root.join("link"))?;
        assert!(checked(&root.join("link")).is_err());
        assert!(checked(&root.join("alias/é.pem")).is_err());
    }
    #[cfg(windows)]
    {
        fs::hard_link(&leaf, root.join("alias"))?;
        assert!(checked(&leaf).is_err());
        assert!(checked(&root.join("alias")).is_err());
        assert!(checked(&root.with_file_name("elsewhere")).is_err());
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[cfg(all(windows, feature = "msix"))]
mod package {
    use super::*;
    use std::{
        ffi::OsString,
        fs::OpenOptions,
        os::windows::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
        path::{Component, PathBuf},
    };
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
            GetFinalPathNameByHandleW,
        },
    };

    #[allow(unsafe_code)]
    fn resolved(file: &File) -> Result<PathBuf> {
        let mut buf = vec![0; 32768];
        // SAFETY: The file owns this handle for the call. Windows receives the full writable slice.
        let n = unsafe {
            GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, FILE_NAME_NORMALIZED)
        } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(n < buf.len(), "Certificate path too long");
        Ok(OsString::from_wide(&buf[..n]).into())
    }

    #[allow(unsafe_code)]
    pub(super) fn open_under(root: &Path, path: &Path) -> Result<File> {
        let relative = path.strip_prefix(root)?;
        ensure!(
            root.is_absolute() && relative.file_name().is_some(),
            "Invalid package path"
        );
        // Hold each directory without delete sharing while descending. Reject junctions
        // and symlinks on the handle, including the package data directory itself.
        let mut dirs = Vec::new();
        let mut current = root.to_owned();
        for part in relative.components() {
            ensure!(
                matches!(part, Component::Normal(_))
                    && !part.as_os_str().to_string_lossy().contains(':'),
                "Invalid certificate path"
            );
            let dir = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(&current)?;
            let meta = dir.metadata()?;
            ensure!(
                meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                "Invalid certificate directory"
            );
            dirs.push(dir);
            current.push(part);
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(current)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
            "Invalid certificate file"
        );
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: The file owns this handle and the output structure is writable.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }?;
        ensure!(
            info.nNumberOfLinks == 1 && resolved(&file)?.starts_with(resolved(&dirs[0])?),
            "Certificate must stay in LocalState"
        );
        Ok(file)
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn open(path: &Path) -> Result<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };
    // openat is available under the existing seccomp policy. Resolve every
    // component relative to its pinned parent and never follow a link.
    let mut parent: Option<File> = None;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        ensure!(
            part != Component::ParentDir,
            "Certificate path cannot contain .."
        );
        let name = CString::new(part.as_os_str().as_bytes())?;
        let base = parent.as_ref().map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
        let flags = if parts.peek().is_some() {
            libc::O_PATH | libc::O_DIRECTORY
        } else {
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY
        };
        // SAFETY: The parent and terminated name are live. No creation flags.
        let fd = unsafe {
            libc::openat(
                base,
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: A successful openat returns a fresh owned descriptor.
        parent = Some(unsafe { File::from_raw_fd(fd) });
    }
    let file = parent.ok_or_else(|| anyhow::anyhow!("Empty certificate path"))?;
    ensure!(
        file.metadata()?.is_file(),
        "Expected a regular certificate file"
    );
    Ok(file)
}
