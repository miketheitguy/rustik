//! Validate the file we actually read. Never check a path and reopen it for PEM parsing.
use anyhow::{Result, ensure};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct CaFile {
    pub path: PathBuf,
}

impl CaFile {
    pub fn new(_base: &Path, path: PathBuf) -> Self {
        Self { path }
    }

    pub fn open(&self) -> Result<File> {
        #[cfg(windows)]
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

#[cfg(all(test, target_os = "linux"))]
#[test]
fn certificate_paths_reject_redirection() -> Result<()> {
    use std::{fs, io::Read};
    let root = std::env::temp_dir().join(format!("rustik-pem-{}", std::process::id()));
    fs::create_dir(&root)?;
    let dir = root.join("tls");
    fs::create_dir(&dir)?;
    let leaf = dir.join("é.pem");
    fs::write(&leaf, "fixture")?;
    let mut data = String::new();
    open(&leaf)?.read_to_string(&mut data)?;
    assert_eq!(data, "fixture");
    assert!(open(&dir).is_err());
    assert!(open(&dir.join("../tls/é.pem")).is_err());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        symlink(&dir, root.join("alias"))?;
        symlink(&leaf, root.join("link"))?;
        assert!(open(&root.join("link")).is_err());
        assert!(open(&root.join("alias/é.pem")).is_err());
    }
    fs::remove_dir_all(root)?;
    Ok(())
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
