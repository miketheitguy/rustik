//! Own dedicated password pages so locking or wiping them never affects the heap.
#![allow(unsafe_code)]
use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs::File,
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd},
    ptr::NonNull,
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

const MAX: usize = 16 * 1024;
#[derive(Clone)]
pub struct Password(Arc<Storage>);

enum Storage {
    Pages(Pages),
    Unlocked(Zeroizing<String>),
}

// SAFETY: Storage owns its mapping and has no thread-affine resources.
// The last Arc may wipe and unmap it on the export or enrollment worker.
unsafe impl Send for Storage {}
// SAFETY: Password exposes only immutable UTF-8 after initialization. The
// mutable PIN uses a separate Pages allocation, never shared via Storage.
unsafe impl Sync for Storage {}

struct Pages {
    start: NonNull<u8>,
    len: usize,
    secret: bool,
}

impl Pages {
    fn allocate(value: &str, secret: bool) -> io::Result<Self> {
        let len = value.len();
        let file = if secret {
            // SAFETY: memfd_secret has one scalar flags argument, returning a new fd.
            let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: The successful syscall transfers ownership of this fd.
            let file = unsafe { File::from_raw_fd(fd as i32) };
            file.set_len(len as u64)?;
            Some(file)
        } else {
            None
        };
        let (flags, fd) = match &file {
            Some(f) => (libc::MAP_SHARED, f.as_raw_fd()),
            None => (libc::MAP_ANONYMOUS | libc::MAP_PRIVATE, -1),
        };
        // SAFETY: The kernel chooses a fresh region. The optional backing fd
        // lives across mmap and is sized to the checked, nonzero input length.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                fd,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(start) = NonNull::new(raw.cast::<u8>()) else {
            // SAFETY: Release the successful but unusable null-address mapping.
            unsafe { libc::munmap(raw, len) };
            return Err(io::Error::other("Unexpected null mapping"));
        };
        if !secret {
            // SAFETY: This mapping is writable, page-aligned and uniquely owned.
            // Secret memory is already locked and excluded from dumps by Linux.
            if unsafe { libc::madvise(raw, len, libc::MADV_DONTDUMP) } != 0
                // SAFETY: Same dedicated mapping and length as above.
                || unsafe { libc::mlock(raw, len) } != 0
            {
                let error = io::Error::last_os_error();
                // SAFETY: No references or secrets exist in the fresh mapping yet.
                unsafe { libc::munmap(raw, len) };
                return Err(error);
            }
        }
        // SAFETY: The source is distinct and the mapping covers exactly len bytes.
        unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), start.as_ptr(), len) };
        Ok(Self { start, len, secret })
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: The last owner has exclusive access. Wipe before munmap,
        // which releases the lock and removes the last mapping of the secret fd.
        unsafe {
            std::slice::from_raw_parts_mut(self.start.as_ptr(), self.len).zeroize();
            libc::munmap(self.start.as_ptr().cast(), self.len);
        }
    }
}

/// A fixed 63-byte UTF-8 PIN and a trailing NUL, never reallocated.
pub struct LockedPin {
    pages: Pages,
    len: usize,
}
// SAFETY: Private mapping with a single owner, no pointers retained by libfido2.
// Transferred once from the terminal prompt to the blocking worker.
unsafe impl Send for LockedPin {}
impl LockedPin {
    pub fn new() -> Result<Self> {
        let pages =
            Pages::allocate(&"\0".repeat(64), false).context("Cannot lock FIDO2 PIN memory")?;
        Ok(Self { pages, len: 0 })
    }
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: The mapping contains exactly 64 initialized bytes and is exclusively borrowed.
        unsafe { std::slice::from_raw_parts_mut(self.pages.start.as_ptr(), 64) }
    }
    pub fn as_c_str(&self) -> &std::ffi::CStr {
        // SAFETY: The mapping is live and zero-initialized. Push only appends non-NUL
        // UTF-8, preserving the terminator. Pop wipes the entire removed character.
        unsafe { std::ffi::CStr::from_ptr(self.pages.start.as_ptr().cast()) }
    }
    pub fn count(&self) -> usize {
        self.as_c_str()
            .to_bytes()
            .iter()
            .filter(|b| **b & 0xc0 != 0x80)
            .count()
    }
    pub fn push(&mut self, c: char) -> bool {
        let offset = self.len;
        if c == '\0' || offset + c.len_utf8() > 63 {
            return false;
        }
        self.len += c.encode_utf8(&mut self.bytes()[offset..]).len();
        true
    }
    pub fn pop(&mut self) {
        if let Some(start) = self
            .as_c_str()
            .to_bytes()
            .iter()
            .rposition(|b| *b & 0xc0 != 0x80)
        {
            self.bytes()[start..].zeroize();
            self.len = start;
        }
    }
}

impl Password {
    pub fn load(name: &str, strict: bool, notices: &mut Vec<String>) -> Result<Self> {
        let file_key = format!("{name}_FILE");
        let mut text = Zeroizing::new(String::new());
        if let Some(path) = env::var_os(&file_key) {
            ensure!(
                env::var_os(name).is_none(),
                "Choose only one of {file_key} or {name}"
            );
            let file = File::open(path).with_context(|| format!("Cannot open {file_key}"))?;
            ensure!(
                file.metadata()?.is_file(),
                "Expected regular file for {file_key}"
            );
            text.reserve_exact(MAX + 3);
            file.take((MAX + 3) as u64).read_to_string(&mut text)?;
            if text.ends_with('\n') {
                text.pop();
                if text.ends_with('\r') {
                    text.pop();
                }
            }
        } else {
            *text = env::var(name).map_err(|_| anyhow::anyhow!("Set {name} or {file_key}"))?;
        }
        let password = Self::new(&text, strict)?;
        notices.push(format!(
            "{name} storage · {}",
            match &*password.0 {
                Storage::Pages(p) if p.secret => "memfd_secret",
                Storage::Pages(_) => "mlock + DONTDUMP",
                Storage::Unlocked(_) => "WARNING · unlocked memory",
            }
        ));
        Ok(password)
    }

    pub fn new(value: &str, strict: bool) -> Result<Self> {
        ensure!(
            (1..=MAX).contains(&value.len()) && !value.contains('\0'),
            "Invalid password length or NUL"
        );
        let data = match Pages::allocate(value, true).or_else(|_| Pages::allocate(value, false)) {
            Ok(p) => Storage::Pages(p),
            Err(_) if !strict => Storage::Unlocked(Zeroizing::new(value.to_owned())),
            Err(e) => return Err(e).context("Cannot lock credential memory"),
        };
        Ok(Self(Arc::new(data)))
    }

    pub fn as_str(&self) -> &str {
        match &*self.0 {
            Storage::Unlocked(s) => s.as_str(),
            // SAFETY: Only validated UTF-8 was copied into these pages. No other
            // owner can write to them before the last Arc is dropped.
            Storage::Pages(p) => unsafe {
                std::str::from_utf8_unchecked(std::slice::from_raw_parts(p.start.as_ptr(), p.len))
            },
        }
    }
}
