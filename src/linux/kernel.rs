//! Narrow Linux syscall boundary. Called before the runtime starts any threads.
#![allow(unsafe_code)]
use anyhow::{Context, Result, ensure};
use std::{
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

// Inspect the startup thread before seccomp. Enabling a shadow stack after
// entering Rust would strand existing return addresses on the ordinary stack.
#[cfg(target_arch = "x86_64")]
pub fn hardware_status() -> String {
    const ARCH_SHSTK_STATUS: i32 = 0x5005;
    let mut status = 0_u64;
    // SAFETY: This read-only request fills one writable unsigned long.
    let rc = unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SHSTK_STATUS, &mut status) };
    format!("x86 shadow stack · {}", feature(rc == 0, status & 1 != 0))
}

#[cfg(target_arch = "aarch64")]
pub fn hardware_status() -> String {
    const PR_GET_SHADOW_STACK_STATUS: i32 = 74;
    let mut status = 0_u64;
    // SAFETY: PR_GET_SHADOW_STACK_STATUS writes one unsigned long to arg2.
    let rc = unsafe {
        libc::prctl(
            PR_GET_SHADOW_STACK_STATUS,
            &mut status,
            0_usize,
            0_usize,
            0_usize,
        )
    };
    // SAFETY: The getter returns the tag settings directly, with unused arguments zero.
    let tags = unsafe {
        libc::prctl(
            libc::PR_GET_TAGGED_ADDR_CTRL,
            0_usize,
            0_usize,
            0_usize,
            0_usize,
        )
    };
    format!(
        "ARM GCS · {} · MTE fault checking · {}",
        feature(rc == 0, status & 1 != 0),
        feature(tags >= 0, tags & 0b110 != 0)
    )
}

fn feature(known: bool, active: bool) -> &'static str {
    match (known, active) {
        (false, _) => "unavailable",
        (true, false) => "inactive",
        (true, true) => "active",
    }
}

pub fn user_id() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments and always succeeds.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
pub fn check_udp_filter() -> io::Result<()> {
    // std::net::UdpSocket::bind would hit the separate seccomp bind denial.
    // Use an unbound socket to exercise Landlock's automatic ephemeral bind.
    // SAFETY: socket takes three scalar constants and returns a fresh descriptor.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The new socket is an owned IPv4 datagram descriptor.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    socket.connect("127.0.0.1:53")?;
    assert_eq!(
        socket.connect("127.0.0.1:54").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    Ok(())
}

#[cfg(test)]
pub fn check_memory_policy() {
    let read = |option| {
        // SAFETY: The three PR_GET operations return a scalar with no pointers.
        unsafe { libc::prctl(option, 0_usize, 0_usize, 0_usize, 0_usize) }
    };
    assert_eq!(read(libc::PR_GET_NO_NEW_PRIVS), 1);
    assert_eq!(read(libc::PR_GET_DUMPABLE), 0);
    let mdwe = read(libc::PR_GET_MDWE);
    assert!(mdwe >= 0 && mdwe & libc::PR_MDWE_REFUSE_EXEC_GAIN as i32 != 0);
}

#[cfg(test)]
pub fn check_no_exec_mapping() -> io::Result<()> {
    // SAFETY: Allocate our own private page. Never read or execute its contents.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
            -1,
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The live mapping is exclusively owned and page aligned.
    let rc = unsafe { libc::mprotect(page, 4096, libc::PROT_EXEC) };
    let error = io::Error::last_os_error();
    // SAFETY: Release the region, even if the filter regressed.
    unsafe { libc::munmap(page, 4096) };
    assert_eq!(rc, -1);
    assert_eq!(error.raw_os_error(), Some(libc::ENOSYS));
    Ok(())
}

pub fn set(option: libc::c_int, value: libc::c_ulong) -> io::Result<()> {
    // SAFETY: Only scalar PR_SET_* operations are used. Unused arguments are zero.
    if unsafe { libc::prctl(option, value, 0_usize, 0_usize, 0_usize) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn landlock_abi() -> io::Result<i32> {
    // SAFETY: LANDLOCK_CREATE_RULESET_VERSION takes a null pointer and zero size.
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0_usize, 0_usize, 1_u32) };
    if abi < 1 {
        return Err(io::Error::last_os_error());
    }
    Ok(abi as i32)
}

pub const NET_BIND_SERVICE: u32 = 1 << 10;

// The landlock crate currently models ABI 10. ABI 12 adds a trailing
// handled_permissions field. Never allow namespace acquisition. The only
// possible capability exception is binding the privileged ident port.
pub fn restrict_namespaces_and_capabilities(allow_bind: bool) -> io::Result<()> {
    const NAMESPACE_USE: u64 = 1;
    const CAPABILITY_USE: u64 = 2;
    let fields = [0_u64, 0, 0, 0, 0, 0, NAMESPACE_USE | CAPABILITY_USE];
    // SAFETY: Seven initialized u64s match the v12 ruleset layout, no padding.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            fields.as_ptr(),
            size_of_val(&fields),
            0_u32,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The positive result is an owned ruleset descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if allow_bind {
        const RULE_CAPABILITY: u32 = 4;
        let rule = [CAPABILITY_USE, u64::from(NET_BIND_SERVICE), 0_u64];
        // SAFETY: The live ruleset receives a v12 landlock_capability_attr
        // (permissions, allowed_capabilities, quiet_capabilities) and no flags.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd.as_raw_fd(),
                RULE_CAPABILITY,
                rule.as_ptr(),
                0_u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: The ruleset fd is live and TSYNC (bit 3) is supported since ABI 8.
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd.as_raw_fd(), 8_u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn seal_executable() -> Result<()> {
    let exe = fs::metadata("/proc/self/exe")?;
    let maps = fs::read_to_string("/proc/self/maps")?;
    let mut text_sealed = false;
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let range = parts.next().context("Missing mapping")?;
        let perms = parts.next().context("Missing permissions")?;
        let _offset = parts.next();
        let dev = parts.next().context("Missing device")?;
        let ino = parts.next().context("Missing inode")?.parse::<u64>()?;
        if ino != exe.ino() || !matches!(perms, "r-xp" | "r--p") {
            continue;
        }
        let (major, minor) = dev.split_once(':').context("Bad device")?;
        if libc::makedev(
            u32::from_str_radix(major, 16)?,
            u32::from_str_radix(minor, 16)?,
        ) != exe.dev()
        {
            continue;
        }
        let (start, end) = range.split_once('-').context("Bad mapping")?;
        let start = usize::from_str_radix(start, 16)?;
        let len = usize::from_str_radix(end, 16)?
            .checked_sub(start)
            .context("Bad mapping length")?;
        ensure!(len > 0, "Empty mapping");
        // SAFETY: mseal only adds restrictions. Seal fixed private, nonwritable
        // executable-file segments after relocation, never the heap or thread stacks.
        if unsafe { libc::syscall(libc::SYS_mseal, start, len, 0_usize) } != 0 {
            return Err(io::Error::last_os_error()).context("mseal");
        }
        text_sealed |= perms == "r-xp";
    }
    ensure!(text_sealed, "Executable mapping not found");
    Ok(())
}
