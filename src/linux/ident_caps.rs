//! Reduce the calling thread's existing capabilities before any worker I/O.
#![allow(unsafe_code)]
use crate::kernel::NET_BIND_SERVICE;
use std::{fs, io};

// Linux capability ABI v3 uses two 32-bit words per capability set.
#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Sets {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn current(header: &mut Header) -> io::Result<[Sets; 2]> {
    let mut sets = [Sets::default(); 2];
    // SAFETY: pid zero selects this thread. The writable v3 header and two
    // contiguous __user_cap_data_struct values remain valid for the syscall.
    if unsafe { libc::syscall(libc::SYS_capget, header, sets.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sets)
}

pub fn restrict(port: u16) -> io::Result<bool> {
    let mut header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let before = current(&mut header)?;
    let keep = port == 113
        && before[0].effective & NET_BIND_SERVICE != 0
        && fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|start| start > u32::from(port));
    let mut after = [Sets::default(); 2];
    if keep {
        after[0].effective = NET_BIND_SERVICE;
        after[0].permitted = NET_BIND_SERVICE;
    }
    // Clearing inheritable also clears ambient capabilities. no_new_privs
    // is already set and the worker's seccomp policy denies capset and exec.
    if before != after {
        // SAFETY: Both inputs have the v3 layout above. The sets are a subset
        // of this thread's existing sets and contain no uninitialized bytes.
        if unsafe { libc::syscall(libc::SYS_capset, &header, after.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if current(&mut header)? != after {
            return Err(io::Error::other("Unexpected ident capabilities"));
        }
    }
    Ok(keep)
}
