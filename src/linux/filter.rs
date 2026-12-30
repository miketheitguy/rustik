//! Default-deny syscall policy for the TUI, DNS, TLS and Tokio's thread pool.
use anyhow::Result;
use libc::*;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op,
    SeccompCondition as Cond, SeccompFilter, SeccompRule as Rule,
};
use std::collections::BTreeMap;

pub fn install(worker: bool, child: Option<u32>) -> Result<()> {
    let mut calls: BTreeMap<_, Vec<Rule>> = [
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_close,
        SYS_lseek,
        SYS_pread64,
        SYS_pwrite64,
        SYS_fstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_openat,
        SYS_getdents64,
        SYS_readlinkat,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_getcwd,
        SYS_unlinkat,
        SYS_renameat,
        SYS_renameat2,
        SYS_mkdirat,
        SYS_fsync,
        SYS_fdatasync,
        SYS_fcntl,
        SYS_dup,
        SYS_dup3,
        SYS_pipe2,
        SYS_munmap,
        SYS_madvise,
        SYS_brk,
        SYS_mremap,
        SYS_futex,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_rt_sigtimedwait,
        SYS_getpid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_gettimeofday,
        SYS_nanosleep,
        SYS_sched_yield,
        SYS_sched_getaffinity,
        SYS_getrandom,
        SYS_uname,
        SYS_sysinfo,
        SYS_eventfd2,
        SYS_epoll_create1,
        SYS_epoll_ctl,
        SYS_epoll_pwait,
        SYS_epoll_pwait2,
        SYS_ppoll,
        SYS_pselect6,
        SYS_recvfrom,
        SYS_recvmsg,
        SYS_recvmmsg,
        SYS_sendto,
        SYS_sendmsg,
        SYS_sendmmsg,
        SYS_connect,
        SYS_getpeername,
        SYS_getsockname,
        SYS_setsockopt,
        SYS_getsockopt,
        SYS_shutdown,
        SYS_restart_syscall,
        SYS_exit,
        SYS_exit_group,
        #[cfg(target_arch = "x86_64")]
        SYS_access,
        #[cfg(target_arch = "x86_64")]
        SYS_stat,
        #[cfg(target_arch = "x86_64")]
        SYS_lstat,
        #[cfg(target_arch = "x86_64")]
        SYS_readlink,
        #[cfg(target_arch = "x86_64")]
        SYS_mkdir,
        #[cfg(target_arch = "x86_64")]
        SYS_unlink,
        #[cfg(target_arch = "x86_64")]
        SYS_rename,
        #[cfg(target_arch = "x86_64")]
        SYS_dup2,
        #[cfg(target_arch = "x86_64")]
        SYS_poll,
        #[cfg(target_arch = "x86_64")]
        SYS_select,
        #[cfg(target_arch = "x86_64")]
        SYS_epoll_wait,
    ]
    .into_iter()
    .map(|n| (n, vec![]))
    .collect();

    if !worker {
        // Only nonblocking exclusive edit locks and explicit unlocks.
        calls.insert(
            SYS_flock,
            [LOCK_EX | LOCK_NB, LOCK_UN]
                .into_iter()
                .map(|op| Rule::new(vec![Cond::new(1, Len::Dword, Op::Eq, op as u64)?]))
                .collect::<Result<Vec<_>, _>>()?,
        );
        // Lock individual secret mappings for same-session PEM export.
        calls.insert(
            SYS_mlock,
            vec![Rule::new(vec![Cond::new(
                1,
                Len::Qword,
                Op::Le,
                16 * 1024,
            )?])?],
        );
    }

    // No executable mappings after startup. This backs up MDWE on older systems.
    for call in [SYS_mmap, SYS_mprotect] {
        calls.insert(
            call,
            vec![Rule::new(vec![Cond::new(
                2,
                Len::Dword,
                Op::MaskedEq(PROT_EXEC as u64),
                0,
            )?])?],
        );
    }
    // glibc falls back from clone3 (ENOSYS) to clone for pthread_create.
    let required = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
    let namespaces = CLONE_NEWNS
        | CLONE_NEWUSER
        | CLONE_NEWPID
        | CLONE_NEWIPC
        | CLONE_NEWNET
        | CLONE_NEWUTS
        | CLONE_NEWCGROUP;
    calls.insert(
        SYS_clone,
        vec![Rule::new(vec![Cond::new(
            0,
            Len::Qword,
            Op::MaskedEq((required | namespaces) as u64),
            required as u64,
        )?])?],
    );
    // Landlock's port rights cover TCP and UDP. A socket type alone can also
    // select other protocols, so constrain the third argument as well.
    let socket = |family: i32, kind: i32, protocol: i32| {
        Rule::new(vec![
            Cond::new(0, Len::Dword, Op::Eq, family as u64)?,
            Cond::new(1, Len::Dword, Op::MaskedEq(0xf), kind as u64)?,
            Cond::new(2, Len::Dword, Op::Eq, protocol as u64)?,
        ])
    };
    let mut sockets = Vec::new();
    if !worker {
        // The ident worker uses only its inherited control stream.
        sockets.push(socket(AF_UNIX, SOCK_STREAM, 0)?);
        sockets.push(socket(AF_UNIX, SOCK_DGRAM, 0)?);
        calls.insert(SYS_socketpair, sockets.clone());
    }
    for family in [AF_INET, AF_INET6] {
        for (kind, protocol) in [(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)] {
            sockets.push(socket(family, kind, 0)?);
            sockets.push(socket(family, kind, protocol)?);
        }
    }
    calls.insert(SYS_socket, sockets);
    if worker {
        for call in [
            SYS_clone,
            SYS_unlinkat,
            SYS_renameat,
            SYS_renameat2,
            SYS_mkdirat,
            #[cfg(target_arch = "x86_64")]
            SYS_mkdir,
            #[cfg(target_arch = "x86_64")]
            SYS_unlink,
            #[cfg(target_arch = "x86_64")]
            SYS_rename,
        ] {
            calls.remove(&call);
        }
        for call in [SYS_bind, SYS_listen, SYS_accept, SYS_accept4] {
            calls.insert(call, vec![]);
        }
    }
    if let Some(pid) = child {
        calls.insert(
            SYS_wait4,
            vec![Rule::new(vec![Cond::new(
                0,
                Len::Dword,
                Op::Eq,
                pid.into(),
            )?])?],
        );
    }
    let requests: &[libc::c_ulong] = if worker {
        &[FIONBIO]
    } else {
        &[
            TCGETS, TCSETS, TCSETSW, TCSETSF, TCGETS2, TCSETS2, TCSETSW2, TCSETSF2, TIOCGWINSZ,
            FIONREAD, FIONBIO, FIOCLEX, TIOCGPGRP,
        ]
    };
    let mut terminal = vec![];
    for &request in requests {
        terminal.push(Rule::new(vec![Cond::new(1, Len::Dword, Op::Eq, request)?])?);
    }
    calls.insert(SYS_ioctl, terminal);
    let program: BpfProgram = SeccompFilter::new(
        calls,
        SeccompAction::Errno(ENOSYS as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter_all_threads(&program)?;
    Ok(())
}
