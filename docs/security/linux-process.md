# Linux system calls and memory

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Seccomp filters](#seccomp-filters)
- [Memory safeguards](#memory-safeguards)

A program may have permission to use a file or terminal and still be unable to perform a particular operation. See [Linux access rules](linux.md) for the file and port decisions.

## Seccomp filters

Rustik needs to know the size of your terminal to lay out a chat. Linux uses the same system call, `ioctl`, to read or change the size. The [seccomp filter](../../src/linux/filter.rs) checks which operation Rustik asked for.

![Seccomp allows TIOCGWINSZ to read the terminal size and blocks TIOCSWINSZ from changing it.](media/linux-terminal.drawio.png)

Both programs filter every thread. A blocked call returns `ENOSYS`. Neither program can start another executable, trace another process, or ask for executable memory after the filter takes effect.

<details>
<summary>Allowed system calls by process</summary>

| Operation | Client | Ident worker |
| --- | --- | --- |
| Create an IPv4 or IPv6 socket | TCP or UDP | TCP or UDP |
| Create a Unix socket or socket pair | Streams and datagrams. Enforced package policy limits this to streams. | Uses the inherited stream only |
| Listen for TCP connections | No | One port |
| Use `ioctl` | Selected terminal and file controls | `FIONBIO` for nonblocking I/O |
| Use `flock` | Take a nonblocking exclusive lock or release it | No |
| Start a thread | Restricted `clone` flags | No |

The client can use `/dev/tty`, wait for its own worker with `wait4`, and lock up to 16 KiB per `mlock` request. Seccomp can check arguments to `openat`, but it can't read the filename through a pointer. That's why Rustik also uses Landlock.

</details>

## Memory safeguards

Rustik asks Linux to [prevent data pages from becoming executable](https://man7.org/linux/man-pages/man2/PR_SET_MDWE.2const.html) (MDWE). It uses [`mseal`](https://docs.kernel.org/userspace-api/mseal.html) to stop changes to protected parts of its own executable. Seccomp also rejects `mmap` and `mprotect` requests that include `PROT_EXEC`.

![Rustik can display Hello! but can't make the page containing the message executable.](media/linux-memory.drawio.png)

For [passwords it keeps in memory](../../src/linux/secret.rs), Rustik tries `memfd_secret` first, then locked pages excluded from dumps. It wipes that copy during normal cleanup. Temporary copies, environment variables, and private keys can have different protections.

The [release checks](builds.md#linux-safeguards) cover both executables. They require position-independent code, read-only relocation data, and a non-executable stack. They reject memory segments that allow both writing and execution. The build stops on linker warnings and checks for personal paths in the binaries.

Rust checks indirect calls, with [exceptions for some libraries and providers](../../packaging/linux/cfi.ignore). GCC clears eligible local C variables before use. ARM64 builds request branch target checks and signed return addresses. Guarded Control Stack support depends on the compiler, linked code, and hardware.
