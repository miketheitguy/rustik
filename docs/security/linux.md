# Linux isolation

Rustik uses the same policy design on x86-64 and ARM64. The running kernel’s features determine which controls apply. Run `/security` to inspect the startup result.

[Security model](README.md) · [Deployment and compatibility mode](../../packaging/linux/README.md#policy) · [Ident isolation](ident.md)

## Order of operations

1. [Drop inherited client capabilities](../../src/linux/capabilities.rs) before reading the profile. The IRC process has no reason to bind a privileged port.
2. [Prepare trusted resources](../../src/main.rs). Read the profile, prepare certificate providers, and start the optional ident helper. A loaded PKCS#11 library runs native code before confinement.
3. [Prepare the sandbox](../../src/linux.rs). Set `no_new_privs`, disable process dumps, open eligible USB authenticators, apply memory controls, load passwords, and collect allowed ports.
4. Apply [Landlock](../../src/linux/landlock_policy.rs), then synchronize the [seccomp-BPF filter](../../src/linux/filter.rs) across threads. Start IRC connections under these restrictions.

This order permits a small set of pre-opened capabilities, such as the profile descriptor and USB devices. It also makes startup inputs part of the trust boundary. Launch under a regular account with no unrelated inherited descriptors.

## Why both Landlock and seccomp

| Control | Rustik uses it to constrain | Important limit |
| --- | --- | --- |
| [Landlock](https://docs.kernel.org/userspace-api/landlock.html) | Files, allowed ports, and supported process scopes | Existing descriptors and unhandled rights remain relevant. A port rule cannot identify a server. |
| [Seccomp-BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html) | System calls and scalar arguments, including socket types, clone flags, terminal requests, and executable mappings | It cannot interpret an arbitrary pathname or the full address behind a user pointer. |
| [Memory controls](../../src/linux/kernel.rs) | Gaining executable permissions and changing selected executable mappings | They do not isolate live plaintext from code already running in the process. |

For example, the client needs outbound TCP for IRC. Seccomp permits selected socket operations but excludes listening. Landlock restricts destination ports. TLS then checks the server identity. These controls address different risks.

## Kernel feature policy

Strict mode requires Landlock ABI 6 or later, seccomp with thread synchronization, memory-deny-write-execute (MDWE), executable mapping seals, and locked storage for configured passwords. Linux 6.12 is the baseline. Distribution settings can still disable a feature.

| Detected Landlock ABI | Additional policy |
| --- | --- |
| 1–3 | Restrict filesystem access, with cross-directory moves and truncation handled as supported |
| 4–5 | Restrict TCP ports and newly opened device ioctls as supported |
| 6–7 | Scope signals and abstract Unix socket connections |
| 8 | Synchronize rules across existing threads. Earlier supported ABIs require a single thread at installation. |
| 9 | Restrict pathname Unix socket connections. Grant selected resolver paths when present. |
| 10 | Restrict UDP source and destination ports |
| 11 | Keep the explicit early `no_new_privs` step for consistent startup |
| 12 and later | Apply a second layer restricting capability use and namespace acquisition |

Rustik distinguishes the kernel ABI from the highest ABI modeled by the Rust crate. It explicitly installs the newer capability layer. Unknown future rights need code review before they count as enforced.

**Compatibility mode** is an explicit tradeoff. It can allow reduced Landlock coverage, unavailable MDWE or seals, and unlocked password storage with warnings. Both modes require dump prevention, `no_new_privs`, and the syscall filter. Failure to enforce a detected Landlock policy stops startup. The ident helper independently requires ABI 6 and its memory controls.

## File access

- **State tree.** Atomic server list updates require creating, writing, and removing regular files beneath `~/.rustik`. These rights also apply to other files there. Keep unrelated keys and passwords elsewhere. The client can list the theme directory, but the state root has no general directory-listing grant.
- **Profile.** The editor retains a descriptor to the selected file. In-place updates avoid granting write access to the entire parent directory. A crash can interrupt a save.
- **Certificates.** The managed directory receives file and directory creation and write rights. Selected TLS files receive separate read rules. A configured token store can be listed and read. Restart after replacing a permitted file with another inode.
- **Devices.** Pre-opened FIDO handles survive confinement. Newly connected devices require a restart. Seccomp constrains ioctls even on inherited terminal descriptors.

## Network access

The client collects TCP ports 6667 and 6697, the startup port, assignment ports, directory ports, and `LinuxSandbox.ExtraPorts`. The combined IRC list has a 512-port limit. DNS also needs TCP 53. On ABI 10 and later the client allows ephemeral UDP binds and DNS destination 53. Before ABI 10, Landlock cannot provide this UDP restriction.

A server list edit cannot extend the live policy. Restart to use a newly introduced port. [The helper](../../src/bin/rustik-ident.rs) has different grants for its listener and optional gateway access.

## Memory and syscall limits

MDWE rejects executable permission gains. `mseal` protects private read-only and executable mappings matched against the main executable’s device and inode. It does not seal the entire process. The filter denies unlisted calls with `ENOSYS`, restricts thread creation, and prevents a later program launch.

[Retained passwords](../../src/linux/secret.rs) prefer `memfd_secret`, then locked pages excluded from dumps. Normal cleanup wipes them. Environment strings, temporary protocol buffers, provider memory, and PEM keys do not all receive the same treatment.

Use the [sandbox tests](../../tests/README.md#security-checks) to check denied operations as well as successful sign-in.
