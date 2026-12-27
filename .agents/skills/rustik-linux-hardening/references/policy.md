# Linux client and ident policies

Read `src/linux/landlock_policy.rs`, `src/linux/kernel.rs`, `src/linux/filter.rs`, `src/linux.rs` and `src/bin/rustik-ident.rs` together. Use the [deployment guide](../../../../packaging/linux/README.md) for prerequisites. Follow each operation across all layers. Port permissions cannot authenticate destinations, and already-open descriptors remain usable.

## Apply the detected ABI

Use `CompatLevel::HardRequirement` and handle all known filesystem rights, plus network rights from ABI 4. Require `FullyEnforced` and `no_new_privs`. Keep the raw kernel ABI distinct from the crate's modeled maximum. Treat only `ENOSYS` or `EOPNOTSUPP` from the version probe as unsupported for the Compatibility client.

| ABI | Cumulative behavior |
| --- | --- |
| 1–3 | Deny filesystem access by default. Handle cross-directory moves and truncation as supported. |
| 4–5 | Restrict TCP bind and connect ports, then newly opened device ioctls. |
| 6–7 | Scope signals and abstract Unix socket connections. Keep kernel audit defaults. |
| 8 | Synchronize Landlock across existing threads. On any earlier detected ABI require exactly one task in `/proc/self/task` at installation. |
| 9 | Restrict pathname Unix socket connections. Grant only present systemd-resolved and nscd resolver paths to the client. |
| 10 | Limit UDP bind and connect/send ports. Report missing coverage on older kernels. |
| 11 | Retain early explicit `no_new_privs`. |
| 12+ | Install the separate synchronized namespace and capability layer. Deny namespace acquisition. Only the helper's necessary low-port bind capability may survive. Review newer rights before claiming coverage. |

## Split network authority

- Freeze client IRC TCP destinations at startup from 6667, 6697, the profile, assignment and directory ports and `LinuxSandbox.ExtraPorts`. Accept up to 128 nonzero extra entries and 512 distinct IRC ports. Retain the application port check. Allow TCP 53 separately for DNS. Directory edits cannot extend live permissions. On ABI 10+ grant ephemeral UDP bind and DNS destination 53. The client cannot listen.
- In `src/ident.rs` spawn the matching adjacent `rustik-ident` with a cleared environment, passing only port, mode and gateway ports via dedicated variables. Use a private socket pair on inherited stdin. Discard stdout and stderr. Keep `src/ident/protocol.rs` messages length-delimited and bounded at 1,024 bytes. Send registration metadata and aliases only. End work on control loss and reap the child.
- In `src/linux/capabilities.rs` retain only an already effective `CAP_NET_BIND_SERVICE` for TCP 113 if `ip_unprivileged_port_start` confirms it is needed. Clear the rest and verify changes. Direct binds only the configured 113 or high port (1024+). No outbound TCP grant. Auto requires 113 and adds read access only to needed route/interface procfs inputs and TCP connects on `LinuxSandbox.IdentGatewayPorts`. Validate on both sides, up to 16 nonzero entries, default 2189, 5000, 5431, 49000. Empty means no gateway TCP.
- On ABI 10+ the helper permits ephemeral UDP binds and destination 53. Only Auto adds 5351 and 1900. Keep [peer, lifetime and gateway validation](../../rustik-security.md#temporary-ident) independent of kernel filtering. Never give the client the worker's listening or gateway privileges.

## Preserve seccomp argument checks

Synchronize with `apply_filter_all_threads`. Check per-architecture syscall availability, including legacy x86-64 calls. Return `ENOSYS` for unlisted calls. Keep execution, ptrace, new processes and executable `mmap` or `mprotect` out. Preserve `clone3` fallback to `clone` only for client threads with VM, SIGHAND and THREAD set and namespace flags excluded.

| Operation | Client | Helper |
| --- | --- | --- |
| Sockets | IPv4/IPv6 TCP stream or UDP datagram with default or matching protocol. Unix stream/datagram and matching socket pairs for local use. | Same IP tuples. Inherited control stream only for Unix. Allow bind, listen and accept under Landlock. |
| ioctl | Allowlisted termios including termios2, size, input count, nonblocking, close-on-exec and process-group query, including on inherited descriptors. | Only `FIONBIO`. |
| Other | Allow `wait4` only for the known child PID when present. Limit each `mlock` to 16 KiB. Allow state management under Landlock. | Remove clone, unlink, rename and directory creation. No client mlock or child wait grant. |

When debugging a denial compare the Landlock-only test with the combined test. Check scalar masks and protocol arguments before broadening a syscall. Keep reverse tests for a different port, disallowed file, socket type, ioctl and executable mapping.
