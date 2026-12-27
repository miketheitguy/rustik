# Linux hardening and isolation

[Documentation](../../docs/README.md) · [Linux security decisions](../../docs/security/linux.md)

## Start a packaged build

Use the GNU/Linux archive matching your architecture. Check the target system for compatible glibc and libgcc_s versions. The default strict sandbox requires Linux 6.12 or later with the [required kernel features](#policy). No capabilities are required for the IRC client. Only the optional [ident worker](#ident) may need permission to bind TCP 113.

Extract the archive for your architecture and run `./rustik` as your regular user in a UTF-8 terminal. Keep `rustik-ident` next to it if you use ident. The first launch asks for your server, TLS port and nickname. The defaults connect to Libera.Chat with a generated guest nickname. Type `/quit` to cancel before saving. The new JSON profile uses mode 0600 under `$XDG_CONFIG_HOME/rustik` or `~/.config/rustik`. New configuration directories use mode 0700. Existing profiles and explicitly configured paths keep their current behavior.

Use `/help` for commands, F2 for server status and F3 to release the mouse for text selection. On a server advertising SASL EXTERNAL, run `/cert setup` to view Linux certificate options. Register the public SHA-512 fingerprint with your network before using `/cert use` to switch the saved login. Linux supports managed PEM keys and existing PKCS#11 identities.

## Build and run

Install GCC, GNU binutils, CMake, Python 3 and Rustup. From the repository root run

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
bash packaging/linux/release.sh
```

The release script selects the target GCC and GNU archiver explicitly, even when Clang is installed. This keeps native AWS-LC objects separate from Rust's LLVM CFI and avoids incompatible LTO unit splitting during linking.

The output is `target/linux/<target-triple>/release/rustik` unless you set `CARGO_TARGET_DIR`. Run it with no arguments. On an x86-64 GNU/Linux build machine with the GNU ARM64 cross toolchain and sysroot installed, run `RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh` for ARM64.

The release rebuilds Rust's standard library with stack protection, requests full RELRO, PIE, non-executable stack and separate code segments, and rejects text relocations. It passes stack checks, stack clash protection and `_FORTIFY_SOURCE=3` to native C builds. These compiler switches do not instrument hand-written assembly. GNU ld's memory seal property is requested when supported. The client separately calls [mseal](https://docs.kernel.org/userspace-api/mseal.html) on its own non-writable code and read-only file mappings. This does not seal the heap, thread stacks or every shared library.

The x86-64 build requests CET instrumentation. ARM64 requests BTI, PAC and GCS. The [ELF check](../../tests/elf.py) reports the properties actually advertised by the linked program. Input objects can prevent a property from surviving the link. Rustik never forces an unsupported compatibility declaration. Hardware, loader, kernel and shared library support determine runtime enforcement. Startup reports the current thread's shadow stack status.

On ARM64, glibc can opt into synchronous heap tagging on supported MTE hardware and enable GCS when the loaded objects support it. Set [glibc tunables](https://sourceware.org/glibc/manual/latest/html_node/Tunables.html) before process startup, for example

```sh
GLIBC_TUNABLES=glibc.mem.tagging=3:glibc.cpu.aarch64_gcs=2 target/linux/aarch64-unknown-linux-gnu/release/rustik
```

Unsupported tunables may be ignored. The displayed MTE status reports the thread's tag fault mode. It cannot attest to coverage of individual allocations.

### Build a Debian package

One Debian or Ubuntu machine can build both `amd64` and `arm64`. All compilation, linking, ELF checks, CFI probes and packaging run in Linux. No Windows toolchain, PowerShell, WSL, `debmake` scaffold, signing key or elevated build process is required.

Install the build tools once inside the Linux distribution. With Rustup available for the build user, run

```bash
sudo apt-get install build-essential binutils cmake python3 dpkg-dev
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
```

For both packages, also install the tools for the other architecture. Choose the row matching the Linux builder.

| Linux builder | Extra packages for cross-compilation and verification |
| --- | --- |
| ARM64 | `sudo apt-get install gcc-x86-64-linux-gnu libc6-dev-amd64-cross qemu-user` |
| x86-64 | `sudo apt-get install gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user` |

From the checkout on Linux or a Linux automation runner, use

```bash
bash packaging/linux/build-deb.sh --all --check
bash packaging/linux/build-deb.sh --all
```

The first command checks prerequisites. The second is the complete build command for automation. Collect `target/deb/rustik_<version>_amd64.deb` and `target/deb/rustik_<version>_arm64.deb`. The script prints a SHA-256 for each. Omit `--all` to build for the host only, or set `RUSTIK_TARGET` to one of the two GNU/Linux Rust triples to select a single target. Packaging rejects `RUSTIK_CFI=0`.

The release uses the pinned Rust toolchain's Linux LLD for both targets. The build runs the CFI probe directly on the host and through QEMU with the target sysroot for the other architecture. This tests the probe under emulation. Test the sandbox and hardware features on each native target separately. `dpkg-shlibdeps` uses target libraries and can report a conservative glibc minimum for a cross sysroot. Check `dpkg-deb -f <package.deb> Architecture Depends` before deployment. Use a compatible builder and sysroot for older distributions.

From Windows PowerShell, use a WSL2 distribution with those same Linux prerequisites. Use `wsl.exe --list --verbose` to find the name. Omit `-Distribution` for the default distribution.

```powershell
./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All -CheckOnly
./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All
```

The optional wrapper passes the checkout path to WSL and propagates build failures. Omit `-All` for the host architecture only. Windows Rustup and Python installations are separate from the Linux tools. WSL defaults to a Linux cache under `~/.cache/rustik/target/linux` for build intermediates. Set `CARGO_TARGET_DIR` inside Linux to override it. The finished packages appear in the Windows checkout under `target\deb`.

The package installs only `/usr/bin/rustik` and `/usr/bin/rustik-ident`, both mode 0755. The build compares extracted files to the hardened binaries and prints package information. It does not install the package, add file capabilities or configure a service. See [ident](#ident) for low-port requirements and [policy](#policy) for runtime checks. A successful build on WSL does not establish Strict mode support on the deployment machine.

### Certificate access

The [certificate manager](../../docs/certificates.md#linux-pem-files) runs in the client. Only load PKCS#11 libraries you trust with the full application and its secrets. The module initializes and opens the selected key before Landlock and seccomp take effect. Rustls signs using the retained session under the sandbox and verifies each returned signature against the selected public certificate. Device prompts can block the client. A provider that needs to reopen a device, load plugins or start threads later can fail under isolation.

For [YubiKey identities](../../docs/yubikey.md), connect the original and any backup USB keys before launch. Rustik filters sysfs for the USB Yubico vendor ID and FIDO HID report descriptor. It opens up to four matching devices with the system libfido2 runtime before confinement. Existing handles remain available to the process. No new raw device, sysfs or ioctl permissions are added. A device change requires restarting Rustik. The terminal PIN buffer uses locked, dump-excluded pages. Enrollment and unlocking run in a blocking worker. PIN cancellation during a device call discards its result when the call returns. The encrypted files use exclusive creation with mode 0600 under `~/.rustik`.

The managed certificate directory is next to the JSON profile. Keep it private (0700) and dedicated to Rustik. Startup reads the public catalogue and loads the selected managed key. Landlock permits directory and file creation and writes there for `/cert create`. The client creates files with mode 0400 and exclusive creation. Export grants read access to the individually checked private key files present at startup. Rustik retains newly generated keys in locked, non-dumpable memory until exit. The client seccomp policy permits `mlock` for mappings up to 16 KiB per call. The directory receives no general read, enumeration, removal or truncation rights. Keep it separate from the writable theme and server tree.

For file-backed PKCS#11 modules that reopen token files during signing, optionally set `RUSTIK_PKCS11_STORE` to an absolute, user-owned private directory containing only that token store. The selected PKCS#11 profile grants Landlock read and directory listing access to that tree. The provider still needs its own configuration pointing to the same store. Keep PIN files elsewhere with mode 0600 or 0400.

### LLVM Control-Flow Integrity

The release script enables CFI by default on GNU/Linux x86-64 and ARM64. A failed CFI build stops the release. To explicitly build the GNU ld fallback in a separate directory, run

```sh
CARGO_TARGET_DIR="$PWD/target/linux-bfd" RUSTIK_CFI=0 bash packaging/linux/release.sh
```

[LLVM CFI](https://doc.rust-lang.org/unstable-book/compiler-flags/sanitizer.html#controlflowintegrity) checks indirect call targets against the expected function type. A failed check terminates the process. CFI builds use Rust's bundled LLD and linker-plugin LTO for Rust code, including the rebuilt standard library. Native AWS-LC code is outside this CFI coverage. The pinned LLD lacks GNU ld's memory-seal property. Runtime MDWE and mseal still apply.

The [CFI exceptions](cfi.ignore) cover Rust's dynamic lookup of glibc's private `__pthread_get_minstack`, the cryptoki context and session wrappers, two cryptoki-sys entry points and the libfido2 FFI module. Vendor function tables come from independently compiled shared libraries outside Rust's CFI type metadata. The matching functions lack indirect-call checking even when used with a trusted provider. The release flags include a digest of the exception list to force recompilation after changes. Recheck these exceptions with the [CFI, SoftHSM, FIDO2 and terminal tests](../../tests/README.md) after updating Rust, cryptoki, libfido2 or glibc.

The release script builds a separate CFI probe under `release/examples`. Distribute the client and, for [optional ident](../../docs/identd.md), the matching `rustik-ident` worker from the same release directory. Exclude the probe.

### Ident

Keep the matching worker beside the client. When enabled, it handles ident and optional gateway requests through a private control stream. The IRC client retains its restrictions on binding and listening. The worker requires Landlock ABI 6 or newer even in client compatibility mode. Its TCP bind rule allows just the selected port. Seccomp prevents creating new UNIX sockets, launching threads and performing terminal control operations. The worker can still set sockets to nonblocking mode.

Both address families use TCP 113 in Auto. On systems with privileged low ports, grant `CAP_NET_BIND_SERVICE` only to an administrator-owned, access-controlled installed worker if required. Avoid granting capabilities to the client or a development build. Direct mode also accepts an unprivileged high port if you forward TCP 113 and preserve the IRC server's source address.

At startup the worker clears inheritable and ambient capabilities and strips all permitted and effective capabilities. It retains an existing `CAP_NET_BIND_SERVICE` only for TCP 113 when `/proc/sys/net/ipv4/ip_unprivileged_port_start` confirms that port is privileged. With [Landlock ABI 12](https://docs.kernel.org/userspace-api/landlock.html), a second layer denies acquiring namespaces and using capabilities, with the same narrow binding exception.

Direct denies every outgoing TCP connection. Auto permits UPnP HTTP requests only to the gateway IP on an allowed TCP port. Rustik checks the IP and Landlock enforces the port list. The default ports are 2189, 5000, 5431 and 49000. To narrow the list or support another gateway, set `LinuxSandbox.IdentGatewayPorts` to the gateway's verified description and control ports and restart. For example, a router using only TCP 5000 needs this setting in the Linux profile.

```json
{
  "LinuxSandbox": {
    "IdentGatewayPorts": [5000]
  }
}
```

The list replaces the defaults and accepts up to 16 nonzero ports. An empty list blocks all outbound TCP even in Auto. PCP and NAT-PMP use UDP and remain available. The client's `ExtraPorts` list is independent. Discovery cannot change either policy.

## Policy

Rustik reads the UTF-8 profile before applying the sandbox. Only use trusted profiles, data directories and launch environments. Start it as an ordinary user with a terminal and no unrelated inherited descriptors. Rustik creates its current-thread Tokio runtime before confinement. The restrictions take effect before starting the IRC session and terminal loop.

Strict mode is the default. Its baseline is Linux 6.12 or later with Landlock ABI 6 or newer, MDWE, mseal, procfs, seccomp filtering with thread synchronization and sufficient locked memory for configured passwords. It refuses to connect when a required protection fails. This is a feature check, so a kernel release number alone is insufficient.

On a machine missing some of these features, explicitly select compatibility mode in the Linux JSON profile. For example

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick",
  "LinuxSandbox": {
    "Mode": "Compatibility",
    "ExtraPorts": [7001]
  }
}
```

Compatibility mode warns about unavailable MDWE, sealing, Landlock coverage and unlocked password storage. Both modes require no_new_privs, disabled process dumps and the syscall filter. An error installing a detected Landlock policy stops startup. Use `"Mode": "Strict"` to retain strict checks when specifying extra ports.

## Landlock policy and its limits

Rustik installs [a common deny-by-default ruleset](../../src/linux/landlock_policy.rs) with separate grants for the [client](../../src/linux.rs) and [ident worker](../../src/bin/rustik-ident.rs). There is no policy file to install. The client clears its effective, permitted, inheritable and ambient Linux capabilities before reading the profile. The worker independently limits its capabilities before accepting work.

| Resource | Client | Ident worker |
| --- | --- | --- |
| Linux capabilities | None | Only an existing `CAP_NET_BIND_SERVICE` when TCP 113 requires it |
| Files | Theme and server state, managed certificate creation, selected credential files, resolver inputs, terminal | No file grants in Direct mode. Auto may read the IPv4 and IPv6 route tables and IPv6 interface addresses. |
| Outbound TCP | Configured IRC ports and DNS | None in Direct mode. Auto allows configured gateway HTTP ports. |
| TCP listeners | None | Only the configured ident port |
| UDP on ABI 10+ | Ephemeral source port and DNS destination 53 | Ephemeral source port, destination 53 for route selection, plus 5351 and 1900 for Auto gateway discovery |
| Namespace acquisition on ABI 12+ | Denied | Denied |

The client pins the profile descriptor and loads configured modules before installing Landlock. A configured PKCS#11 module runs as trusted native code. On ABI 1–7 Rustik checks for other threads before applying the rules and stops if the application is already multithreaded. ABI 8+ uses thread synchronization. Errors applying a detected policy stop startup in both modes.

[Landlock](https://docs.kernel.org/userspace-api/landlock.html) restricts the resources a task may use. Each layer denies the rights it handles unless a rule grants them. Matching grants in one layer combine. Every enforced layer must allow an operation. A later rule cannot reopen access denied by an earlier layer. Kernel updates do not automatically add new access rights to existing policies. Rustik probes the ABI and explicitly opts into supported rights.

| Kernel ABI | Policy used by rustik |
| --- | --- |
| 1–3 | Restrict file opens, execution, directory changes to contents and object creation. Deny cross-directory moves and in-place truncation where supported. |
| 4–5 | Restrict TCP destination ports and deny TCP binding. Limit device control on newly opened devices to the terminal. |
| 6–7 | Scope outgoing signals and abstract UNIX socket connections to the sandbox. Leave audit logging at kernel defaults. |
| 8 | Apply the ruleset to all threads with TSYNC. Earlier ABIs rely on installation before workers start and inheritance by new threads. |
| 9 | Restrict pathname UNIX socket connections. Allow known systemd-resolved and nscd socket paths if present. |
| 10 | Limit UDP destinations to port 53 and allow ephemeral UDP source ports for DNS. |
| 11 | The kernel can set no_new_privs during enforcement. Rustik already sets it earlier, including on older ABIs. |
| 12 and later | Add a second layer denying new namespace acquisition and capability use. This uses the [kernel UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/landlock.h) because [landlock 0.4.8](https://docs.rs/landlock/0.4.8/landlock/enum.ABI.html) models rights through ABI 10. |

- **Files.** Rustik can list the `~/.rustik/themes` directory and an explicitly configured token store. It cannot list the state root. Atomic replacement of `~/.rustik/servers.json` needs regular file creation, writing and removal in the state tree. These grants apply to other files there too, so keep unrelated keys, passwords, and other private data outside it. Rustik stores its encrypted YubiKey files in this tree. Explicit rules allow reading resolver inputs, time zone data, random devices and configured TLS files. Replacing a permitted file with a different inode may require restarting. Landlock does not hide all metadata or revoke existing descriptors.
- **Profile edits.** Before sandboxing, Rustik tries to open the selected JSON file for reading and writing. The [settings commands](../../docs/configuration.md#edit-settings-in-rustik) use that descriptor and require a regular file with one link. The containing directory receives no additional permissions. Linux saves in place with trailing JSON whitespace for shorter updates. This preserves file permissions but cannot guarantee atomic replacement across a crash. A read-only profile still works for startup.
- **Networking.** TCP destinations include ports 6667 and 6697, the profile port, certificate assignment ports, ports in the startup server list and up to 128 nonzero `ExtraPorts` entries. The combined IRC list is limited to 512 distinct ports. DNS also needs TCP port 53. Port rules do not filter IP addresses, hostnames or payloads. Saving a server on a new port requires restarting before connecting to it. Before ABI 10 there is no Landlock UDP port filter. Before ABI 9 pathname sockets are outside its scope. Custom NSS modules or nonstandard resolver paths may require deployment changes.
- **Terminal.** [Device IOCTL restrictions](https://docs.kernel.org/userspace-api/landlock.html#ioctl-support) attach at open time. They do not restrict the inherited terminal descriptors. The [seccomp-BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html) filter also checks individual terminal requests on inherited descriptors.
- **Process and memory.** Seccomp permits only listed system calls and checks arguments for sockets, thread creation, ioctls and memory mappings. Unlisted calls return ENOSYS. This keeps process creation, exec, ptrace and executable mappings out of the client after startup. MDWE also denies gaining execute permission. Landlock's file execution permission does not implement that memory policy.

## Passwords

For SASL PLAIN or server PASS, set `RUSTIK_SASL_PASSWORD_FILE` or `RUSTIK_SERVER_PASSWORD_FILE` to a private UTF-8 file outside the writable tree. Use mode 0600, up to 16 KiB per password, no NUL. One final LF or CRLF is removed. Set only one source per password. Existing password environment variables work, but the original environment may retain the plaintext.

Rustik prefers `memfd_secret` and falls back to dedicated pages with `mlock` and `MADV_DONTDUMP`. It reports the selected storage, retains passwords for reconnects and wipes the pages on final drop. This protection covers retained passwords. Temporary protocol buffers, TLS library internals and PEM private keys do not all reside in locked memory.

See the [test guide](../../tests/README.md) for the separate Landlock and combined policy checks, terminal tests and loopback IRC audit.
