# Linux packages and isolation

[Documentation](../../docs/README.md) · [Linux security decisions](../../docs/security/linux.md)

**Table of contents**

- [Start a packaged build](#start-a-packaged-build)
- [Build the Linux client](#build-the-linux-client)
  - [Release safeguards](#release-safeguards)
  - [Build a Debian package](#build-a-debian-package)
    - [Build both architectures](#build-both-architectures)
    - [Build from PowerShell](#build-from-powershell)
  - [AppArmor profiles](#apparmor-profiles)
  - [Certificate access](#certificate-access)
    - [Manage client certificates](#manage-client-certificates)
    - [Configure PKCS#11](#configure-pkcs11)
  - [LLVM control-flow integrity](#llvm-control-flow-integrity)
  - [Configure ident](#configure-ident)
    - [Restrict gateway access](#restrict-gateway-access)
- [Sandbox requirements](#sandbox-requirements)
- [Landlock limits](#landlock-limits)
- [Configure password files](#configure-password-files)

## Start a packaged build

Run `dpkg --print-architecture` to choose `rustik_<version>_amd64.deb` or `rustik_<version>_arm64.deb`. Check the [kernel requirements](#sandbox-requirements) first. Strict mode requires Linux 6.12 or later and the listed kernel features.

In the folder containing the verified package, replace `VERSION` with the version you downloaded and run the following commands.

```sh
sudo apt install ./rustik_VERSION_$(dpkg --print-architecture).deb
rustik
```

Only installation needs administrator privileges. The package installs both programs in `/usr/bin` and includes [AppArmor profiles](#apparmor-profiles). If you keep settings or keys in custom locations, [check file access](../../docs/security/apparmor.md#allow-a-custom-file) before upgrading. Only the optional [ident worker](#configure-ident) may need permission to bind TCP 113.

[First-run setup](../../docs/getting-started.md#create-a-profile) asks for your IRC identity and a local email address, then lists TLS networks. Press Enter at each prompt to connect to Libera.Chat with a generated guest nickname. Type `/quit` to cancel before saving. The new JSON profile uses mode 0600 under `$XDG_CONFIG_HOME/rustik` or `~/.config/rustik`. New configuration directories use mode 0700. Existing profiles and explicitly configured paths keep their current behavior.

Use `/help` for commands, F2 for server status and F3 to release the mouse for text selection. On a server advertising SASL EXTERNAL, run `/cert setup` to view Linux certificate options. Register the public SHA-512 fingerprint with your network before using `/cert use` to switch the saved login. Linux supports managed PEM keys and existing PKCS#11 identities.

## Build the Linux client

Install GCC 12 or later, GNU binutils, CMake, Python 3 and Rustup. Use a cross compiler with the same flag support. From the repository root run

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
bash packaging/linux/release.sh
```

The release script selects the target GCC and GNU archiver explicitly, even when Clang is installed. This keeps native AWS-LC objects separate from Rust's LLVM CFI and avoids incompatible LTO unit splitting during linking.

The output is `target/linux/<target-triple>/release/rustik` unless you set `CARGO_TARGET_DIR`. Run it with no arguments. On an x86-64 GNU/Linux build machine with the GNU ARM64 cross toolchain and sysroot installed, run `RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh` for ARM64.

### Release safeguards

The [nightly configuration](../../.cargo/linux-nightly.toml) trims embedded source paths. The release script enables additional Rust safety checks, treats linker warnings as errors and requests zero initialization of eligible native C variables.

The release rebuilds Rust's standard library with stack protection, requests full RELRO, PIE, non-executable stack and separate code segments, and rejects text relocations. It passes stack checks, stack clash protection and `_FORTIFY_SOURCE=3` to native C builds. These compiler switches do not instrument hand-written assembly. GNU ld's memory seal property is requested when supported. The client separately calls [mseal](https://docs.kernel.org/userspace-api/mseal.html) on its own non-writable code and read-only file mappings. This does not seal the heap, thread stacks or every shared library.

The x86-64 build requests CET instrumentation. ARM64 requests BTI and PAC, including return signing in leaf functions. Rust also requests GCS. The script probes the target GCC before adding GCS to the native flags. The [ELF check](../../tests/elf.py) reports the properties actually advertised by the linked program. Input objects can prevent a property from surviving the link. Rustik never forces an unsupported compatibility declaration. Hardware, loader, kernel and shared library support determine runtime enforcement. Startup reports the current thread's shadow stack status.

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

#### Build both architectures

From the checkout on Linux or a Linux automation runner, use

```bash
bash packaging/linux/build-deb.sh --all --check
bash packaging/linux/build-deb.sh --all
```

The first command checks prerequisites. The second is the complete build command for automation. Collect `target/deb/rustik_<version>_amd64.deb` and `target/deb/rustik_<version>_arm64.deb`. The script prints a SHA-256 for each. Omit `--all` to build for the host only, or set `RUSTIK_TARGET` to one of the two GNU/Linux Rust triples to select a single target. Packaging rejects `RUSTIK_CFI=0`.

The release uses the pinned Rust toolchain's Linux LLD for both targets. The build runs the CFI probe directly on the host and through QEMU with the target sysroot for the other architecture. This tests the probe under emulation. Test the sandbox and hardware features on each native target separately. `dpkg-shlibdeps` uses target libraries and can report a conservative glibc minimum for a cross sysroot. Check `dpkg-deb -f <package.deb> Architecture Depends` before deployment. Use a compatible builder and sysroot for older distributions.

#### Build from PowerShell

From Windows PowerShell, use a WSL2 distribution with those same Linux prerequisites. Use `wsl.exe --list --verbose` to find the name. Omit `-Distribution` for the default distribution.

```powershell
./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All -CheckOnly
./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All
```

The optional wrapper passes the checkout path to WSL and propagates build failures. Omit `-All` for the host architecture only. Windows Rustup and Python installations are separate from the Linux tools. WSL defaults to a Linux cache under `~/.cache/rustik/target/linux` for build intermediates. Set `CARGO_TARGET_DIR` inside Linux to override it. The finished packages appear in the Windows checkout under `target\deb`.

The package installs `/usr/bin/rustik` and `/usr/bin/rustik-ident`, both mode 0755. The build compares extracted files to the hardened binaries and prints package information. It does not install the package, add file capabilities or configure a service. See [ident](#configure-ident) for low-port requirements and [policy](#sandbox-requirements) for runtime checks. A successful build on WSL does not establish Strict mode support on the deployment machine.

### AppArmor profiles

The default amd64 and arm64 packages include [AppArmor policy source](apparmor/) for Ubuntu 24.04 and 26.04. Before upgrading, review [custom paths and providers](../../docs/security/apparmor.md#allow-a-custom-file). A nonstandard profile or token location may require an administrator override.

On a host with AppArmor enabled and the 4.0 policy ABI installed, the package compiles and loads `usr.bin.rustik-ident` first, then `usr.bin.rustik`. Both default to enforce mode. The client must transition to the worker's profile to start ident. Disabling the worker profile alone can prevent ident from starting. Normal IRC remains available. The installer respects `disable/` and `force-complain/` entries. It reports parser failures during configuration. Correct the rules and run `sudo dpkg --configure rustik` to retry.

`dpkg` tracks both profiles and `abstractions/rustik-runtime` under `/etc/apparmor.d/` as configuration files. Upgrades reload policy. Removal preserves configuration. Purge removes the packaged files and their caches, leaving administrator overrides under `local/` intact. Neither operation unloads kernel policy from running sessions. After a purge the loaded rules can remain until reboot.

The installer skips live loading when AppArmor is unavailable or disabled. It never enables the system service. For custom builds on distributions without the 4.0 policy ABI, use `RUSTIK_APPARMOR=0 bash packaging/linux/build-deb.sh` to omit the policy files and hooks. This build setting does not disable previously installed policy. Rustik's own runtime checks apply independently.

Run the [installed package tests](../../tests/README.md#verify-installed-apparmor-profiles) in a fresh guest. The build checks package contents and compiles the source offline when a suitable parser is installed.

### Certificate access

The Debian package requires `ca-certificates`. Rustik loads `/etc/ssl/certs/ca-certificates.crt` before Landlock and seccomp. Restart after updating system trust. Remove any `CaFile` setting from the profile.

Use real file paths for client PEM files and PIN files. Rustik rejects symbolic links and parent traversal in those paths. For libfido2 and PKCS#11, the resolved library file and all its parent directories must be owned by root and must not permit group or other writes. See [Linux file and library checks](../../docs/security/linux.md#certificates-and-native-libraries).

#### Manage client certificates

The [certificate manager](../../docs/accounts/certificates.md#create-linux-pem-files) runs in the client. Only load PKCS#11 libraries you trust with the full application and its secrets. The module initializes and opens the selected key before Landlock and seccomp take effect. Rustls signs using the retained session under the sandbox and verifies each returned signature against the selected public certificate. Device prompts can block the client. A provider that needs to reopen a device, load plugins or start threads later can fail under isolation.

For [YubiKey identities](../../docs/accounts/yubikey.md), connect the original and any backup USB keys before launch. Rustik filters sysfs for the USB Yubico vendor ID and FIDO HID report descriptor. It opens up to four matching devices with the system libfido2 runtime before confinement. Existing handles remain available to the process. No new raw device, sysfs or ioctl permissions are added. A device change requires restarting Rustik. The terminal PIN buffer uses locked, dump-excluded pages. Enrollment and unlocking run in a blocking worker. PIN cancellation during a device call discards its result when the call returns. The encrypted files use exclusive creation with mode 0600 under `~/.rustik`.

The managed certificate directory is next to the JSON profile. Keep it private (0700) and dedicated to Rustik. Startup reads the public catalogue and loads the selected managed key. Landlock permits directory and file creation and writes there for `/cert create`. The client creates files with mode 0400 and exclusive creation. Export grants read access to the individually checked private key files present at startup. Rustik retains newly generated keys in locked, non-dumpable memory until exit. The client seccomp policy permits `mlock` for mappings up to 16 KiB per call. The directory receives no general read, enumeration, removal or truncation rights. Keep it separate from the writable theme and server tree.

#### Configure PKCS#11

For file-backed PKCS#11 modules that reopen token files during signing, optionally set `RUSTIK_PKCS11_STORE` to an absolute, user-owned private directory containing only that token store. The selected PKCS#11 profile grants Landlock read and directory listing access to that tree. The provider still needs its own configuration pointing to the same store. Keep PIN files elsewhere with mode 0600 or 0400.

### LLVM control-flow integrity

The release script enables CFI by default on GNU/Linux x86-64 and ARM64. A failed CFI build stops the release. To explicitly build the GNU ld fallback in a separate directory, run

```sh
CARGO_TARGET_DIR="$PWD/target/linux-bfd" RUSTIK_CFI=0 bash packaging/linux/release.sh
```

[LLVM CFI](https://doc.rust-lang.org/unstable-book/compiler-flags/sanitizer.html#controlflowintegrity) checks indirect call targets against the expected function type. A failed check terminates the process. CFI builds use Rust's bundled LLD and linker-plugin LTO for Rust code, including the rebuilt standard library. Native AWS-LC code is outside this CFI coverage. The pinned LLD lacks GNU ld's memory-seal property. Runtime MDWE and mseal still apply.

The [CFI exceptions](cfi.ignore) cover Rust's dynamic lookup of glibc's private `__pthread_get_minstack`, the cryptoki context and session wrappers, two cryptoki-sys entry points and the libfido2 FFI module. Vendor function tables come from independently compiled shared libraries outside Rust's CFI type metadata. The matching functions lack indirect-call checking even when used with a trusted provider. The release flags include a digest of the exception list to force recompilation after changes. Recheck these exceptions with the [CFI, SoftHSM, FIDO2 and terminal tests](../../tests/README.md) after updating Rust, cryptoki, libfido2 or glibc.

The release script builds a separate CFI probe under `release/examples`. Distribute the client and, for [optional ident](../../docs/settings/identd.md), the matching `rustik-ident` worker from the same release directory. Exclude the probe.

### Configure ident

Keep the matching worker beside the client. When enabled, it handles ident and optional gateway requests through a private control stream. The IRC client retains its restrictions on binding and listening. The worker requires Landlock ABI 6 or newer even in client compatibility mode. Its TCP bind rule allows just the selected port. Seccomp prevents creating new UNIX sockets, launching threads and performing terminal control operations. The worker can still set sockets to nonblocking mode.

Both address families use TCP 113 in Auto. On systems with privileged low ports, grant `CAP_NET_BIND_SERVICE` only to an administrator-owned, access-controlled installed worker if required. Avoid granting capabilities to the client or a development build. Direct mode also accepts an unprivileged high port if you forward TCP 113 and preserve the IRC server's source address.

At startup the worker clears inheritable and ambient capabilities and strips all permitted and effective capabilities. It retains an existing `CAP_NET_BIND_SERVICE` only for TCP 113 when `/proc/sys/net/ipv4/ip_unprivileged_port_start` confirms that port is privileged. With [Landlock ABI 12](https://docs.kernel.org/userspace-api/landlock.html), a second layer denies acquiring namespaces and using capabilities, with the same narrow binding exception.

#### Restrict gateway access

Direct denies every outgoing TCP connection. Auto permits UPnP HTTP requests only to the gateway IP on an allowed TCP port. Rustik checks the IP and Landlock enforces the port list. The default ports are 2189, 5000, 5431 and 49000. To narrow the list or support another gateway, set `LinuxSandbox.IdentGatewayPorts` to the gateway's verified description and control ports and restart. For example, a router using only TCP 5000 needs this setting in the Linux profile.

```json
{
  "LinuxSandbox": {
    "IdentGatewayPorts": [5000]
  }
}
```

The list replaces the defaults and accepts up to 16 nonzero ports. An empty list blocks all outbound TCP even in Auto. PCP and NAT-PMP use UDP and remain available. The client's `ExtraPorts` list is independent. Discovery cannot change either policy.

## Sandbox requirements

Run Rustik as a regular user with a trusted profile and no unrelated open files. When AppArmor enforces the packaged profiles, it restricts each program from launch. Rustik opens the profile, prepares certificate providers and starts the optional ident worker before applying Landlock and seccomp to the client. It starts IRC connections after setup succeeds.

Strict mode requires Linux 6.12 or later, Landlock ABI 6 or higher, procfs, synchronized seccomp filters, memory-deny-write-execute (MDWE), `mseal`, and enough locked memory for configured passwords. See [mode requirements](../../docs/security/linux.md#strict-and-compatibility-modes) before choosing Compatibility.

To use a different IRC port, [edit `LinuxSandbox.ExtraPorts` and restart](../../docs/settings/sandbox.md#allow-extra-linux-ports). Keep Strict mode. Use `IdentGatewayPorts` only for the helper's router connections.

## Landlock limits

The [Landlock and seccomp guide](../../docs/security/linux.md) illustrates which operations Linux allows for the client and the helper. When testing a deployment, compare the Landlock ABI shown at startup with the following implementation details.

| ABI | What to check |
| --- | --- |
| 1–5 | Compatibility only. File rules start at 1, cross-directory controls at 2, truncation at 3, TCP at 4, and device controls at 5. |
| 6–7 | Both programs restrict signals and abstract Unix sockets. Rustik keeps the kernel's audit defaults. |
| 8 | Rustik synchronizes Landlock across threads. On earlier ABIs a provider that already started a thread can prevent startup. |
| 9 | Check local name resolution. Nonstandard resolver sockets may be inaccessible. |
| 10 | UDP port rules apply to both programs. Test DNS and any enabled gateway discovery. |
| 11 | Rustik still sets `no_new_privs` before enforcement, as it does on older kernels. |
| 12+ | The [extra privilege and namespace rules](../../src/linux/kernel.rs) use the [kernel interface](https://github.com/torvalds/linux/blob/master/include/uapi/linux/landlock.h) directly because [landlock 0.4.8](https://docs.rs/landlock/0.4.8/landlock/enum.ABI.html) models rights through ABI 10. |

[Landlock](https://docs.kernel.org/userspace-api/landlock.html) combines matching permissions within a layer. Every layer must allow the operation. A later layer can't restore access that an earlier layer denied. [Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) separately restricts system calls, including terminal commands on inherited file descriptors.

## Configure password files

Set `RUSTIK_SASL_PASSWORD_FILE` or `RUSTIK_SERVER_PASSWORD_FILE` to a private UTF-8 file outside Rustik’s writable folders. Use mode 0600. When AppArmor enforces the packaged profile, [allow read access to each file](../../docs/security/apparmor.md#allow-a-custom-file).

Rustik removes one final LF or CRLF. A SASL PLAIN password can use up to 16 KiB. A server PASS password can use up to 504 UTF-8 bytes because `PASS :` takes six bytes of the 510-byte IRC line. Neither password can contain a NUL. Choose one source per password. If you use an environment variable for the value, the original environment may retain the plaintext.

Rustik prefers `memfd_secret` and falls back to dedicated pages with `mlock` and `MADV_DONTDUMP`. It reports the selected storage, retains passwords for reconnects and wipes the pages on final drop. This protection covers retained passwords. Temporary protocol buffers, TLS library internals and PEM private keys do not all reside in locked memory.

See the [test guide](../../tests/README.md) for the separate Landlock and combined policy checks, terminal tests and loopback IRC audit.
