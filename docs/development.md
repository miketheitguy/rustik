# Development and release checks

Run these commands from the repository root. Use the release scripts for distribution. They rebuild the standard library and apply the [hardening policy](security/builds.md).

[Documentation](README.md) · [Architecture](architecture.md) · [Repository conventions](../AGENTS.md)

## Build Rustik

Install Rustup, CMake, Python 3, and the platform tools for your target. Install the pinned nightly with Rust sources for the release scripts.

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
```

### Windows desktop

Use PowerShell with Visual Studio C++ Build Tools and the Windows SDK. For ARM64, install the MSVC ARM64 tools and Clang for Windows. AWS-LC uses `clang-cl.exe`. If installed separately, set `CC_aarch64_pc_windows_msvc` to its absolute path.

```powershell
./packaging/windows/release.ps1
./packaging/windows/release.ps1 -Architecture arm64
```

Run the matching executable from `target\release\rustik.exe` or `target\release\arm64\rustik.exe`. On the target machine install the matching Visual C++ runtime.

### Isolated Windows bundle

The [MSIX guide](../packaging/windows/README.md#build) covers SDK versions, publisher identity, signing, and [unsigned development installs](../packaging/windows/README.md#unsigned-development-bundle). Build both desktop targets first if you use the combined inspection command.

```powershell
./packaging/windows/build.ps1
python tests/msix.py --desktop
```

Expect `target\msix\rustik.msixbundle` containing x64 and ARM64 packages. The default build creates an unsigned intermediate for inspection or signing. Preserve publisher identity for upgrades. Test the installed `rustik` alias separately.

### Linux

Install GCC, GNU binutils, and the usual native build tools. The first command builds for the host. Run the second on an x86-64 host only if you have the GNU ARM64 cross compiler and sysroot.

```sh
bash packaging/linux/release.sh
RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh
```

The script prints the executable path. Package `rustik` with the matching `rustik-ident` from that release directory. Exclude the CFI probe. See [Linux deployment](../packaging/linux/README.md) for supported targets, runtime requirements, and provider access.

## Check a change

Use a Rust toolchain compatible with [Cargo.toml](../Cargo.toml). Start with the normal feature set.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
git diff --check
```

On Windows repeat Clippy and tests for the isolated build.

```powershell
cargo clippy --locked --features msix --all-targets -- -D warnings
cargo test --locked --features msix
```

Select integration checks by the behavior you changed. Read [test prerequisites](../tests/README.md) before running platform or hardware tests. Some opt-in tests create temporary certificates, registry keys, or Downloads files.

| Change | Evidence to collect |
| --- | --- |
| Editor, keyboard, status, or rendering | [Native terminal loopback](../tests/README.md#native-terminal-test) on Windows and Linux |
| Parser, IRC commands, or registration | [Protocol audit](../tests/README.md#protocol-audit) and [interoperability fixtures](../tests/README.md#interoperability-fixtures) |
| Certificates or signing | [Certificate tests](../tests/README.md#certificate-tests) and [YubiKey verification](../tests/README.md#yubikey-verification) |
| AppContainer or packaging | [Windows native checks](../tests/README.md#windows-native-checks) and installed alias verification |
| Confinement, CFI, or ident | [Security checks](../tests/README.md#security-checks), [ident loopback](../tests/ident.py), and both Linux targets |

## Maintain data and release metadata

- [The network importer](../tools/networks.py) reads [netsplit.de](https://netsplit.de/networks/) and operator TLS data. Run `python tools/networks.py` to regenerate [servers.json](../servers.json). Inspect the diff before building. The importer caches pages in `target/netsplit`. Existing user directories remain unchanged.
- Follow [the inventory procedure](../tests/README.md#rebuild-the-offline-inventory) when changing the protocol corpus. Keep the [compatibility policy](../COMPATIBILITY.md) separate from [dated test results](../CONFORMANCE.md).
- For each replacement package, increment the patch version in `Cargo.toml`, synchronize `Cargo.lock`, and set the matching four-part version in [AppxManifest.xml](../packaging/windows/AppxManifest.xml). Verify both payload versions and the publisher.
- Keep generated binaries, real profiles, and credentials out of Git. Record native, cross-compiled, simulated, and physical test results separately.
