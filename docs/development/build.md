# Build from source

[Documentation](../README.md) / [Development](README.md)

Run the commands from the repository root. Choose the target you intend to deploy. The release scripts rebuild the standard library and apply the [hardening policy](../security/builds.md).

## Install build tools

Install Rustup, CMake, Python 3, and the platform tools for your target. Install the pinned nightly with Rust sources for the release scripts.

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
```

## Build the Windows executable

Use PowerShell with Visual Studio C++ Build Tools and the Windows SDK. For ARM64, install the MSVC ARM64 tools and Clang for Windows. AWS-LC uses `clang-cl.exe`. If installed separately, set `CC_aarch64_pc_windows_msvc` to its absolute path.

```powershell
./packaging/windows/release.ps1
./packaging/windows/release.ps1 -Architecture arm64
```

Run the matching executable from `target\release\rustik.exe` or `target\release\arm64\rustik.exe`. On the target machine install the matching Visual C++ runtime.

## Build the MSIX bundle

The [MSIX guide](../../packaging/windows/README.md#build-the-bundle) covers the one-time setup, publisher identity, signing, and [unsigned development installs](../../packaging/windows/README.md#install-an-unsigned-bundle). Use `-CheckOnly` to check prerequisites.

```powershell
./packaging/windows/build.ps1
```

Expect `target\msix\rustik.msixbundle` containing verified x64 and ARM64 packages for the unsigned development publisher. After both desktop builds, `python tests/msix.py --desktop` checks all four executables. Test the installed `rustik` alias separately.

## Build the Linux client

Install GCC, GNU binutils, and the usual native build tools. The first command builds for the host. Run the second on an x86-64 host only if you have the GNU ARM64 cross compiler and sysroot.

```sh
bash packaging/linux/release.sh
RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh
```

The script prints the executable path. Package `rustik` with the matching `rustik-ident` from that release directory. Exclude the CFI probe. See [Linux deployment](../../packaging/linux/README.md) for supported targets, runtime requirements, and provider access.

To build [both Debian architectures](../../packaging/linux/README.md#build-a-debian-package) on a Linux machine or runner, run `bash packaging/linux/build-deb.sh --all`. The optional WSL2 launcher is `./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All`. Omit `--all` or `-All` for a native build. The output goes under `target/deb`.
