# Development and release checks

Run these commands from the repository root. Use the release scripts for distribution. They rebuild the standard library and apply the [hardening policy](security/builds.md).

[Documentation](README.md) · [Architecture](architecture.md) · [Repository conventions](../AGENTS.md)

## Choose a test by behavior

Start with a small reproduction. Then exercise the same behavior through the terminal. Use [the test procedures](../tests/README.md) for platform prerequisites, loopback certificates and executable paths.

| Change | Focused test | End-to-end evidence |
| --- | --- | --- |
| Network selection | `cargo test --locked --bin rustik startup_only_uses_enabled_networks` | [Terminal fixture](../tests/terminal.py) checks cancel, save and two sessions after restart |
| Line framing | `cargo test --locked --bin rustik wire::tests` | [Conformance audit](../tests/conformance.py) compares complete exchanges |
| Endpoint credentials | `cargo test --locked --bin rustik failed_handshakes_send_no_irc` | [Client certificate fixture](../tests/certificates.py) checks the presented identity |
| Process isolation | [Windows checks](../tests/README.md#windows-native-checks) or [Linux procedures](../tests/README.md#native-terminal-test) | Record the architecture, launch method and active policy |

A passing MSIX-feature unit test exercises conditional Rust code. Use the installed alias to check the token Windows actually issued. Likewise, parsing an AppArmor profile checks its syntax. [Check enforcement](security/apparmor.md#check-enforcement) on the target host.

## Maintain the diagrams

- Edit Mermaid blocks in the Markdown source. Check both the success and failure paths against the referenced implementation.
- Open the original `.drawio.png` file in draw.io. Export as PNG with the diagram data embedded. A screenshot loses the editable shapes.
- To update the MSIX walkthrough, edit [the scene list and renderer](../tools/security_walkthrough.py). Run `python tools/security_walkthrough.py` on Windows with Pillow and Segoe UI. The script rebuilds the full GIF, five clips and two still images, then checks frame counts and timing.
- Update the [incident index](security/windows-cases.md#incident-index) when changing scene order. Open the rendered output at phone width and check that decision labels remain readable without color. Run `python tests/documentation.py` before committing.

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

The [MSIX guide](../packaging/windows/README.md#build) covers the one-time setup, publisher identity, signing, and [unsigned development installs](../packaging/windows/README.md#unsigned-development-bundle). Use `-CheckOnly` to check prerequisites.

```powershell
./packaging/windows/build.ps1
```

Expect `target\msix\rustik.msixbundle` containing verified x64 and ARM64 packages for the unsigned development publisher. After both desktop builds, `python tests/msix.py --desktop` checks all four executables. Test the installed `rustik` alias separately.

### Linux

Install GCC, GNU binutils, and the usual native build tools. The first command builds for the host. Run the second on an x86-64 host only if you have the GNU ARM64 cross compiler and sysroot.

```sh
bash packaging/linux/release.sh
RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh
```

The script prints the executable path. Package `rustik` with the matching `rustik-ident` from that release directory. Exclude the CFI probe. See [Linux deployment](../packaging/linux/README.md) for supported targets, runtime requirements, and provider access.

To build [both Debian architectures](../packaging/linux/README.md#build-a-debian-package) on a Linux machine or runner, run `bash packaging/linux/build-deb.sh --all`. The optional WSL2 launcher is `./packaging/linux/build-deb.ps1 -Distribution Ubuntu -All`. Omit `--all` or `-All` for a native build. The output goes under `target/deb`.

## Check a change

Direct pushes to a branch skip CI. To run the full checks for a branch, choose **Actions → Check → Run workflow** on GitHub. Pull requests run the checks automatically when opened, reopened, or updated with new commits. The release workflow also runs them for new version tags.

Use a Rust toolchain compatible with [Cargo.toml](../Cargo.toml). Start with the normal feature set.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python tests/documentation.py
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

## Publish a GitHub Release

The [Release packages workflow](../.github/workflows/release.yml) builds the Windows x64 and ARM64 packages together on Windows Server 2025. It builds each Debian package on a native Ubuntu 24.04 runner for that CPU. Both Linux jobs run entirely on Linux. The release workflow uses the same pinned Rust nightly, rebuilt standard library and package checks as the local scripts.

1. Include the workflow, `tools/release_assets.py` and both platforms' packaging and test scripts in the release commit. The repository must allow GitHub Actions and the official GitHub actions used by the workflow. Keep the repository setting under maintainer control.
2. For a rehearsal, select **Actions → Release packages → Run workflow** once the workflow is on the default branch. Download `release-assets` and check `SHA256SUMS`. Manual runs never publish, including runs on a tag.
3. For publication, synchronize the Rust package and lockfile versions with the four-part MSIX manifest version. For example, Rust `0.1.26` needs MSIX `0.1.26.0` and a new Git tag `v0.1.26`. Push that tag on the reviewed release commit. A branch push alone cannot publish.
4. Check the project's [Releases](https://github.com/miketheitguy/rustik/releases) page for `rustik-x64.msix`, `rustik-arm64.msix`, `rustik.msixbundle`, `rustik_<version>_amd64.deb`, `rustik_<version>_arm64.deb` and `SHA256SUMS`. Windows files use the unsigned development publisher. Use the bundle for Windows upgrades.

Publishing a new tag requires the Windows and Linux checks from the same commit as well as package assembly. A manual build skips publication and the tag checks. Only the publish job requests `contents: write`. It uses the workflow token, checks that the tag still resolves to the built commit and calls [GitHub CLI release create](https://cli.github.com/manual/gh_release_create) with the files attached. No personal access token or code-signing key is required. If publication fails, check for a draft or existing release before retrying. The workflow does not replace a published release. Use a new patch version and tag for replacements.

## Maintain data and release metadata

- [The network importer](../tools/networks.py) reads [netsplit.de](https://netsplit.de/networks/) and operator TLS data. Run `python tools/networks.py` to regenerate [servers.json](../servers.json). Inspect the diff before building. The importer caches pages in `target/netsplit`. Existing user directories remain unchanged.
- Follow [the inventory procedure](../tests/README.md#rebuild-the-offline-inventory) when changing the protocol corpus. Keep the [compatibility policy](../COMPATIBILITY.md) separate from [dated test results](../CONFORMANCE.md).
- For each replacement package, increment the patch version in `Cargo.toml`, synchronize `Cargo.lock`, and set the matching four-part version in [AppxManifest.xml](../packaging/windows/AppxManifest.xml). Verify both payload versions and the publisher.
- Keep generated binaries, real profiles, and credentials out of Git. Record native, cross-compiled, simulated, and physical test results separately.
