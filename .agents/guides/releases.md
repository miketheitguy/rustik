# Builds, packaging and releases

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

- Use the release scripts with `nightly-2026-10-01` and `rust-src` for hardened artifacts. They rebuild the standard library with stack protection. Ordinary `cargo build --release` does not provide equivalent coverage. Check `build.rs` and `.cargo/` when changing toolchains or flags.

- Keep release path trimming, Rust UB checks and fatal linker warnings. Inspect the [release binaries](../../docs/security/builds.md) for local source paths and the pinned toolchain's safety diagnostics. Retest native C flags and assembly coverage separately after toolchain updates.
- Preserve native C speculation barriers with MSVC `/Qspectre` on x64 and clang-cl `-mharden-sls=retbr` on ARM64. Check samples in the final PE files. Use GCC `-fzero-call-used-regs=used-gpr` for Linux native C on both architectures.

## Windows desktop and MSIX

- Windows desktop builds use `./packaging/windows/release.ps1` and `-Architecture arm64` for ARM64. Install the MSVC tools, SDK, CMake and ARM64-capable `clang-cl` for AWS-LC. Retain CFG, high-entropy ASLR, NX, x64 CET compatibility and ARM64 BTI/B-key signed returns. Use the restricted startup DLL search on desktop and preserve MSIX package dependency resolution. Inspect the actual PE files.
- `./packaging/windows/build.ps1` builds both architectures and runs `tests/msix.py` before publishing the unsigned bundle at `target/msix/rustik.msixbundle`. Use `-CheckOnly` for prerequisites. Add `--desktop` to a separate verification only after both desktop builds. Preserve identity `Rustik.Client` and the default unsigned publisher `CN=Rustik Development, OID.2.25.311729368913984317654407730594956997722=1`. Signing and installation are separate operations.
- `packaging/windows/build-signed.ps1` requires a trusted code-signing identity and timestamp service. Keep its output separate from the existing unsigned upgrade line. Never use an IRC identity or change machine trust to sign a build.

## Linux binaries and Debian packages

- Include both AppArmor profiles, the shared runtime rules and the package hooks in release builds. Use `tests/apparmor_package.py` to inspect the .deb and `tests/apparmor_install.sh` only on fresh disposable guests. Keep the native Ubuntu amd64 and arm64 jobs in the release checks. Reserve `RUSTIK_APPARMOR=0` for custom builds. Exercise upgrades from a package without profiles and one with older policy. Keep local edits and overrides intact and test the default file rules outside any broad fixture overrides.

- `bash packaging/linux/build-deb.sh --all` builds CFI-enabled ARM64 and x86-64 Debian packages entirely on Linux under `target/deb`. Omit `--all` for the host architecture. Run the cross-target CFI probe with QEMU and inspect target runtime dependencies. Native testing remains separate. Include ARM64 leaf functions in return signing and probe the target GCC for GCS support. The optional WSL2 wrapper accepts `-All`. Preserve both binaries and ordinary permissions without setuid or automatic capabilities.
- For Linux run `bash packaging/linux/release.sh` on x86-64 and `RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh` for ARM64 with the cross toolchain. Ship `rustik` and its matching `rustik-ident` together, excluding the CFI probe. Preserve PIE, full RELRO, NX, stack hardening and LLVM CFI by default on both architectures.
- Linux CFI uses LLD and linker-plugin LTO. Pin target GCC for native and cross builds so cc-rs cannot introduce incompatible Clang ThinLTO objects on runners with both compilers. Keep `packaging/linux/cfi.ignore` narrow and retest dynamic providers. Native AWS-LC is outside Rust CFI coverage. `RUSTIK_CFI=0` is an explicit GNU ld comparison build only. Check `tests/elf.py` and `tests/cfi.py`. Report linked properties separately from runtime enforcement. ARM64 GCS is not a release requirement. Never force unsupported ELF declarations.

## Publication and upgrades

- [Release packages](../../.github/workflows/release.yml) supports a build-only manual run and publication on a new matching `vMAJOR.MINOR.PATCH` tag when Actions is enabled. Keep build jobs read-only and grant release write access only to the publish job. Preserve both native Linux builds, both unsigned Windows packages, the bundle and checksums. See [release instructions](../../docs/development/releases.md#publish-a-github-release).
- When preparing an upgrade, synchronize the package version in `Cargo.toml` and `Cargo.lock` with the four-part MSIX version. Use a higher patch for a replacement build. For requested Desktop deliveries use the user's resolved Desktop folder and its `Rustik` subfolder, which may be redirected to OneDrive. Preserve versioned artifacts, verify copied hashes and distinguish local delivery from confirmed cloud sync.
