# Linux build and verification

Use [test prerequisites](../../../../tests/README.md), [Linux deployment](../../../../packaging/linux/README.md) and the [check](../../../../.github/workflows/check.yml) and [release](../../../../.github/workflows/release.yml) workflows as references. Use synthetic credentials and temporary profiles.

## Source and sandbox checks

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
git diff --check
cargo test --locked --bin rustik -- --ignored --exact linux::tests::strict_policy --nocapture
cargo test --locked --bin rustik-ident -- --ignored --exact helper_policy --nocapture
```

- Use fresh subprocesses. The first policy test separates Landlock from combined enforcement. Check allowed and denied files, write-only enrollment, permitted TCP destinations, rejected listeners, UDP limits, ioctl and executable-memory denials. The helper tests Direct, Auto and empty gateway permissions over both address families without privileged binding.
- For release reviews run `python3 tools/security.py` on Linux x86-64 with cargo-deny, the pinned nightly, rust-src, Miri, cargo-fuzz and C++. Check both lockfiles for advisories and sources, mutations, spoofed PCP replies, Miri wire tests and 10,000 ASan libFuzzer runs on wire and ISUPPORT parsers. Keep generated corpus and failures local. Add minimized regressions.
- Test endpoint pins and vault operations with `cargo test --locked --bin rustik assign` and `cargo test --locked --bin rustik vault`. With system libfido2 run `cargo test --locked --bin rustik vault::linux::ffi::runtime_abi -- --ignored --exact`. Exercise physical USB recovery and cancellation separately.

## Harden both binaries

Use GNU tools, CMake, Python 3, `nightly-2026-10-01` and rust-src. Inspect `Cargo.toml`, `build.rs`, `packaging/linux/release.sh` and `packaging/linux/cfi.ignore`. Use the first command on a native host. The second targets ARM64 from x86-64 with a cross compiler and sysroot.

```bash
bash packaging/linux/release.sh
RUSTIK_TARGET=aarch64-unknown-linux-gnu bash packaging/linux/release.sh
```

- Preserve `--locked`, `hardened`, rebuilt std and panic_abort, PIC/PIE, full RELRO with immediate binding, non-executable stack, separate code, text relocation rejection and all-function stack protection. Native flags include PIC, `_FORTIFY_SOURCE=3`, stack clash and stack protection. x86-64 requests full control-flow protection. ARM64 requests BTI, PAC-RET and GCS with standard native branch protection.
- Default LLVM CFI on both targets uses rust-lld, linker-plugin LTO, `-Z sanitizer=cfi` and linked Linux getrandom. Preserve encoded flag boundaries and ignorelist content hash for rebuilds. Keep exceptions narrow for glibc minimum stack lookup, cryptoki function tables and libfido2 FFI. Native AWS-LC lies outside Rust CFI. Retest dynamic providers on toolchain changes.
- Keep target GCC and GNU ar explicit on native and cross builds. Test with Clang available on PATH. Automatic cc-rs Clang selection can mix incompatible ThinLTO units into the Rust CFI link.
- Use `CARGO_TARGET_DIR="$PWD/target/linux-bfd" RUSTIK_CFI=0 bash packaging/linux/release.sh` only for GNU ld comparison with the `disabled` probe. Check GNU memory-seal when supported there. The pinned LLD lacks that property. Retain runtime MDWE and mseal independently. Never force ELF compatibility declarations. GCS is optional.

## Inspect and run

For [Debian packages](../../../../packaging/linux/README.md#build-a-debian-package) use `bash packaging/linux/build-deb.sh --all` entirely on Linux, or `./packaging/linux/build-deb.ps1 -All` through WSL2. Omit the architecture switch for a host-only build. Verify ELF architecture, runtime dependencies without cross-tool packages, ordinary file modes and matching extracted binaries. Distinguish the QEMU cross-target CFI probe from native enforcement. Keep installation and capability grants separate.

On each target machine with matching binaries, adjust `release` for cross-built or relocated artifacts. The TLS test wrapper mounts a temporary CA bundle in a private mount namespace and runs the suite as the original user. Never install a test CA in the host trust store.

```bash
release="target/linux/$(rustc -vV | sed -n 's/^host: //p')/release"
python3 tests/elf.py "$release/rustik"
python3 tests/elf.py "$release/rustik-ident"
python3 tests/cfi.py "$release/examples/cfi_probe" enabled
python3 tests/linux_setup.py "$release/rustik"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/terminal.py "$release/rustik"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/certificates.py "$release/rustik"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/conformance.py "$release/rustik"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/ident.py "$release/rustik"
```

- Require PIE, full RELRO, NX stack, separate code, no writable executable segments, TEXTREL, RPATH or RUNPATH, and the stack-check handler. Inspect ENDBR64 or PACIASP, AUTIASP and BTI samples separately from ELF notes and live hardware. The enabled CFI probe must pass a matching call and trap a mismatched one. Ship only the matching `rustik` and `rustik-ident` pair, never the probe.
- Verify first-run permissions, editing after confinement, capabilities, DNS, terminal behavior and F2 against loopback. Use only a disposable SoftHSM module via `RUSTIK_TEST_SOFTHSM` with OpenSC for PKCS#11 tests. Ident defaults to Direct 9113. Loopback skips gateway discovery. Test real gateways only in an authorized environment.
- Record `uname -mrv`, Landlock ABI, sandbox mode, and exact binary tested. Use equivalent kernel revisions across CPUs for comparisons. Distinguish static cross-build results, WSL, guests, native hardware and skipped tests.
