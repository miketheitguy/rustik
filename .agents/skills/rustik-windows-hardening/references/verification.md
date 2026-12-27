# Windows build and verification

Use the [packaging guide](../../../../packaging/windows/README.md), [test prerequisites](../../../../tests/README.md) and the [check](../../../../.github/workflows/check.yml) and [release](../../../../.github/workflows/release.yml) workflows as references. Run the checks relevant to the change. Use disposable test inputs and synthetic loopback credentials. Review native test side effects and authorization before touching real stores, Downloads, devices or installed packages.

## Source and runtime checks

```powershell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo clippy --locked --features msix --all-targets -- -D warnings
cargo test --locked --features msix
git diff --check
```

- `windows_security::tests::isolation_in_disposable_process` checks initialization twice and effective policy bits in a child. `isolation::tests::unpackaged_test_host_is_denied` checks the MSIX guard. Compare local `/security` with actual launch mode.
- Run `python tools/security.py` on Windows x64 with cargo-deny, pinned nightly, rust-src, Miri and the MSVC ASan runtime. It checks both lockfiles for advisories and sources, parser mutations, spoofed PCP replies, Miri wire tests and the separate ASan profile. `cargo test-release` uses unwind for tests. Keep ASan and unwind tests separate from production evidence.
- Run `python tests/terminal.py target/release/rustik.exe` and the equivalent `tests/certificates.py`, `tests/conformance.py` and `tests/ident.py` commands for relevant desktop paths. Use pywinpty and OpenSSL per the test guide. Check F2 against the loopback peer and test continued PING service during prompts. Loopback skips real gateway discovery.
- For pinning and deferred signing run `cargo test --locked --bin rustik assign` and `cargo test --locked --bin rustik vault`. Test real USB recovery and cancellation separately.

| Boundary | Additional evidence |
| --- | --- |
| Registry | Opt-in `config::registry::native_` ignored tests with and without `--features msix` use disposable HKCU keys. Verify the real package registry with the installed alias. |
| Store and consent | Use `cert::windows::signing::tests` and opt-in `software_roundtrip`, `software_mldsa` and `vbs_mldsa87`. `hello_preflight` leaves no key. Interactive `hello_roundtrip` creates and rolls back a certificate. Review `tests/windows-store.ps1` including exportable and ML-DSA modes before use. |
| Temporary AppContainer | `tests/hello_appcontainer.py` and `tests/yubikey_appcontainer.py` exercise preflight or simulated paths. Repeat enrollment and signing under installed isolation on suitable hardware. |
| Attachments | Ignored `attachment::tests::native_save` checks a temporary file. `native_downloads` and `tests/downloads_appcontainer.py` touch actual Downloads. Verify contents, collision refusal, cleanup and Restricted Sites or broker Internet marking as applicable. |

## Produce hardened artifacts

Run direct-launch checks on each native CPU. ARM64 launch is skipped on x64. Under ARM64 emulation of x64, an exact early dynamic-code policy refusal leaves the x64 isolation token check untested. Preserve mandatory startup protections and distinguish skips from successful guard checks.

Use MSVC x64 and ARM64 build tools, Windows SDK, CMake, ARM64-capable clang-cl for AWS-LC and `nightly-2026-10-01` with rust-src. Inspect `Cargo.toml`, `build.rs`, `.cargo/config.toml`, `.cargo/windows-nightly.toml` and `packaging/windows/release.ps1` together. Remove conflicting flag overrides from the build environment. A plain release build lacks the hardened guarantees.

- Both targets use `--locked`, `hardened`, rebuilt std, stack protector `all`, SHA-256 source hashes, PIC, compiler CFG and linker `/GUARD:CF`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/LARGEADDRESSAWARE` and release `/DEBUG:NONE`. Keep native CFG.
- x64 adds `/CETCOMPAT` and native `/GS`. ARM64 uses Rust `bti,pac-ret,leaf,b-key` and equivalent clang-cl protection with all-function stack protection. Check assembly separately.
- Use the exact unsigned development publisher for upgrades. Preserve `Rustik.Client`. For a replacement release raise the patch in `Cargo.toml` and `Cargo.lock` and synchronize the four-part manifest version.

```powershell
./packaging/windows/release.ps1
./packaging/windows/release.ps1 -Architecture arm64
./packaging/windows/build.ps1
python tests/msix.py --desktop
```

For a bundle alone use `./packaging/windows/build.ps1`. It checks the candidate and publisher with `tests/msix.py` before replacing the output. Use `-CheckOnly` for prerequisites. Check `target/msix/rustik.msixbundle` for exact payloads, architectures, identities, version, alias, capabilities, direct-launch refusal where runnable and byte equality to hardened package builds. Inspect both desktop and packaged PE32+ files for large addresses, ASLR, high entropy, NX, security cookie, CFG instrumentation and populated target table. The test scans for expected mitigation, registry and CNG API names and forbidden transacted calls. Sample ARM64 BTI, PACIBSP and AUTIBSP. Inspect x64 CET compatibility separately in PE extended characteristics. Instruction samples and header flags cannot prove runtime enforcement.

Keep signing and installation separate. For requested signing use `packaging/windows/build-signed.ps1` with a trusted matching code-signing identity and HTTPS RFC 3161 timestamp. Verify chain, publisher, SHA-256 signature and timestamp. Preserve `target/msix-signed/` separately. Never change trust or use IRC credentials. A changed publisher changes package identity. After an authorized installation, `./packaging/windows/test-installed.ps1` checks alias startup without normal interactive use. Report native x64 and ARM64 results separately from static inspection, including actual user-consent and device coverage.
