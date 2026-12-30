# Changes and checks

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

- Run local checks before pushing. Direct branch pushes skip CI. Keep [Check](../../.github/workflows/check.yml) available for pull requests, manual runs and calls from the release workflow.
- Keep `Cargo.lock` tracked and use `--locked`. Preserve the crate's unsafe, unwrap, expect and safety-comment lints. Isolate necessary FFI, document ownership and lifetimes, check return values and close handles exactly once. Preserve release overflow checks and abort-on-panic. Keep generated binaries, profiles, keys, PINs and real network transcripts out of Git.
- For code changes start with the checks below. Run the relevant integration tests in [tests/README.md](../../tests/README.md) and compare with [.github/workflows/check.yml](../../.github/workflows/check.yml). For Windows changes repeat Clippy and tests with `--features msix`. Do not enable MSIX on Linux.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python tests/documentation.py
git diff --check
```

- Protocol work should include focused state assertions, malformed/fragmented wire cases and loopback tests. `tools/spec_index.py` regenerates the offline inventory from locally saved references. Review changed expectations in `tests/spec-index.json`. Use `tests/conformance.py`, `tests/interop.py`, `tests/terminal.py`, `tests/certificates.py` and `tests/ident.py` as applicable. Keep tests independent of live IRC accounts.
- Distinguish static inspection, cross-compilation, temporary AppContainer, installed MSIX and physical hardware coverage. Some ignored tests create real certificates, registry entries or Downloads files and can prompt for consent. Read their prerequisites first. Report skipped checks and remaining coverage gaps.
- Run `tools/security.py` on both hosts for RustSec, Miri, sanitizers and fuzz coverage. Keep checks runnable locally alongside GitHub Actions. On Windows, run AddressSanitizer tests through Cargo with [the ASan configuration](../../.cargo/asan.toml) so the [runner](../../tools/windows_asan.py) locates the MSVC runtime before launching the test. Running the test executable directly skips this check.

Use the [release scripts](releases.md) for hardened artifacts.
