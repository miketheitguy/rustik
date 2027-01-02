# Test a change

[Documentation](../README.md) / [Development](README.md)

**Table of contents**

- [Run local checks](#run-local-checks)
- [Check documentation](#check-documentation)
- [Choose tests by behavior](#choose-tests-by-behavior)

## Run local checks

Direct pushes to a branch skip CI. To run the full checks for a branch, choose **Actions → Check → Run workflow** on GitHub. Pull requests run the checks automatically when opened, reopened, or updated with new commits. The release workflow also runs them for new version tags.

Use a Rust toolchain compatible with [Cargo.toml](../../Cargo.toml). Start with the normal feature set.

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

Select integration checks by the behavior you changed. Read [test prerequisites](../../tests/README.md) before running platform or hardware tests. Some opt-in tests create temporary certificates, registry keys, or Downloads files.

| Change | Evidence to collect |
| --- | --- |
| Editor, keyboard, status, or rendering | [Native terminal loopback](../../tests/README.md#test-the-terminal) on Windows and Linux |
| Parser, IRC commands, or registration | [Protocol audit](../../tests/README.md#audit-protocol-support) and [interoperability fixtures](../../tests/README.md#interoperability-fixtures) |
| Certificates or signing | [Certificate tests](../../tests/README.md#test-certificates) and [YubiKey verification](../../tests/README.md#test-yubikey-authorization) |
| AppContainer or packaging | [Windows native checks](../../tests/README.md#run-windows-checks) and installed alias verification |
| Confinement, CFI, or ident | [Security checks](../../tests/README.md#run-security-checks), [ident loopback](../../tests/ident.py), and both Linux targets |

## Check documentation

- Link each guide from its section index.
- Use sentence case and up to five words per heading.
- Start task headings with an imperative verb. Avoid gerunds.
- Add a linked table of contents after the title and navigation on pages with at least 400 words or 60 lines.
- Run `python tests/documentation.py` to verify links, headings, examples and release filenames.

## Choose tests by behavior

Start with a small reproduction. Then exercise the same behavior through the terminal. Use [the test procedures](../../tests/README.md) for platform prerequisites, loopback certificates and executable paths.

| Change | Focused test | End-to-end evidence |
| --- | --- | --- |
| Network selection | `cargo test --locked --bin rustik startup_only_uses_enabled_networks` | [Terminal fixture](../../tests/terminal.py) checks cancel, save and two sessions after restart |
| Line framing | `cargo test --locked --bin rustik wire::tests` | [Conformance audit](../../tests/conformance.py) compares complete exchanges |
| Endpoint credentials | `cargo test --locked --bin rustik failed_handshakes_send_no_irc` | [Client certificate fixture](../../tests/certificates.py) checks the presented identity |
| Process isolation | [Windows checks](../../tests/README.md#run-windows-checks) or [Linux procedures](../../tests/README.md#test-the-terminal) | Record the architecture, launch method and active policy |

A passing MSIX-feature unit test exercises conditional Rust code. Use the installed alias to check the token Windows actually issued. Likewise, parsing an AppArmor profile checks its syntax. [Check enforcement](../security/apparmor.md#check-enforcement) on the target host.
