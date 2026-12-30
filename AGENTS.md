# Working on Rustik

These instructions apply to the whole repository. When a decision changes, update the relevant guide, tests and user documentation together. Keep credentials, real profiles, personal paths and transient build logs out of the guides.

Always commit completed changes directly to `main` and push to `origin/main` before finishing the task. Verify that the push succeeded. Leave unrelated work untouched.

## Product and scope

- Rustik is a Windows-first, interactive Rust 2024 IRC client. Keep GNU/Linux close to feature parity. Target native x86-64 and ARM64 on both platforms. A Surface Pro 11 running Windows on ARM is an important deployment target.
- Require UTF-8 from the first byte, including before negotiation and on servers without `UTF8ONLY`. Support xterm-compatible terminals, Windows Terminal, Unicode and 24-bit color. Use upstream Ratatui and Crossterm. There is no local Ratatui fork or submodule.
- The executable takes no arguments. Use first-run prompts, local slash commands and persistent profiles. Keep ordinary use possible without a shell script, manual registry edits, elevation or a pre-existing profile.
- Treat [Modern IRC](https://modern.ircdocs.horse/) as authoritative wherever it conflicts with RFC 1459, 2810, 2811 or 2812. Aim for every applicable client requirement. Server routing and enforcement belong to servers. Preserve legacy interoperability within the UTF-8 and transport security requirements.
- Start with the [documentation index](docs/README.md). Read the [command reference](docs/commands.md) for controls, [security decisions](docs/security/README.md) for trust boundaries, [COMPATIBILITY.md](COMPATIBILITY.md) for protocol policy and [CONFORMANCE.md](CONFORMANCE.md) for evidence and gaps. Full conformance is a goal. Parsing every numeric, indexing a specification or passing a finite suite cannot establish it.

## Task guides

Before editing, read the guides for the topics your change touches. Their instructions apply across the repository.

| Working on | Read |
| --- | --- |
| Sessions, timeouts, IRC messages, CTCP, commands, terminal input or history | [Client and terminal](.agents/guides/client.md) |
| Setup, registry, settings, server lists, connection URLs, service commands or themes | [Profiles and networks](.agents/guides/profiles.md) |
| TLS, SASL, credential scope, certificate assignments, providers, key export or YubiKeys | [Authentication](.agents/guides/authentication.md) |
| Ident callbacks, router mappings, the Linux worker or Happy Eyeballs planning | [Ident and connection scheduling](.agents/guides/connections.md) |
| Windows process protections, MSIX permissions, DCC file handling, Landlock or seccomp | [Platform isolation](.agents/guides/isolation.md) |
| Toolchains, compiler flags, packaging, signing, releases, upgrades or Desktop delivery | [Builds and releases](.agents/guides/releases.md) |

DCC transfers remain disabled. Happy Eyeballs v3 remains a design proposal.

## Repository skills

The [local skills](.agents/skills/) are self-contained snapshots. Follow Rustik's release scripts and project-specific requirements when applying general examples.

- [Rust production patterns](.agents/skills/build-rust/SKILL.md), [Rust best practices](.agents/skills/rust-best-practices/SKILL.md) and [code review](.agents/skills/rust-check/SKILL.md)
- Use [Rustik Windows hardening](.agents/skills/rustik-windows-hardening/SKILL.md) for desktop and MSIX, and [Rustik Linux hardening](.agents/skills/rustik-linux-hardening/SKILL.md) for the client and ident worker. Both cover x86-64 and ARM64.
- General references include [Rust security hardening](.agents/skills/rust-security-hardening/SKILL.md) and [Windows compiler hardening](.agents/skills/rust-windows-hardening/SKILL.md).
- [Version selection](.agents/skills/semantic-versioning/SKILL.md) and [technical documentation](.agents/skills/technical-documentation/SKILL.md)

## Changes and checks

- Keep `Cargo.lock` tracked and use `--locked`. Preserve the crate's unsafe, unwrap, expect and safety-comment lints. Isolate necessary FFI, document ownership and lifetimes, check return values and close handles exactly once. Preserve release overflow checks and abort-on-panic. Keep generated binaries, profiles, keys, PINs and real network transcripts out of Git.
- For code changes start with the checks below. Run the relevant integration tests in [tests/README.md](tests/README.md) and compare with [.github/workflows/check.yml](.github/workflows/check.yml). For Windows changes repeat Clippy and tests with `--features msix`. Do not enable MSIX on Linux.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
git diff --check
```

- Protocol work should include focused state assertions, malformed/fragmented wire cases and loopback tests. `tools/spec_index.py` regenerates the offline inventory from locally saved references. Review changed expectations in `tests/spec-index.json`. Use `tests/conformance.py`, `tests/interop.py`, `tests/terminal.py`, `tests/certificates.py` and `tests/ident.py` as applicable. Keep tests independent of live IRC accounts.
- Distinguish static inspection, cross-compilation, temporary AppContainer, installed MSIX and physical hardware coverage. Some ignored tests create real certificates, registry entries or Downloads files and can prompt for consent. Read their prerequisites first. Report skipped checks and remaining coverage gaps.
- Run `tools/security.py` on both hosts for RustSec, Miri, sanitizers and fuzz coverage. Keep checks runnable locally alongside GitHub Actions. On Windows, run AddressSanitizer tests through Cargo with [the ASan configuration](.cargo/asan.toml) so the [runner](tools/windows_asan.py) locates the MSVC runtime before launching the test. Running the test executable directly skips this check.

Use the [release scripts](.agents/guides/releases.md) for hardened artifacts.
