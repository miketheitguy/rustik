# Working on Rustik

Always commit completed changes directly to `main` and push to `origin/main` before finishing the task. Verify that the push succeeded. Leave unrelated work untouched.

Rustik is a Windows-first Rust IRC client for x86-64 and ARM64. Preserve Linux parity, UTF-8 from the first byte and argument-free startup. Use operating system trust for TLS servers. Never bundle roots or allow profile CA overrides. DCC transfers remain disabled. Preserve bounded Happy Eyeballs racing and a single authenticated IRC registration.

Start with the [documentation index](docs/README.md). Before editing, read the relevant guides below. Their instructions apply across the repository.

| Task | Guide |
| --- | --- |
| Product behavior, supported platforms and IRC standards | [Product and scope](.agents/guides/product.md) |
| Sessions, wire protocol, commands, CTCP and terminal input | [Client and terminal](.agents/guides/client.md) |
| Setup, registry, servers, service commands and themes | [Profiles and networks](.agents/guides/profiles.md) |
| TLS, SASL, certificates, key providers and YubiKeys | [Authentication](.agents/guides/authentication.md) |
| Ident, router mappings, Linux worker and connection planning | [Connections](.agents/guides/connections.md) |
| Windows, MSIX, DCC, Landlock and seccomp | [Platform isolation](.agents/guides/isolation.md) |
| Hardened builds, packaging, signing, upgrades and delivery | [Builds and releases](.agents/guides/releases.md) |
| Rust, platform hardening, documentation and version selection | [Repository skills](.agents/guides/skills.md) |

For code changes, follow [changes and checks](.agents/guides/checks.md). Use `--locked` and repeat Clippy and tests with `--features msix` on Windows only.

Update the relevant guide, tests and user documentation together when a decision changes. Keep generated binaries, credentials, real profiles, personal paths, transient build logs and real network transcripts out of Git.
