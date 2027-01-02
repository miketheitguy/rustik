# Product and scope

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

- Rustik is a Windows-first, interactive Rust 2024 IRC client. Keep GNU/Linux close to feature parity. Target native x86-64 and ARM64 on both platforms. A Surface Pro 11 running Windows on ARM is an important deployment target.
- Require UTF-8 from the first byte, including before negotiation and on servers without `UTF8ONLY`. Support xterm-compatible terminals, Windows Terminal, Unicode and 24-bit color. Use upstream Ratatui and Crossterm. There is no local Ratatui fork or submodule.
- The executable takes no arguments. Use first-run prompts, local slash commands and persistent profiles. Keep ordinary use possible without a shell script, manual registry edits, elevation or a pre-existing profile.
- Treat [Modern IRC](https://modern.ircdocs.horse/) as authoritative wherever it conflicts with RFC 1459, 2810, 2811 or 2812. Aim for every applicable client requirement. Server routing and enforcement belong to servers. Preserve legacy interoperability within the UTF-8 and transport security requirements.
- Start with the [documentation index](../../docs/README.md). Read the [command reference](../../docs/chat/commands.md) for controls, [security decisions](../../docs/security/README.md) for trust boundaries, [COMPATIBILITY.md](../../COMPATIBILITY.md) for protocol policy and [CONFORMANCE.md](../../CONFORMANCE.md) for evidence and gaps. Full conformance is a goal. Parsing every numeric, indexing a specification or passing a finite suite cannot establish it.
