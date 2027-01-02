# Client architecture

Follow this guide to locate the owner of a behavior before changing it. A single Rustik process manages up to 16 server sessions. Each session owns its network state, conversation buffers and a bounded queue of validated outbound batches. The event loop retains partial write progress and polls other sessions while a socket is busy. Shutdown drains pending writes concurrently within a shared two-second allowance. The terminal shows one active session.

[Documentation](README.md) · [Development](development.md) · [Security model](security/README.md)

## Startup

[The entry point](../src/main.rs) requests Windows process mitigations or drops Linux client capabilities, loads one startup profile, verifies an interactive terminal, and builds a current-thread Tokio runtime.

Inside that runtime, startup prepares certificates and starts the optional [ident service](identd.md). Linux then collects required resources and installs the [sandbox](security/linux.md). Only after preparation does the client start the session and terminal loop. Setup failures that would change the identity or weaken required protections stop startup.

## Connection lifecycle

```mermaid
stateDiagram-v2
    [*] --> Offline
    Offline --> Dialing: enabled network or manual connect
    Dialing --> Handshake: TLS endpoint
    Dialing --> Registering: explicit plaintext policy
    Handshake --> Registering: TLS succeeds
    Registering --> Online: welcome 001
    Dialing --> Offline: dial failure
    Handshake --> Offline: TLS failure
    Registering --> Offline: timeout or authentication failure
    Online --> Offline: disconnect or transport loss
    Offline --> [*]: quit or drop session
```

These are conceptual stages. [Session](../src/session.rs) owns the in-flight connection, socket, registration, keepalives, and reconnect behavior. The dialer tries addresses sequentially. [Happy Eyeballs v3](happy-eyeballs.md) describes a proposed replacement.

| Deadline | Purpose |
| --- | --- |
| 20 seconds each | Dial and TLS network handshake |
| 120 seconds | Separate YubiKey authorization budget |
| 10 seconds | Write and flush an outbound batch |
| 120 seconds | IRC registration |
| 120 / 240 seconds since incoming activity | Send an idle probe after registration / time out the connection |

The runtime polls sessions fairly and keeps connection attempts alive when another event wins. [Deferred signing](../src/tls/deferred.rs) separates blocking hardware interaction from the event loop so other sessions can still answer PING.

## Where a line goes

| Stage | Owner | Responsibility |
| --- | --- | --- |
| Input | [Terminal](../src/ui.rs), [Windows decoder](../src/windows_input/vt.rs) | Decode keys and paste, handle modal views, edit UTF-8 drafts |
| Recall | [Buffer history](../src/chat/recall.rs) | Retain eligible typed lines in the originating buffer before dispatch changes the destination |
| Dispatch | [Main loop](../src/main.rs), [commands](../src/commands.rs) | Route session commands, local edits, aliases, and IRC output |
| Wire | [Framer and encoder](../src/wire.rs) | Validate outgoing batches, split chat by grapheme, frame incoming bytes, reject invalid UTF-8 |
| Registration | [Login](../src/login.rs), [features](../src/features.rs) | Track CAP, SASL, welcome, and server-advertised rules |
| Conversations | [Chat](../src/chat.rs), [reply routing](../src/replies.rs) | Maintain membership, topics, modes, and the destination for replies |
| Display | [Formatting](../src/style.rs), [scrollback](../src/ui/history.rs), [nicklist](../src/ui/nicklist.rs) | Convert IRC formatting to safe spans and render visible rows |

## State lifetime

- **Application.** The [profile editor](../src/config/editor.rs) always writes the startup profile. Other sessions can edit it without copying their target settings back into it.
- **Session.** A same-target reconnect retains buffers, drafts, aliases, and ignores. Negotiated capabilities and live membership reset. A different host, port, or transport starts fresh conversation state.
- **Buffer.** Each conversation owns its log, draft, input history, roster, and scroll position. Closing the buffer drops that state. F2 shows a separate [server status view](../src/ui/status.rs).
- **Credential.** A pinned YubiKey slot owns its [authorization window](security/yubikey.md#limit-authorization-reuse). Different slots remain independent even when they share one physical key.

When changing a path, pair an owner-level test with a [loopback or terminal test](../tests/README.md).
