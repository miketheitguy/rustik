# Client architecture

[Documentation](../README.md) / [Development](README.md)

**Table of contents**

- [Runtime components](#runtime-components)
- [Startup sequence](#startup-sequence)
  - [Offline startup](#offline-startup)
- [Connection lifecycle](#connection-lifecycle)
- [Message flow](#message-flow)
  - [Message handlers](#message-handlers)
- [State lifetime](#state-lifetime)

Rustik runs one terminal and up to 16 independent IRC sessions on a current-thread Tokio runtime. If you add a command, first decide whether it changes the application, a session or one conversation. That choice determines which state to update and which tests to run.

## Runtime components

```mermaid
flowchart TD
    T["Terminal events"] -->|input| R["Main loop · main.rs"]
    R -->|local edit| P["Profile editor or network directory"]
    R -->|dispatch and poll| A["Session A"]
    R -->|dispatch and poll| B["Session B"]
    A <-->|bytes| S["IRC socket A"]
    A -->|update| C["Chat buffers A"]
    B <-->|bytes| D["IRC socket B"]
    B -->|update| E["Chat buffers B"]
    C -->|when selected| V["Terminal renderer"]
    E -->|when selected| V
```

The active session determines what you see. It does not determine which sockets get polled. While you edit a draft on A, the loop can still answer a keepalive on B. [The main loop](../../src/main.rs) rotates the first session it polls and preserves partially completed work.

## Startup sequence

[The entry point](../../src/main.rs) requests Windows process mitigations or drops Linux client capabilities, loads one startup profile, verifies an interactive terminal, and builds a current-thread Tokio runtime.

Inside that runtime, startup prepares certificates and starts the optional [ident service](../settings/identd.md). Linux then collects required resources and installs the [sandbox](../security/linux.md). Only after preparation does the client start the session and terminal loop. Setup failures that would change the identity or weaken required protections stop startup.

### Offline startup

The profile answers “Which identity and default server should I use?” The network directory answers “Which sessions should I start?” Saving a profile alone never schedules a dial.

![With no enabled networks Rustik stays offline. Enabled entries resolve by network name. A manual /connect uses the saved TLS endpoint.](../security/media/startup.drawio.png)

1. [The network menu](../../src/ui/networks.rs) edits an in-memory directory. Enter saves the selection. Esc drops it. Neither action opens a socket.
2. [Directory](../../src/servers.rs) reads `servers.json`. A URL array means manual only. An object with `AutoConnect` set to `true` opts in. The first TLS URL wins over plaintext entries.
3. [Session::startup](../../src/session.rs) resolves each enabled name. The first successful selection reuses the offline session. Each additional selection gets a separate session. More than 16 selections leave the client offline.
4. Resolution errors appear in the first session. An invalid directory cannot trigger a fallback connection to the profile host. A failed TLS handshake never retries in plaintext. See the [server verification and SASL sequence](../security/transport.md#sasl-outcomes).

**Example.** Enable Office and leave Libera.Chat unchecked. On restart, Office connects even if the profile names Libera.Chat. Office receives the saved login only if its TLS host and port match. [Explicit assignments](../security/credentials.md#endpoint-selection) can supply a separate client identity.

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
    Handshake --> Handshake: one fresh connection after local signing failure
    Registering --> Offline: timeout or required PLAIN failure
    Online --> Offline: disconnect or transport loss
    Offline --> [*]: quit or drop session
```

These are conceptual stages. [Session](../../src/session.rs) owns the in-flight connection, socket, registration, keepalives, and reconnect behavior. The [Happy Eyeballs dialer](happy-eyeballs.md) staggers IPv6 and IPv4 attempts. Only one socket proceeds to IRC registration.

| Deadline | Purpose |
| --- | --- |
| 20 seconds each | Dial and TLS network handshake |
| 120 seconds | Separate YubiKey authorization budget |
| 10 seconds | Write and flush an outbound batch |
| 120 seconds | IRC registration |
| 120 / 240 seconds since incoming activity | Send an idle probe after registration / time out the connection |

When a terminal event wins the polling race, the connection future stays in the session. Rebuilding it on every keystroke would restart the dial. [Deferred signing](../../src/tls/deferred.rs) separates blocking hardware interaction from the event loop so other sessions can still answer PING.

## Message flow

![Received bytes update chat state. Outgoing messages pass batch validation. The network menu stays local.](../security/media/messages.drawio.png)

**Receive a message.** Suppose the TCP read ends halfway through the UTF-8 bytes of `é` in `:Ada!a@host PRIVMSG #lab :café`. [Framer::push](../../src/wire.rs) keeps those bytes until it sees LF. Only then does it decode the line. `Message::parse` separates the source, command, target and trailing text. Chat state routes the message to `#lab`. The renderer interprets supported formatting and removes terminal controls.

**Send a reply.** Type `/msg #lab café`. The dispatcher expands aliases and validates the destination. The wire code splits long text at grapheme boundaries. Rustik checks every line before queueing the batch. A local echo confirms queueing. It cannot confirm delivery to the other user.

**Edit a setting.** Type `/networks` instead. The dispatcher opens a local view and sends no IRC command. This is why the menu also works offline.

### Message handlers

| Stage | Owner | Responsibility |
| --- | --- | --- |
| Input | [Terminal](../../src/ui.rs), [Windows decoder](../../src/windows_input/vt.rs) | Decode keys and paste, handle modal views, edit UTF-8 drafts |
| Recall | [Buffer history](../../src/chat/recall.rs) | Retain eligible typed lines in the originating buffer before dispatch changes the destination |
| Dispatch | [Main loop](../../src/main.rs), [commands](../../src/commands.rs) | Route session commands, local edits, aliases, and IRC output |
| Wire | [Framer and encoder](../../src/wire.rs) | Validate outgoing batches, split chat by grapheme, frame incoming bytes, reject invalid UTF-8 |
| Registration | [Login](../../src/login.rs), [features](../../src/features.rs) | Track CAP, SASL, welcome, and server-advertised rules |
| Conversations | [Chat](../../src/chat.rs), [reply routing](../../src/replies.rs) | Maintain membership, topics, modes, and the destination for replies |
| Display | [Formatting](../../src/style.rs), [scrollback](../../src/ui/history.rs), [nicklist](../../src/ui/nicklist.rs) | Convert IRC formatting to safe spans and render visible rows |

## State lifetime

![One editor serves the process. Each session owns its transport. Each conversation owns a separate draft and history.](../security/media/ownership.drawio.png)

- **Application.** The [profile editor](../../src/config/editor.rs) always writes the startup profile. Other sessions can edit it without copying their target settings back into it.
- **Session.** A same-target reconnect retains buffers, drafts, aliases, and ignores. Negotiated capabilities and live membership reset. A different host, port, or transport starts fresh conversation state.
- **Buffer.** Each conversation owns its log, draft, input history, roster, and scroll position. Closing the buffer drops that state. F2 shows a separate [server status view](../../src/ui/status.rs).
- **Credential.** A pinned YubiKey slot owns its [authorization window](../security/yubikey.md#limit-authorization-reuse). Different slots remain independent even when they share one physical key.

When changing a path, pair an owner-level test with a [loopback or terminal test](../../tests/README.md).
