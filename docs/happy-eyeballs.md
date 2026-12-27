# Happy Eyeballs v3 for IRC

[Documentation](README.md) · [Current dialer](architecture.md#connection-lifecycle)

## Decision

Build an IRC-specific connection scheduler in Rust and use Mozilla’s scheduler as a reference for timing tests. This is a design evaluation. The [current implementation](../src/session.rs) still tries addresses sequentially.

The target is the TCP and TLS behavior of [Happy Eyeballs v3, draft 06](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06). The draft can change. Rustik connects to the host, port and transport selected by the user. This design omits HTTP versions, HTTP/3, QUIC, Alt-Svc and HTTPS DNS records. It does not add IRC service discovery.

## What the prototype established

I tested [Mozilla revision ccb3aa5](https://github.com/mozilla/happy-eyeballs/tree/ccb3aa5ec35af9c8ea7ff4be0afb7c11e9b0b7f1) in a separate Cargo project. Its manifest reports version 2.0.0 and Rust 1.95. The [similarly named 0.2.1 package](https://docs.rs/happy-eyeballs/0.2.1/happy_eyeballs/) has a different API. Verify the repository and revision before using a published crate.

The Mozilla code schedules events. Rustik would still own DNS, sockets, deadlines, TLS and cancellation. The test used synthetic addresses and a simulated clock on Windows x64. It also cross-compiled for Windows ARM64. These results measure scheduling decisions, not live network latency.

| Input | Observed output |
| --- | --- |
| IPv6 pending, IPv4 available | Start IPv4 at 250 ms. Cancel IPv6 when IPv4 succeeds. |
| IPv6 refused immediately | Try IPv4 immediately. |
| IPv4 only or IPv6 only | Attempt the available address. |
| Both address lists empty | Report DNS failure. |
| IPv6 literal | Connect directly without DNS. |
| IPv4 answer at time zero, AAAA pending | With the delay set to 25 ms, start IPv4 at 25 ms. |
| Empty synthetic HTTPS answer at time zero, A arrives at 60 ms, AAAA pending | Start IPv4 at 60 ms. The synthetic answer already started the delay. |

The [state machine](https://github.com/mozilla/happy-eyeballs/blob/ccb3aa5ec35af9c8ea7ff4be0afb7c11e9b0b7f1/src/lib.rs) requested `_6697._https.irc.example.test` even with HTTP/2, HTTP/3 and ECH disabled. The simulation used H1 as a TCP label and returned an empty HTTPS result locally. The last timing case shows why that workaround matters. The crate’s default resolution delay is 50 ms. Draft 06 recommends 25 ms. The isolated dependency graph also contained 29 package names absent from Rustik’s lockfile, including the crate itself.

An upstream transport-neutral mode could make direct reuse attractive. A private fork would require tracking changes to HTTP-specific scheduling while still maintaining all the Rustik-side I/O.

## Proposed connection flow

1. **Resolve.** Keep one cancellable operation per session. For hostnames, issue the applicable AAAA and A lookups independently through the system resolver, honoring hosts files, VPN policy and interface scope. A single combined `lookup_host` provides no independent arrival times. Start the 25 ms grace period on the first usable nonpreferred result. Proceed earlier if the preferred family answers, including a negative answer. Bypass DNS for literals.
2. **Order.** Apply [RFC 6724 destination selection](https://www.rfc-editor.org/rfc/rfc6724#section-6), then interleave families one address at a time. Preserve IPv6 scope IDs. Deduplicate and reorder untried addresses as answers arrive. Never restart an in-flight attempt solely because the ordering changed.
3. **Race TCP.** Start the first attempt immediately and stagger further attempts by 250 ms. Advance immediately on a definitive failure of the most recent attempt. Failure of an older attempt leaves the current timer intact. Follow the draft’s pacing bounds and cap resources across sessions. Preserve the current 20-second dial deadline. Avoid accumulating sockets while ident setup is pending.
4. **Select the first reachable peer.** Verify the socket’s peer address and port. TCP success shows that an endpoint accepted a connection. A resolver answer may have come from cache or a hosts file. A proxy may accept TCP without reaching the intended server. For explicit plaintext IRC, the first successful TCP connection wins.
5. **For IRCS, verify one candidate at a time.** Start TLS immediately on the first connected socket with the original hostname and unchanged Rustik security policy. Extend the next attempt timer on TCP progress. Keep a bounded standby until TLS succeeds, as recommended by [section 6.1](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06#section-6.1). Promote a standby on a transport failure or stall before client signing. Treat authentication errors and user cancellation as terminal. Never retry a rejected Hello prompt automatically. Cancel other sockets before sending IRC registration, SASL or JOIN. Never fall back to plaintext.
6. **Keep ident precise.** Each TCP attempt owns a separate registration guard for its exact peer. Confirm the local socket only after checking the peer. Drop losing registrations immediately on cancellation and the winner on welcome or disconnect. Respect the existing helper limit of 32 pending registrations across up to 16 sessions. Prevent a slow mapping acknowledgement from blocking the alternate family.
7. **Handle network changes.** Scope all answers and NAT64 prefixes to their provisioning domain. Discover PREF64, request A records on NAT64, normalize synthesized addresses for ordering and re-synthesize where an IPv4 route is unavailable. Invalidate stale work after network changes. Avoid cross-network history caches.

## Validation before rollout

Exercise timing with a simulated clock, including late answers and failures out of order. Use dual-stack loopback tests for stalled TCP and TLS, wrong certificates, single registration and cleanup during reconnect. Test slow ident mapping, explicit cancellation, duplicate answers, IPv6 scope IDs, NAT64 and VPN changes. Verify resolver and route access inside AppContainer and Linux Landlock/seccomp with the existing port restrictions. Run Windows Hello and TPM tests on hardware. Linux and ARM64 runtime behavior remain unverified by this prototype.
