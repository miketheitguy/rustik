# Happy Eyeballs v3 for IRC

[Documentation](../README.md) / [Development](README.md)

**Table of contents**

- [Connection sequence](#connection-sequence)
  - [Address selection](#address-selection)
  - [TLS and registration](#tls-and-registration)
- [Known limits](#known-limits)
- [Verify the dialer](#verify-the-dialer)
- [Prototype results](#prototype-results)
  - [Prototype comparison](#prototype-comparison)

## Connection sequence

Rustik uses an IRC-specific [Happy Eyeballs dialer](../../src/session/dial.rs) automatically. If one route stalls, another address can connect before the 20-second dial timeout. A second TCP connection may appear in server logs. Only one receives IRC registration.

The implementation follows the TCP and TLS design in [draft 06](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06). It uses the selected host, port and transport. It does not perform HTTP, QUIC or IRC service discovery.

### Address selection

1. The [system resolver](../../src/session/dial/resolve.rs) requests IPv6 and IPv4 independently. Numeric addresses skip DNS. While answers are pending, Rustik prefers IPv6 unless only IPv4 has a default route. If the other family answers first, Rustik waits up to 25 ms for the preferred family. A negative answer ends the wait.
2. Rustik ranks addresses by route availability, scope, label and precedence. It preserves interface scope IDs, removes duplicates and alternates families when possible. The next attempt normally starts after 250 ms. Failure of the latest attempt advances the timer. An older failure leaves it alone.
3. Each session owns at most two attempts. When both slots are busy and another address is waiting, the oldest pending TCP attempt can give way after one second, or four seconds with ident. When [ident](../settings/identd.md) is enabled, each attempt owns a separate registration. Losing registrations end when the attempt is dropped.

### TLS and registration

1. For explicit plaintext IRC the first confirmed TCP connection wins. For TLS, Rustik verifies the original hostname using [system trust](../security/transport.md). It allows 500 ms after TCP success before starting another attempt and keeps at most one standby. A network failure or a three-second handshake stall can promote a standby. All handshakes share a 20-second network budget.
2. Client certificate selection or deferred YubiKey authorization ends address racing. If local signing fails or you decline a signing prompt during TLS, Rustik opens one fresh connection to the same address and port without a client certificate. It uses the remaining network budget, excluding signing time, and verifies the original hostname again. Server certificate errors and TLS alerts stop the connection. Rustik never switches to plaintext. It releases losing sockets before sending CAP, PASS, NICK or USER.

## Known limits

- The [route checks](../../src/session/dial/route.rs) use UDP source selection without sending packets. They implement part of RFC 6724 and rely on system ordering for ties. A change of default source address can interrupt dialing. DNS-only and split-tunnel VPN changes can escape detection. Use `/reconnect` to start fresh. Rustik keeps no address or prefix cache between dials.
- For eligible public IPv4 answers without a route, Rustik can discover a NAT64 prefix from paired `ipv4only.arpa.` answers and synthesize an IPv6 destination. It does not read router advertisements, translate literals or fully normalize DNS64 answers across provisioning domains.
- Cancellation discards late answers. Native lookups already running can finish in the background. Up to 32 calls can occupy blocking workers.
- The dialer bounds each family to 64 distinct results. A slow path can lose its slot before a delayed response arrives. Live NAT64, VPN transitions, installed MSIX, confined dual-stack lookups, ARM64 runtime and physical signing devices still need validation.

## Verify the dialer

Run `cargo test --locked session::dial` on a host with IPv4 and IPv6 loopback. The [tests](../../src/session/dial/tests.rs) cover resolver timing, late failures, ident cancellation, TLS stalls, early disconnects and certificate rejection. The [route tests](../../src/session/dial/route.rs) use synthetic NAT64 prefixes. These checks do not establish full draft conformance or predict public network latency.

The Windows desktop and MSIX-feature suites passed on x64. The Linux x86-64 suite passed in a loopback-only network namespace. On the default WSL network, three ident worker tests failed during mapping and listener cleanup. When reproducing those failures, isolate the network while preserving the original user and system file ownership for trust checks.

## Prototype results

I tested [Mozilla revision ccb3aa5](https://github.com/mozilla/happy-eyeballs/tree/ccb3aa5ec35af9c8ea7ff4be0afb7c11e9b0b7f1) in a separate Cargo project. Its manifest reports version 2.0.0 and Rust 1.95. The [similarly named 0.2.1 package](https://docs.rs/happy-eyeballs/0.2.1/happy_eyeballs/) has a different API. Verify the repository and revision before using a published crate.

The Mozilla code schedules events. Rustik would still own DNS, sockets, deadlines, TLS and cancellation. The test used synthetic addresses and a simulated clock on Windows x64. It also cross-compiled for Windows ARM64. These results measure scheduling decisions, not live network latency.

### Prototype comparison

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
