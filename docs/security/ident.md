# Temporary ident access

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Trace a callback](#trace-a-callback)
- [Limit listener exposure](#limit-listener-exposure)
- [Separate privileges](#separate-privileges)
- [Router trust](#router-trust)

Most of the time Rustik starts the connection. Some IRC networks also call back to ask which user opened it. This older protocol, [ident](https://www.rfc-editor.org/rfc/rfc1413.html), adds an incoming connection to a client that would otherwise only need to connect out for IRC.

**Leave ident disabled unless the network requires it.** The reply contains a chosen alias in plaintext, even when IRC uses TLS. Anyone who can observe the callback can read that alias. Avoid real account names and secrets. An alias does not prove ownership of an IRC account.

## Trace a callback

The server makes a second TCP connection back to Rustik. A successful TCP connection alone does not authorize a reply. The worker must match the callback to one pending registration.

```mermaid
sequenceDiagram
    participant C as IRC client
    participant W as Ident worker
    participant S as IRC server
    C->>W: Prepare one peer address
    C->>S: Open IRC connection
    C->>W: Confirm actual socket endpoints
    S->>W: Query the IRC port pair
    alt One matching registration
        W-->>S: Return configured alias
        W->>W: Retire registration
    else Wrong peer or unmatched ports
        W--xS: No alias disclosed
    end
```

The arrows show one possible ordering. A callback can arrive before socket confirmation. The [worker](../../src/ident/worker.rs) waits before processing it. On Linux the worker is a separate process. On Windows it runs inside Rustik.

## Limit listener exposure

1. [The dialer](../../src/session.rs) prepares a registration for one numeric peer address. This allows a server to check ident before TLS finishes.
2. [The worker](../../src/ident/worker.rs) accepts only candidates already pending for the callback source. It waits for the connected IRC socket to confirm the direct peer and local address before doing query I/O. An unrelated source gets no protocol reply.
3. The query must match exactly one live registration by address pair, visible IRC client port, and IRC server port. Another DNS answer, a server on the same subnet, or a separate ident host receives no exception.
4. A successful reply, welcome numeric 001, timeout, cancellation, failure, or disconnect retires that registration. The last registration closes the shared listener and starts lease cleanup.

Callbacks have a two-second deadline and 128-byte read limit. The listener admits up to 16 callbacks. A source check happens after the OS can complete TCP setup. Use a firewall to limit connection attempts.

## Separate privileges

| Platform | Design | Why |
| --- | --- | --- |
| Linux | [A sibling helper](../../src/bin/rustik-ident.rs) uses a private inherited socket pair and a cleared environment. Only the helper can retain an existing `CAP_NET_BIND_SERVICE` for TCP 113 when needed. | The main process can drop capabilities and deny listening even with ident enabled. |
| Windows | [An asynchronous worker](../../src/ident.rs) runs in the client process. It shares the package boundary in MSIX. | Avoid a second packaged executable and keep lifecycle tied to the client. There is no separate process isolation between the two. |

[The private protocol](../../src/ident/protocol.rs) uses length-delimited messages. The Linux helper applies its own Landlock and seccomp filters. It allows TCP binds only on the configured port. Direct mode grants no outbound TCP. Auto adds selected router ports and route information.

## Router trust

Both address families use remote TCP 113. Auto requires local TCP 113 too. This avoids claiming successful reachability after a router substitutes a different external port.

PCP can report an outbound port translation. NAT-PMP is an IPv4 fallback for an unsupported PCP version. UPnP IGD provides another path when supported. [Gateway code](../../src/ident/gateway.rs) and [IGD checks](../../src/ident/igd.rs) constrain discovery and control traffic. A mapped port may still admit other hosts, so application peer checks remain mandatory.

A shared public IP, port translation, or firewall can prevent a match. Lease deletion is best effort. Ident failure does not disable TLS or stop ordinary IRC use. See [reachability](../settings/identd.md#check-network-access) and the [loopback tests](../../tests/ident.py).
