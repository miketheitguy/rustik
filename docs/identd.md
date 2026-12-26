# Temporary ident service for rustik

**Proposal for review.** No ident listener, router changes or new package permissions are enabled by this document.

## Ownership

One `IdentManager` serves all connection attempts in a rustik process. It owns short-lived listeners, a lookup table and a gateway lease manager. A session owns only a cancellable registration handle. No module queries the host's TCP table or exposes the OS login, TLS key, SASL account or password.

```text
Session A ── attempt A ──┐
                         ├─ IdentManager ─┬─ exact connection lookup
Session B ── attempt B ──┘                ├─ IPv4 / IPv6 listeners
                                         └─ gateway leases
                                            PCP, NAT-PMP, UPnP IGD
```

Today rustik has one live session per process and a directory of networks. The new manager must handle simultaneous sessions independently of the TUI. If simultaneous interactive connections are included, a session collection owns one existing Session per connection and routes input to the selected session. Each keeps its own login, keys, buffers and reconnect state. Separate rustik processes cannot safely share a public port without coordination. Initially, refuse an occupied port and report it. Do not use port reuse to distribute queries randomly.

## Proposed configuration

Use the same flat names in UTF-8 JSON and `HKCU\Software\rustik`. Use DWORD values for booleans and integers in the registry. No command-line options.

```json
{
  "IdentEnabled": true,
  "IdentUser": "river",
  "IdentGatewayMode": "Auto",
  "IdentTimeoutSeconds": 30
}
```

- Default to disabled. Require an explicit alias when enabled. Use a short, IRC-compatible ASCII subset of UTF-8 for interoperability. Reject whitespace, delimiters, NUL, CR and LF. Never silently truncate. Keep the IRC USER field independent.
- Scope settings to the configured endpoint. Allow optional per-network overrides in a separate profile map keyed by network name or canonical endpoint. Preserve the existing URL-array format of servers.json. An unrelated URL never inherits a private alias.
- Default to direct connections only. Selecting `Auto` explicitly permits temporary gateway changes. A mapping failure produces a visible diagnostic and permits IRC registration to continue. No automatic firewall changes or privilege escalation.

## Registration lifecycle

1. Extract a shared TCP dialer from `src/session.rs` and `src/tls.rs`. Resolve candidates, choose an interface and reserve the outbound source port. Give each attempt a unique generation, including retries and competing address candidates.
2. Immediately before the outbound TCP connect, reserve a listener on the chosen local address and open the optional gateway lease with a bounded setup budget. Prepare before dialing because the IRC server may query ident before TLS starts. Hold an early query briefly until the actual socket endpoints are confirmed. Never answer based on DNS alone.
3. On TCP success, validate the actual local and peer addresses and ports. Activate the entry before TLS and IRC registration. Preserve existing server name verification, TLS policy, credential scoping and plaintext behavior. Cancel losing attempts.
4. Accept only traffic from the matching IRC peer to the correct local address. Match both requested ports against the server-visible IRC connection. Reject ambiguous, unverified or stale tuples. Never guess from server IP, nickname or the number of pending attempts.
5. Release the entry when a valid reply has been flushed, registration reaches welcome numeric 001, the ident deadline expires, or the attempt ends. Include DNS, TCP, TLS and SASL failure, server ERROR, disconnect, cancellation, reconnect and application exit. Use the existing login-ready transition in Session::receive. An established IRC connection needs no ident listener.
6. Invalidate the entry synchronously on cancellation. Close the last listener for that address immediately and cancel outstanding reads. A supervised task deletes owned gateway leases with a bounded retry window. Serialize setup and deletion per mapping key so an old attempt cannot delete a newer lease. On shutdown, drain cleanup before stopping Tokio. Finite leases limit exposure if cleanup fails or the client crashes.

## Protocol and isolation

Use [RFC 1413](https://www.rfc-editor.org/rfc/rfc1413.html). The IRC server connects to the client's public TCP port 113. It sends the client's server-visible source port first and the IRC server port second. A configured alias is a pseudonym, so return `USERID : OTHER,UTF-8 : river` with the original port pair and CRLF. Ident provides no authentication. The response can precede TLS verification and is sent in cleartext.

Use separate IPv4 and IPv6-only sockets bound to selected addresses. Include interface and IPv6 scope in routing keys. Bound query length, read time, concurrent handlers and request rate. Return protocol errors for valid peers where applicable. Drop unrelated traffic without disclosing a name. Do not log raw identities or untrusted queries.

## Gateway strategy

Keep distinct records for the inbound ident mapping and the outbound IRC connection. A successful inbound mapping alone cannot establish the public source port of the IRC connection.

| Path | Behavior |
| --- | --- |
| Direct | Use TCP 113 on a directly reachable address. IPv6 generally requires a reachable firewall path. |
| [PCP](https://www.rfc-editor.org/rfc/rfc6887.html) | Prefer MAP for exact external TCP 113 with PREFER_FAILURE. Constrain the peer where supported. Use PEER where available to learn an outbound flow's translated port. Never delete the active IRC flow when tearing down ident. |
| [NAT-PMP](https://www.rfc-editor.org/rfc/rfc6886.html#section-1.1) | IPv4 only. Negotiate down from PCP on an unsupported-version reply. Check the assigned external port and lifetime. NAT-PMP cannot reliably report arbitrary outbound flow translations. |
| [UPnP IGD](https://upnp.org/specs/gw/UPnP-gw-WANIPConnection-v1-Service.pdf) | Last fallback when discovery or protocol support fails. Request a finite IPv4 mapping. For IPv6, use [WANIPv6FirewallControl](https://upnp.org/specs/gw/UPnP-gw-WANIPv6FirewallControl-v1-Service.pdf) pinholes when available. Reject permanent-only leases and unsafe ownership changes. |

Only discover gateways on the selected interface. Validate response origin, transaction fields, lifetimes, assignment and ownership. Limit SSDP traffic to the local link. Confine UPnP description and control requests to the verified gateway, reject redirects and external XML entities, and cap response sizes. Do not try another protocol to bypass an explicit denial. Where a mapping already exists or ownership is uncertain, leave it untouched.

Share an inbound lease across compatible pending registrations on the same gateway, address family, interface and internal endpoint. Track any per-peer filters separately. A router may assign only one owner of external TCP 113 per public address. Never advertise a different port as success. A translated IRC source port without a verified association, conflicting mappings, upstream CGNAT or a blocked inbound path may prevent ident. Fail closed for identity disclosure and keep IRC usable.

## Platform boundaries

- **Windows desktop.** Use exclusive socket binding. Report firewall or port conflicts without adding global rules.
- **MSIX.** The existing manifest grants only internetClient. Prototype an opt-in isolated package with [internetClientServer and privateNetworkClientServer](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) and validate inbound traffic, gateway discovery and app-silo behavior on Windows. Keep the current package's privileges unchanged until that test passes.
- **Linux.** The current sandbox denies bind, listen and accept, and limits outbound ports. Landlock cannot grant them later. Keep the IRC client sandbox intact. For enabled profiles, isolate listener and gateway I/O in a narrowly sandboxed worker started before lockdown with a private inherited control channel. The worker owns no IRC credentials, opens no listener while idle and exits on parent loss. Prefer forwarding external 113 to an unprivileged internal port when possible. Direct binding may require [CAP_NET_BIND_SERVICE](https://docs.kernel.org/networking/ip-sysctl.html#ip-unprivileged-port-start) on a restricted listener helper. Never grant it to the whole IRC client. Validate any helper or additional package permissions separately.

## Delivery and acceptance

1. Build the protocol parser, profile validation, exact tuple matching and cancellation model with simulated time and two concurrent registrations.
2. Integrate direct IPv4 and IPv6 with the shared dialer. Test early callbacks, both TLS and plaintext, simultaneous sessions, identity isolation, cancellation, port reuse and cleanup on every exit path.
3. Add gateway adapters behind a common lease interface. Exercise mock routers for port rewriting, denied requests, unexpected ports, malicious responses, lease expiry, late replies and deletion races.
4. Validate the platform boundaries and real gateway interoperability on an authorized test network. Verify no listener remains after the last registration and no unrelated mapping was changed. No live router changes during development without explicit authorization.
