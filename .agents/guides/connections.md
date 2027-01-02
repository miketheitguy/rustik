# Ident and connection scheduling

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

## Temporary ident service

- Follow [docs/settings/identd.md](../../docs/settings/identd.md) and `src/ident/`. Ident is opt-in and exposes a pseudonym in cleartext, potentially before TLS. Use an explicit alias independent of IRC USER, SASL and the OS account. Check the explicit endpoint first, then the canonical directory name, then the shorthand entered with `/connect` for older profiles. Do not expose the default alias to unrelated destinations.
- Prepare a registration for an exact numeric peer before connecting. Confirm the actual peer and local socket before answering. Reject unrelated source IPs without reading or replying. Match both IRC ports, local and remote addresses and IPv6 scope where relevant. Require one live match. An accepted callback must never gain access to registrations created later.
- Share listeners across concurrent registrations on the same local address. End a registration on reply, welcome 001, timeout, failure, cancellation or disconnect. Close the last listener and release temporary leases. Keep IRC usable with a visible diagnostic if ident cannot start. Never install a permanent service or change firewall rules.
- Use external TCP 113 on IPv4 and IPv6. Direct is the default and permits a manually forwarded high local port. Auto requires 113 to 113 on both families. Prefer PCP, permit NAT-PMP on the IPv4 unsupported-version response, then use UPnP IGD mapping or IPv6 pinholes where applicable. Constrain discovery/control to the selected gateway. Reject unexpected ports and avoid deleting another application's mappings.
- Windows runs ident in-process. Linux starts the matching adjacent `rustik-ident` worker over a private inherited stream before confinement. This keeps listening rights and any privileged port capability out of the main process. Send only connection data and aliases. The worker exits on control stream loss. Never grant the IRC client root or `CAP_NET_BIND_SERVICE`.

## Happy Eyeballs v3

- [Happy Eyeballs](../../docs/development/happy-eyeballs.md) runs in `src/session/dial.rs`. Keep family lookups independent and cancellable at the session boundary. Limit each session to two simultaneous TCP attempts including ident setup and TLS standby. Preserve the dial and TLS deadlines. Keep each native resolver permit until the blocking call returns.
- TCP establishes reachability only. Verify the original hostname. Permit only one TLS handshake at a time. Stop address racing at client certificate selection or deferred authorization. For a local client signing error or declined prompt, allow one fresh TLS connection to the same numeric peer without a client certificate. Keep the verifier and remaining network budget. Never retry a server certificate error, TLS alert or explicit disconnect. Drop all losing sockets and ident registrations before sending IRC registration.
