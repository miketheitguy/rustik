# Set up ident

[Documentation](../README.md) / [Settings](README.md)

**Table of contents**

- [Configure ident](#configure-ident)
  - [Choose an alias](#choose-an-alias)
- [Direct peer checks](#direct-peer-checks)
  - [Match callback ports](#match-callback-ports)
- [Check network access](#check-network-access)
- [Check platform requirements](#check-platform-requirements)

Rustik can answer [RFC 1413](https://www.rfc-editor.org/rfc/rfc1413.html) queries while registering with an IRC server. It is off by default. **Ident sends the alias in cleartext, potentially before TLS verifies the IRC server.** Choose a pseudonym you are willing to disclose. Ident does not authenticate the server or the person behind an IP address.

## Configure ident

Add these properties to a UTF-8 profile. This example enables automatic gateway configuration. Omit `IdentGatewayMode` to leave the gateway alone.

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick",
  "IdentEnabled": true,
  "IdentUser": "river",
  "IdentGatewayMode": "Auto",
  "IdentLocalPort": 113,
  "IdentTimeoutSeconds": 30,
  "IdentUsers": {
    "Office": "brook",
    "ircs://irc.example.org:6697": "creek"
  }
}
```

Use `/config` to identify your [active profile](configuration.md#profile-lookup-order). Windows desktop uses the individual HKCU values listed here. MSIX defaults to the private AppContainer registry. Use `/set IdentUser river` followed by `/set IdentEnabled on` for Direct mode. Restart Rustik to apply the change.

| Property | Registry type | Behavior |
| --- | --- | --- |
| IdentEnabled | REG_DWORD | Boolean in JSON, 1 or 0 in the registry. Defaults to false. |
| IdentUser | REG_SZ | Required when enabled. Applies to the configured TLS endpoint. |
| IdentUsers | REG_SZ | Optional JSON object, stored as JSON text in the registry. Keys ignore case. |
| IdentGatewayMode | REG_SZ | `Direct` by default. `Auto` permits temporary router mappings. |
| IdentLocalPort | REG_DWORD | TCP 113 for both families. Only `Direct` accepts a manually forwarded port in the range 1024–65535. |
| IdentTimeoutSeconds | REG_DWORD | 1–120 seconds per attempt, default 30, including gateway setup. |

### Choose an alias

Rustik checks the full URL (including scheme and port) first. For a named connection it then checks the directory name, followed by the spelling you typed. For example, `/connect Libera` checks `Libera.Chat` before `Libera`. Use `Libera.Chat` to cover both spellings.

Aliases must contain 1–32 ASCII letters, digits, dots, underscores or hyphens. Rustik keeps ident separate from IRC USER and SASL. Other destinations receive no ident service unless explicitly listed. A network alias follows the entry in the editable server directory. Use an explicit endpoint if you want to pin the destination.

## Direct peer checks

The dialer prepares a listener for one numeric IRC address at a time. After TCP connects it checks the socket's peer against that address and confirms the local endpoint before starting TLS. The IPv4 and IPv6-only listeners bind to the selected local address. IPv6 link-local comparisons include the interface scope.

Rustik drops unrelated source IPs without reading a query or sending even an error. A callback arriving early waits for socket confirmation. Each callback can use only registrations pending for its source IP when Rustik accepted the socket. Other DNS answers, hosts on the same subnet, proxy backends and a server's separate ident host get no special access. The operating system can complete a TCP handshake before Rustik checks the source. A firewall is needed to filter SYN packets.

### Match callback ports

The server sends the client's visible IRC source port and the IRC server's listening port, in that order. Rustik requires a unique, live match on both ports and the address pair. A valid response looks like `49155 , 6697 : USERID : OTHER,UTF-8 : river` followed by CRLF. The callback's own source port is independent. Reads are limited to 128 bytes and two seconds, with up to 16 callbacks per listener. A valid peer can receive a protocol error for an unmatched pair.

Use `/connect` with a destination to add a session, `/connections` to list sessions and `/switch 2` to select one. Each registration ends on a successful ident reply, welcome numeric 001, timeout, failure, cancellation or disconnect. Sessions on the same local address share a listener until the last registration ends. Rustik then closes the listener and attempts to remove its lease. `/quit` closes all sessions. There is no idle TCP listener.

## Check network access

The remote server always calls back on **TCP 113**. Neither family automatically switches to another port. Rustik never changes the host firewall. A bind or mapping failure leaves IRC available and produces an ident diagnostic.

- **Direct** uses the existing network path. If you set a high local port, arrange forwarding from TCP 113 yourself and preserve the source IP. An IPv6 firewall pinhole alone does not translate ports.
- **Auto** requests TCP 113 to TCP 113 for IPv4 and IPv6. Loopback skips gateway discovery. [PCP](https://www.rfc-editor.org/rfc/rfc6887.html) MAP requests use PREFER_FAILURE. PCP PEER can report a translated outbound IRC port.
- Only an IPv4 unsupported-version reply selects [NAT-PMP](https://www.rfc-editor.org/rfc/rfc6886.html#section-1.1). Rustik rejects a different assigned port.
- If PCP is unavailable or MAP is unsupported, Rustik tries [UPnP IGD](https://upnp.org/specs/gw/UPnP-gw-WANIPConnection-v1-Service.pdf) with an IPv4 port mapping or an [IPv6 firewall pinhole](https://upnp.org/specs/gw/UPnP-gw-WANIPv6FirewallControl-v1-Service.pdf). Discovery and HTTP control are constrained to the selected gateway. The IPv4 adapter checks the mapping label and internal endpoint before renewal or deletion.

Gateway leases are temporary. If renewal fails, registrations sharing that listener fall back to direct mode. New registrations receive a diagnostic until the last registration releases the listener. Cleanup is best effort after a crash, lost response or gateway failure. Router mappings may allow packets from any IP to reach the socket. Rustik enforces the direct-peer check independently. A forwarded port, shared public IP, CGNAT, firewall or changed outbound source port can still prevent ident. Without a verified PCP translation Rustik matches only the actual local IRC source port.

## Check platform requirements

- **Windows** runs the worker inside Rustik. The [MSIX bundle](../../packaging/windows/README.md) includes inbound and local-network access on x64 and ARM64. Configure ident in the same profile as the IRC connection.
- **Linux** requires the matching [rustik-ident executable](../../packaging/linux/README.md) beside rustik. The client starts it with a private inherited stream before applying client Landlock and seccomp rules. AppArmor can restrict both programs from launch. The worker restricts TCP binding to the configured port and requires Landlock ABI 6 or later plus the release's memory protection features. It receives aliases and connection data, never the profile, password or private keys. It exits on loss of the control stream.
- **Linux gateway ports** default to 2189, 5000, 5431 and 49000 in Auto. If a router uses different UPnP description or control ports, verify them and replace [`LinuxSandbox.IdentGatewayPorts`](../../packaging/linux/README.md#configure-ident) in the JSON profile. Restart Rustik to apply the change. Direct always denies outbound TCP in the worker.
- On Linux systems where [port 113 is privileged](https://docs.kernel.org/networking/ip-sysctl.html#ip-unprivileged-port-start), an administrator can grant `CAP_NET_BIND_SERVICE` only to a protected, administrator-owned installed copy of `rustik-ident`. Restrict who can execute it. Keep the client unprivileged. Manual forwarding to a high port in Direct mode needs no such capability. Rustik never requests elevation or installs a service.

See the [test instructions](../../tests/README.md) for loopback coverage and simulated gateways. Physical gateway compatibility and inbound access in a signed, installed MSIX need verification on the intended network.
