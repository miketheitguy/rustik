# Linux isolation

Run `./rustik` as your regular user. Type `/security` to see the sandbox mode, the Landlock feature level (ABI), and the memory protections Rustik applied at startup. Keep **Strict** for normal use. You can [add an IRC port](../configuration.md#linux-sandbox-settings) without changing modes.

[Security guide](README.md) · [Linux installation](../../packaging/linux/README.md) · [Ident setup](../identd.md)

## What Landlock protects

[Landlock](https://docs.kernel.org/userspace-api/landlock.html) lets a program ask Linux to limit its own access. For each operation Rustik puts under Landlock control, the kernel denies it unless a rule allows it. Your usual Linux permissions still apply. The [chat client](../../src/linux.rs) and [optional ident helper](../../src/bin/rustik-ident.rs) use the same [starting rules](../../src/linux/landlock_policy.rs) with different exceptions.

![In Strict mode the client can open outgoing IRC connections and work with selected files. Only the optional helper can listen for ident. It has no access to profile or key files and can contact the router in Auto mode.](linux-landlock.drawio.png)

If a hostile message gives someone control of the client, the kernel can still block an attempt to open an unrelated SSH private key or replace a shell startup file. The client also can't start a TCP listener. If someone takes over the ident helper instead, its file rules keep it from opening the client profile and signing keys.

The sandbox protects only what lies outside the allowed access. A compromised client can still read messages in memory, change writable files, and send data to a permitted port. A port rule can't tell who owns the server. [TLS](transport.md) checks the server for normal connections.

## Strict and Compatibility modes

**Strict** requires Linux 6.12 or later with Landlock ABI 6 or higher, access to `procfs`, the [memory protections](#memory-and-system-calls) below, and protected storage for configured passwords. Rustik checks the running kernel on both x86-64 and ARM64. A version number alone can't confirm support.

**Compatibility** can start with older Landlock rules or with no Landlock at all (ABI 0). It can also continue without memory execution limits, mapping seals, or locked password storage. Look for startup warnings. Both modes require `no_new_privs`, disabled process dumps, and a system call filter across all threads. If Linux reports Landlock support but Rustik can't apply the rules, startup stops in either mode.

The ident helper always requires ABI 6 or higher and its memory protections. If the helper can't start, Rustik reports the problem and you can still use IRC.

## File access

Rustik opens some resources before it installs the sandbox. Landlock doesn't close existing files or hide all file information. Start with a trusted profile, trusted key providers, and no unrelated open files passed to Rustik.

**Profile.** The [settings editor](../../src/config/editor.rs) keeps the selected file open so `/set` can save changes without write access to the entire folder. A read-only profile works for startup. Edits require a writable regular file with one link. Saving in place preserves permissions, but a crash can interrupt a save.

**Themes and server list.** Rustik can read, write, create, and remove files under `~/.rustik` to export themes and replace `servers.json` in one operation. It can list `themes/`, with no general listing permission for the parent folder. The file permissions cover the whole tree, including encrypted YubiKey files. Keep unrelated keys, passwords, and PINs elsewhere.

**Managed certificates.** To support `/cert create`, the client can create directories and files and write in its private certificate folder beside the profile. This rule gives no general permission to list, read, remove, or truncate files there. Keep the folder separate from the writable theme tree.

**Selected keys and trust files.** Individual read rules cover checked managed keys for export, configured PEM certificate and key files for sign-in, and a custom `CaFile` for server verification. Restart after replacing a file because the permission can stay with the old file even if the name is unchanged.

**Token store.** Some PKCS#11 providers reopen their files when signing. For those providers, `RUSTIK_PKCS11_STORE` permits reading and listing a dedicated private directory. The provider itself loads before the sandbox, so use only [trusted modules](../../packaging/linux/README.md#certificate-access).

**System files.** Rustik reads selected network settings, including `/etc/hosts` and `/etc/resolv.conf`, to look up servers. It reads `/etc/localtime` for local time and the system random devices for randomness. These individual exceptions avoid opening all of `/etc` or `/dev`.

**Terminal.** Rustik can read and write `/dev/tty` and use terminal controls for input and screen size. From ABI 5, Landlock restricts device commands on newly opened devices. A separate system call filter checks commands on inherited terminal handles too.

**USB security keys.** Rustik opens eligible USB authenticators before confinement so signing can work without general device access. Connect your [YubiKey](../yubikey.md) before launch. Restart after a device change.

## Network access

The client fixes its list of IRC ports at startup. Restart after adding a port to the server directory or [Linux sandbox settings](../configuration.md#linux-sandbox-settings).

**IRC connections.** From ABI 4, Landlock limits outgoing TCP connections to ports 6667 and 6697, your profile port, certificate assignment ports, server directory ports, `ExtraPorts`, and TCP 53 for name lookups. This lets you switch networks while limiting which other services the client can contact. The client gets no TCP bind permission.

**Name lookups.** From ABI 10, Landlock allows a system-chosen UDP source port and destination port 53 for DNS. Earlier versions have no Landlock UDP port filter. From ABI 9, Rustik also permits connections to the local resolver sockets `/run/systemd/resolve/io.systemd.Resolve` and `/run/nscd/socket` when present. Other resolver paths can fail.

**Ident callbacks.** Some IRC servers connect back to ask for an alias. Only `rustik-ident` can listen, on the configured TCP port. It receives connection details and the alias over a private link. Direct mode grants no file access or outgoing TCP. The helper uses a UDP connection to port 53 to select the local address without sending a packet.

**Automatic router setup.** Auto adds read access to IPv4 and IPv6 routes and IPv6 interface addresses to find the gateway. It permits outgoing TCP on `IdentGatewayPorts` for router requests. On ABI 10 or later the helper can use a system-chosen UDP source port and send to 53, plus 5351 for port mapping and 1900 for discovery in Auto. [Rustik checks the gateway address](ident.md#router-trust) separately.

## Protection from other processes

The ABI in `/security` tells you which additional checks the kernel supports. Rustik explicitly enables the rights it understands. A kernel upgrade alone doesn't add every future restriction.

**File changes (ABI 1–3).** The first level covers file opens, execution, listing, creation, and removal. Rustik leaves cross-directory moves and links blocked and, from ABI 3, denies in-place truncation through new file opens. These checks limit where a compromised process can move or erase data.

**Signals (ABI 6).** Rustik restricts signals sent outside its sandbox so a faulty client or helper can't use ordinary process signals to stop unrelated applications.

**Local services (ABI 6 and 9).** Linux programs can talk over local sockets. Rustik restricts connections to sockets named outside the filesystem (abstract sockets) from ABI 6 and sockets named by file paths from ABI 9. This limits access to other applications' control interfaces while keeping the resolver exceptions.

**Threads (ABI 8).** Linux applies the rules to all existing threads together. On earlier supported ABIs, Rustik stops if another thread already exists when it installs Landlock. This keeps a thread started by a key provider from escaping the rules.

**Privileges and namespaces (ABI 12).** The client [drops Linux capabilities](../../src/linux/capabilities.rs) before reading the profile. A [second Landlock layer](../../src/linux/kernel.rs) also blocks use of special privileges and entry into new namespaces, which can change the system resources a process sees. Only the helper can retain an existing `CAP_NET_BIND_SERVICE` when TCP 113 requires it. Never give that permission to the client.

## Memory and system calls

Landlock controls access to resources. Rustik also limits what each process can ask the kernel to do and how it can use memory.

**System calls.** [Seccomp](../../src/linux/filter.rs) checks operations and arguments, including socket types, thread creation, terminal commands, and memory mappings. It blocks launching another program, tracing other processes, and listening in the client. Unlisted calls return `ENOSYS`. Rustik sets `no_new_privs` early to prevent a program launch from granting extra privileges.

**Executable memory.** Memory-deny-write-execute (MDWE) prevents memory from gaining permission to run code. The `mseal` system call protects selected private read-only and executable regions of the main program against changes. Together they make it harder to turn received data into running code.

**Passwords and dumps.** Rustik disables process dumps so a crash is less likely to leave secrets on disk. It keeps [saved-in-memory passwords](../../src/linux/secret.rs) in `memfd_secret` or locked pages excluded from dumps and wipes them on normal cleanup. This protection doesn't cover every temporary copy, private key, or environment variable.

For deployment details, see [Linux policy](../../packaging/linux/README.md#policy). To test allowed and denied operations, see the [sandbox checks](../../tests/README.md#security-checks).
