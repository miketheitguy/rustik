# What the Rustik sandbox protects on Linux

If a malicious IRC message gives someone control of Rustik, **they can read your chats, change writable settings, and send data over the network**. In the default **Strict** mode, Linux still blocks the client from opening an unrelated SSH key, launching a shell, or starting a TCP listener.

[Landlock](#what-landlock-protects) · [Files](#file-access) · [Seccomp](#what-seccomp-blocks) · [Network](#network-access) · [Ident](#why-ident-runs-separately) · [Memory](#memory-and-system-calls) · [Sandbox modes](#strict-and-compatibility-modes)

## What Landlock protects

Sam can read both `~/.rustik/servers.json` and `~/.ssh/id_ed25519`. Rustik runs as Sam and uses the same Linux operation to open either file. **Why does only the first read work?**

![Seccomp lets both file opens through. Landlock allows the server list and denies the SSH key. Seccomp stops the shell launch before Landlock sees it.](linux-access-checks.drawio.png)

*The two reads use the same system call. The file they target changes the result.*

- **[Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) checks the operation.** A system call is a request to the Linux kernel. Rustik needs `openat` to open files. Its filter rejects `execve`, the request to run a program such as `/bin/sh`.
- **[Landlock](https://docs.kernel.org/userspace-api/landlock.html) checks the resource.** For a new file open, Linux checks whether Rustik may use that file in the requested way. Rustik can read its server list. No rule lets it read Sam's SSH key.

For operations covered by Landlock, Linux requires both your usual permissions and a matching sandbox rule. The examples assume **Strict** mode, default folders, and no extra files passed to Rustik at launch. The optional [ident helper](#why-ident-runs-separately) has its own rules.

## File access

**How can `/set` save a profile if Rustik can't write to the folder?** Before it installs Landlock, Rustik opens your selected profile and keeps a reference to that file. Linux calls this reference a *file descriptor*. The editor can keep using it after the sandbox takes effect.

![Rustik keeps config.json open across sandbox setup. It can save a setting through that open file but cannot create notes.txt beside it.](linux-profile.drawio.png)

*Keeping the profile open doesn't give Rustik permission to create a neighboring file.*

Run `/config` to see [which profile Rustik loaded](../configuration.md#profile-lookup). A read-only profile works for startup. To save changes, the [settings editor](../../src/config/editor.rs) needs a writable regular file with one link. It checks for replacement and competing edits. An interrupted save can leave a partial file.

**Keep unrelated secrets out of `~/.rustik`.** Rustik needs to update its themes and server list. The file permissions cover that whole tree, including encrypted YubiKey files. A private key copied there could be readable even if Rustik couldn't open the original in `~/.ssh`.

<details>
<summary>Compare file access for Sam, Rustik, and the ident helper</summary>

Sam owns the example files. The table shows access after sandbox setup. The helper uses Direct mode.

| Operation | User (Sam) | `rustik` | `rustik-ident` | Mechanism |
| --- | --- | --- | --- | --- |
| Save the open `~/.config/rustik/config.json` | Yes | If writable | No | Existing file descriptor |
| Create `~/.config/rustik/notes.txt` | Yes | No | No | Landlock |
| Read `~/.ssh/id_ed25519` | Yes | No | No | Landlock |
| Replace `~/.bashrc` | Yes | No | No | Landlock |
| Update `~/.rustik/servers.json` | Yes | Yes | No | Landlock |
| List `~/.rustik/themes/` | Yes | Yes | No | Landlock |
| List `~/.rustik/` | Yes | No | No | Landlock |
| Read `/etc/hosts` | Yes | Yes | No | Landlock |

Rustik can read, write, create, and remove regular files under `~/.rustik`. Listing a directory is a separate permission. Knowing a filename can be enough to open it. Landlock doesn't hide all file metadata or close files you pass to Rustik.

The [client rules](../../src/linux.rs) also allow selected network settings such as `/etc/resolv.conf`, local time data in `/etc/localtime`, and the system random devices. These grants don't cover all of `/etc` or `/dev`.

</details>

<details>
<summary>Check access to certificates, signing keys, and USB devices</summary>

- **Managed certificates.** For `/cert create`, Rustik may create directories and files and write in its private certificate folder beside the profile. The directory rule grants no general read, listing, removal, or truncation rights. Keep this folder separate from `~/.rustik`.
- **Selected files.** Individual read rules cover checked managed keys for export, configured PEM certificates and keys, and a custom `CaFile`. Restart after replacing a file. The grant can stay with the old file even when the name stays the same.
- **PKCS#11.** Rustik loads the provider before confinement. Use only [trusted modules](../../packaging/linux/README.md#certificate-access). If the provider must reopen its files, `RUSTIK_PKCS11_STORE` allows reading and listing a dedicated private directory.
- **USB authenticators.** Connect your [YubiKey](../yubikey.md) before launch. Rustik opens eligible devices before confinement. It has no general permission to open new USB devices afterward. Restart after changing keys.

</details>

## What seccomp blocks

**Can Rustik set the terminal size with `ioctl`?** Rustik needs to know the window size to lay out the chat. Linux uses that one system call to [read or set the window size](https://man7.org/linux/man-pages/man2/TIOCSWINSZ.2const.html). The request number tells the kernel which action to take.

![Seccomp allows TIOCGWINSZ to read the terminal size and rejects TIOCSWINSZ to change it.](linux-terminal.drawio.png)

*Rustik can ask how many rows fit. Its filter blocks the request to set that number.*

The [seccomp filter](../../src/linux/filter.rs) checks the call number and selected arguments, even for a terminal Rustik already had open. It can see the memory address of a filename, but it can't read the name stored there. That's why Rustik also needs Landlock.

<details>
<summary>Compare system calls in the client and helper</summary>

Both processes apply their filters to all threads. When a call or its arguments fall outside the allowed set, the filter returns `ENOSYS` without running the call. Passing this check still leaves other kernel checks in place.

| Request | Client | Ident helper |
| --- | --- | --- |
| Open a file with `openat` | Landlock checks the file | Landlock checks the file |
| Create an IPv4 or IPv6 socket | TCP stream or UDP datagram | Same |
| Create a Unix socket or socket pair | Stream or datagram | No. Uses an inherited control stream |
| Bind, listen, or accept TCP | No | Yes, subject to the port rules |
| Use `ioctl` | Selected terminal and descriptor controls | Only `FIONBIO` for nonblocking I/O |
| Start a thread | Restricted `clone` flags | No |
| Start another program or trace a process | No | No |
| Request executable memory with `mmap` or `mprotect` | No | No |

The client can read and write `/dev/tty`. Landlock also checks device controls on newly opened devices from ABI 5. The client allows `wait4` only for its known helper and limits each `mlock` request to 16 KiB.

</details>

## Network access

**Does allowing port 6697 limit Rustik to your IRC server?** No. Landlock checks the TCP destination port. Suppose Sam's startup list includes 6697 and leaves out 7001.

![Two different hosts pass the port check on TCP 6697. A connection to the first host on TCP 7001 fails the check.](linux-tcp-ports.drawio.png)

*Linux lets Rustik try either host on port 6697. The server can still refuse the connection.*

A compromised client could send data to another host on an allowed port. When you connect over [TLS](transport.md), Rustik also checks the server's identity. A port grant alone says nothing about who operates a server.

**Need another IRC port?** [Add it to `LinuxSandbox.ExtraPorts`](../configuration.md#linux-sandbox-settings) and restart. You can keep Strict mode. Editing the server directory while Rustik runs can't expand the active port list.

<details>
<summary>See how Rustik builds the port list and looks up names</summary>

- **IRC over TCP.** The client includes 6667, 6697, your profile port, certificate assignment ports, server directory ports, and up to 128 extra ports. The combined limit is 512 distinct IRC ports. [Rustik checks the list](../../src/session.rs) before dialing. Landlock enforces TCP port rules from ABI 4.
- **DNS.** The client also permits TCP 53 for name lookups. From ABI 10, Landlock limits UDP to a system-chosen local port and destination port 53. Earlier ABIs don't filter UDP ports through Landlock.
- **Local resolvers.** From ABI 9, Rustik allows connections to `/run/systemd/resolve/io.systemd.Resolve` and `/run/nscd/socket` when present. A resolver that uses a different socket path can fail.

</details>

## Why ident runs separately

**How can a server connect back if Rustik can't listen?** [Ident](../identd.md) is off by default. If you enable it, Rustik starts a separate program called `rustik-ident` before the client installs its filters. The helper gets its own sandbox.

![Rustik starts the IRC connection to TCP 6697. A private link carries the alias, addresses, and ports to rustik-ident. The server connects back to the helper on TCP 113.](linux-ident.drawio.png)

*The IRC client starts the chat connection. Only the helper accepts the ident connection.*

The client sends connection details and your chosen alias over a [private stream](../../src/ident/protocol.rs). The helper can't open your profile or signing keys. Its listener closes when the last registration ends. The ident reply carries your alias in cleartext, outside IRC's TLS connection.

**Never run Rustik as root or give the client `CAP_NET_BIND_SERVICE`.** If Linux requires that privilege for TCP 113, only the [installed helper](../../packaging/linux/README.md#ident) may retain it. If the helper can't start, Rustik reports the problem and you can still use IRC.

<details>
<summary>Compare Direct and Auto mode permissions</summary>

The [helper's Landlock policy](../../src/bin/rustik-ident.rs) permits one TCP listening port. Its seccomp filter allows the calls needed to accept connections. The client lacks both the TCP bind grant and the listening calls.

| Operation | Direct | Auto |
| --- | --- | --- |
| Bind TCP | 113 or one configured high port forwarded from 113 | 113 only |
| Make an outgoing TCP connection | No | Only ports in `LinuxSandbox.IdentGatewayPorts` |
| Open files for reading | None | IPv4 and IPv6 routes and IPv6 interface addresses |
| UDP destinations with ABI 10 or later | 53 | 53, 5351 for mappings, and 1900 for discovery |

Direct uses a UDP connection to port 53 to choose a local address without sending a packet. Both modes allow a system-chosen UDP source port from ABI 10.

Auto reads `/proc/net/route`, `/proc/net/ipv6_route`, and `/proc/net/if_inet6` when available. The default router TCP ports are 2189, 5000, 5431, and 49000. [Configure the helper's ports](../configuration.md#linux-sandbox-settings) separately from the client's IRC ports. The [gateway address check](ident.md#router-trust) happens in Rustik's helper because a kernel port rule can't identify your router.

</details>

## Memory and system calls

**Can Rustik make chat text executable?** Suppose a bug lets someone use `mprotect` to change the permissions on the page containing `Hello!`. Seccomp rejects the call if it includes `PROT_EXEC`, the flag that lets the processor run instructions from that page.

![Rustik can read the six bytes of Hello! as text. Its seccomp filter rejects mprotect with PROT_EXEC.](linux-memory.drawio.png)

*Linux checks the requested memory permissions. It doesn't scan the text for malicious content.*

Strict mode adds two independent [memory protections](../../src/linux/kernel.rs). [Memory-deny-write-execute (MDWE)](https://man7.org/linux/man-pages/man2/PR_SET_MDWE.2const.html) prevents data pages from gaining execute permission. [Memory sealing](https://docs.kernel.org/userspace-api/mseal.html) protects selected read-only and executable regions of Rustik itself against changes.

**What about passwords?** Rustik disables process dumps and wipes retained passwords on normal cleanup. It prefers [secret memory](../../src/linux/secret.rs) (`memfd_secret`) and falls back to locked pages excluded from dumps. This protects retained passwords. Temporary copies, environment variables, and private keys can have different protections.

## Strict and Compatibility modes

Run `./rustik` as your regular user. Look for the sandbox mode and Landlock feature level (ABI) in the startup messages. For example, `Linux sandbox · strict · Landlock ABI 7 · seccomp` means the client installed both filters. ABI 7 supports TCP port rules but lacks Landlock's UDP port filtering.

**Keep Strict mode for normal use.** It requires Linux 6.12 or later with `procfs` on x86-64 or ARM64. Rustik checks the running kernel's features because the version alone can't confirm support.

**What changes in Compatibility mode?** On a system without Landlock, seccomp still blocks shell launches, but the file check that protects Sam's SSH key is gone.

| If this is missing | Strict (default) | Compatibility |
| --- | --- | --- |
| Landlock ABI 6 or later | Stops | Warns and uses available rules. ABI 0 means no Landlock protection |
| MDWE or executable seals | Stops | Warns and continues with the remaining protections |
| Protected storage for a configured password | Stops | Warns and can use unlocked memory |
| A working seccomp filter across all threads | Stops | Stops |

Both modes require the client to [drop capabilities](../../src/linux/capabilities.rs), set `no_new_privs` to prevent privilege gains on program execution, and disable dumps. **If Rustik detects Landlock but can't apply its rules, startup stops in either mode.** The ident helper always requires ABI 6 or later, MDWE, and executable seals.

<details>
<summary>Check which protections your Landlock ABI supports</summary>

The [shared policy](../../src/linux/landlock_policy.rs) uses the rights Rustik understands. Each row adds to the earlier ones. A newer kernel can support rights Rustik hasn't requested.

| ABI | What changes for Rustik |
| --- | --- |
| 1–3 | Restrict file opens, execution, listing, creation, and removal. Cross-directory moves and links stay blocked. ABI 3 adds truncation checks on new opens. |
| 4–5 | Restrict TCP bind and destination ports, then device commands on newly opened devices. |
| 6 | Block signals to unrelated processes, such as a request to stop Sam's editor. Restrict connections to abstract Unix sockets outside the sandbox. |
| 8 | Apply Landlock across existing threads. On earlier ABIs, Rustik checks `/proc/self/task` and stops if a provider has already started another thread. |
| 9 | Restrict connections to Unix sockets named by filesystem paths. |
| 10 | Restrict UDP source and destination ports. |
| 12 | Add a separate layer that restricts capability use and entry into new namespaces. Only the helper can retain a necessary low-port binding privilege. |

Rustik uses `procfs` to identify memory regions to seal. Watch for startup warnings about unavailable checks. For example, a warning about UDP port filtering doesn't mean the TCP rules failed.

</details>

[Linux installation](../../packaging/linux/README.md) · [Deployment policy](../../packaging/linux/README.md#policy) · [Sandbox tests](../../tests/README.md#security-checks) · [Security model](README.md)
