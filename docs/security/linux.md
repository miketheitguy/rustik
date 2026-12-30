# What the Rustik sandbox protects on Linux

Use this guide to check which protections apply to your Linux client and its optional ident worker. If a malicious IRC message gives someone control of Rustik, **they can read your chats, change writable settings, and send data over the network**. In the default **Strict** mode, Linux still blocks the client from opening an unrelated SSH key, launching a shell, or starting a TCP listener.

[AppArmor](#apparmor-on-ubuntu) · [Files](#file-access) · [Seccomp](#what-seccomp-blocks) · [Network](#network-access) · [Chat sessions](#chat-sessions-and-private-input) · [Ident](#why-ident-runs-separately) · [Memory](#memory-and-system-calls) · [Sandbox modes](#strict-and-compatibility-modes)

## When each protection starts

| Stage | What protects you |
| --- | --- |
| Linux starts the installed program | A loaded, enforced [AppArmor profile](#apparmor-on-ubuntu) restricts access from the first instruction. This includes startup code and libraries. |
| Rustik prepares your session | The [client](../../src/main.rs) drops inherited capabilities before reading settings. It prepares certificate providers and starts the optional worker before installing its own file and system call restrictions. |
| Before the first IRC connection | [Landlock](#what-landlock-protects) limits access to files and ports. [Seccomp](#what-seccomp-blocks) limits system calls. The worker installs its own rules before serving requests. Any active AppArmor restrictions still apply. |

Each applicable check must allow the operation. For example, allowing a custom configuration file in AppArmor still leaves your normal file permissions and Rustik's profile checks in place.

## AppArmor on Ubuntu

The Ubuntu `amd64` and `arm64` packages include two profiles and [shared runtime rules](../../packaging/linux/apparmor/rustik-runtime). On an AppArmor-enabled host with the parser and policy ABI 4.0 available, the installer loads the worker profile first, then the client. Both default to **enforce** mode. Switching Rustik to Compatibility mode cannot override AppArmor.

| Installed program | What the profile allows |
| --- | --- |
| [`/usr/bin/rustik`](../../packaging/linux/apparmor/usr.bin.rustik) | Terminal access, DNS and IRC sockets, default settings, themes, the server list, and managed certificates. The only program it can start is the ident worker, under a separate profile. |
| [`/usr/bin/rustik-ident`](../../packaging/linux/apparmor/usr.bin.rustik-ident) | The inherited control stream, socket operations, selected kernel information, and use of an existing low-port capability. It can't open your settings, passwords, keys, or terminal. |

The client must switch to the `rustik-ident` profile when it starts the worker. If an administrator disables only the worker profile, ident can fail to start. Rustik reports the problem and continues with IRC. The package never enables AppArmor system-wide, grants a capability, or opens a firewall port.

### Check enforcement

Install the package and start `/usr/bin/rustik` as your regular user. In another terminal, check the loaded profiles, the labels on running processes, and recent denials.

```sh
sudo aa-status
sudo ps -C rustik,rustik-ident -o pid,comm,label
sudo journalctl -k -b --grep='apparmor="DENIED".*profile="rustik(-ident)?"'
```

Look for `rustik` and `rustik-ident` in the list of enforced profiles. Check for `rustik (enforce)` on the running client. Expect `rustik-ident (enforce)` only when ident is enabled and the worker started. In **complain** mode, AppArmor logs missing permissions and usually allows the operation. A copy launched from a build directory doesn't match the packaged executable path.

Rustik's startup message reports Landlock and seccomp separately. **That message alone doesn't establish AppArmor coverage.** If AppArmor is unavailable or disabled, Rustik still applies its built-in sandbox.

### Installation and upgrades

| Event | What happens to policy |
| --- | --- |
| Install or upgrade | `dpkg` tracks both profiles and the shared rules as configuration files. The installer reloads policy and respects administrator choices in `disable/` and `force-complain/`. If parsing fails, correct the reported error and run `sudo dpkg --configure rustik`. |
| Offline installation | An installation targeting another root with `DPKG_ROOT` leaves the running host's policy alone. Check enforcement on the target after boot. |
| Remove or purge | Removal keeps the configuration. Purge removes packaged policy and its caches, preserving administrator files under `local/`. Loaded profiles can remain until reboot so running sessions retain their restrictions. |

For a custom build, `RUSTIK_APPARMOR=0` omits the policy files and installer scripts from the package. It leaves any previously loaded profiles in place. See [Debian package options](../../packaging/linux/README.md#apparmor).

### Allow a custom file

The client expects `~/.config/rustik/config.json` and `~/.rustik/` by default. Before upgrading, check any custom `RUSTIK_CONFIG`, `XDG_CONFIG_HOME`, password files, certificates, PIN files and PKCS#11 providers. A file can be readable by your account and still be blocked by AppArmor. You may need an administrator to add rules for its exact path.

For example, to edit an existing custom profile and read a private CA file, add the following rules to `/etc/apparmor.d/local/usr.bin.rustik`. Replace the paths with the actual locations. The `owner` qualifier requires files owned by the user running Rustik. The `k` permission allows the editor to lock the profile.

```text
owner @{HOME}/.config/chat/work.json rwk,
owner @{HOME}/.config/chat/network-ca.pem r,
```

Create the `local` directory if needed. Keep overrides under administrator control. For managed enrollment, review the certificate directory rules in the [client profile](../../packaging/linux/apparmor/usr.bin.rustik) and adapt them to the directory beside your profile. For a trusted token provider, grant `mr` only on the exact module and required libraries. A PIN file needs read access only. Never put PINs or passwords in policy files. Keep private paths out of public diagnostics.

Reload the client policy and restart Rustik. The worker has its own optional override at `/etc/apparmor.d/local/usr.bin.rustik-ident`. Keep credentials out of that profile.

```sh
sudo apparmor_parser -r -T -W /etc/apparmor.d/usr.bin.rustik
```

Run `/config` to confirm the selected profile. Retry the operation and check the kernel log for the exact path and profile. A denial from `rustik-ident` needs separate investigation. See [Ubuntu's AppArmor guide](https://ubuntu.com/server/docs/how-to/security/apparmor/).

## What Landlock protects

Sam can read both `~/.rustik/servers.json` and `~/.ssh/id_ed25519`. Rustik runs as Sam and uses the same Linux operation to open either file. **Why does only the first read work?**

![Seccomp lets both file opens through. Landlock allows the server list and denies the SSH key. Seccomp stops the shell launch before Landlock sees it.](linux-access-checks.drawio.png)

*The two reads use the same system call. The file they target changes the result.*

A system call is a request to the Linux kernel. [Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) checks the operation. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) checks which resources Rustik can use.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Landlock file reads | Opening unrelated files such as `~/.ssh/id_ed25519`. | Rustik can load your server list without getting the key you use to sign in to other computers. |
| Landlock file changes | Replacing files outside the allowed folders, such as `~/.bashrc`. | Someone who takes over chat can't add a command there to run the next time you open a shell. |
| Seccomp system call filter | Starting another program with `execve`. | Even if Rustik can read a file, it can't launch a shell to run it. |

For operations covered by Landlock, Linux requires both your usual permissions and a matching sandbox rule. The examples assume **Strict** mode, default folders, and no extra files passed to Rustik at launch. The optional [ident helper](#why-ident-runs-separately) has its own rules.

## File access

**How can `/set` save a profile if Rustik can't write to the folder?** Before it installs Landlock, Rustik opens your selected profile and keeps a reference to that file. Linux calls this reference a *file descriptor*. The editor can keep using it after the sandbox takes effect.

![Rustik keeps config.json open across sandbox setup. It can save a setting through that open file but cannot create notes.txt beside it.](linux-profile.drawio.png)

*Keeping the profile open doesn't give Rustik permission to create a neighboring file.*

Run `/config` to see [which profile Rustik loaded](../configuration.md#profile-lookup). The [settings editor](../../src/config/editor.rs) checks the file again before saving.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Keeping the profile open | Granting write access to every file beside the profile. | You can save a nickname without letting Rustik create `notes.txt` in the same folder. |
| File identity and link checks | Saving to a replacement file or one shared under several names. | Rustik stops the save if another file took the profile's place or someone added a link to it. |
| Check for competing edits | Overwriting a change another editor made since startup. | Rustik asks you to restart so you can review the newer settings. |

A read-only profile works for startup. Saving requires a writable regular file with one link. Rustik locks the open file, checks its identity and saved values, and writes in place. If a write or flush fails, Rustik tries to restore the old contents. A crash can still leave a partial file.

For the server list, Rustik locks `servers.json.lock`, checks the old list, and replaces `servers.json` with a completed temporary file. Keep the empty lock file in place. If another instance is saving, retry when it finishes. If your profile has changed, restart before editing. External editors can ignore these locks.

**Keep unrelated secrets out of `~/.rustik`.** Landlock covers the whole tree. The default AppArmor profile narrows access to the server list, its lock and temporary files, theme files, and encrypted YubiKey records. A secret copied to an allowed filename can still be readable.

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

Landlock permits reading, writing, creating, and removing regular files under `~/.rustik`. AppArmor can narrow these permissions further. Listing a directory is a separate permission. Knowing a filename can be enough to open it. Landlock doesn't hide all file metadata or close files you pass to Rustik.

The [client rules](../../src/linux.rs) also allow selected network settings such as `/etc/resolv.conf`, local time data in `/etc/localtime`, and the system random devices. These grants don't cover all of `/etc` or `/dev`.

</details>

<details>
<summary>Check access to certificates, signing keys, and USB devices</summary>

Rustik prepares selected keys and devices before it applies Landlock and seccomp. An enforced AppArmor profile already covers those operations.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Private certificate folder | Reading or deleting every existing key just to create a certificate. | `/cert create` can create folders and write files without general permission to read, list, delete, or truncate them. Keep this folder separate from `~/.rustik`. |
| Individual file permissions | Giving Rustik access to a whole folder of keys or trusted certificates. | Rustik can read checked managed keys for export, selected PEM files for login, and a custom `CaFile`. |
| Dedicated PKCS#11 store | Letting a token provider browse unrelated files when it reopens its data. | `RUSTIK_PKCS11_STORE` grants read and listing access to one private directory. |
| USB devices selected at startup | Opening arbitrary USB devices after sandbox setup. | You can sign in with a connected [YubiKey](../yubikey.md) without granting general device access. |

**Managed certificates.** Rustik locks `certificates/.enroll.lock` during creation and recovery. It writes a pending marker before the certificate and key, then marks the pair complete. After an interruption, startup preserves a marked, unfinished directory as `.incomplete-` followed by its label and a random suffix. Protect that directory. It may contain an [unencrypted private key](../certificates.md#linux-pem-files). Leave unmarked directories in place until you inspect them.

**PKCS#11.** Use only [trusted modules](../../packaging/linux/README.md#certificate-access). The module runs inside the client. Certificates on the same token share an authenticated session, and Rustik selects each signing key separately. If your provider needs additional files, review the [client override](#allow-a-custom-file).

**Enrollment and export.** Certificate creation and [export encryption](credentials.md#export-protection) run in the background while IRC keepalives continue. Wait for setup to finish in every session before quitting. Rustik checks for pending work even if you send a raw `QUIT`.

**USB authentication.** The client profile allows reads of Yubico USB device metadata and report descriptors. Rustik checks the vendor and FIDO usage before opening a `/dev/hidraw` device. The device filename alone can't identify a YubiKey, and normal device permissions still apply. The worker has no USB grant. Restart after changing devices or replacing a key file. A Landlock permission can stay with the original file.

</details>

## What seccomp blocks

**Can Rustik set the terminal size with `ioctl`?** Rustik needs to know the window size to lay out the chat. Linux uses that one system call to [read or set the window size](https://man7.org/linux/man-pages/man2/TIOCSWINSZ.2const.html). The request number tells the kernel which action to take.

![Seccomp allows TIOCGWINSZ to read the terminal size and rejects TIOCSWINSZ to change it.](linux-terminal.drawio.png)

*Rustik can ask how many rows fit. Its filter blocks the request to set that number.*

The [seccomp filter](../../src/linux/filter.rs) checks the call number and selected arguments. It can see the memory address of a filename, but it can't read the name stored there. That's why Rustik also needs Landlock.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Terminal command limits | Changing the window size through `ioctl`. | Even on an open terminal, permission to read the size doesn't let Rustik set it. |
| Process tracing block | Attaching to another program with `ptrace`. | A compromised client can't use debugger access to read or change another app's memory. |
| Thread creation limits | Using `clone` to start a separate process with different isolation settings. | Rustik can start background work while keeping it inside the sandbox. |
| Filters on every thread | A background task running without the main thread's restrictions. | The same rules apply while Rustik looks up a server or signs you in. |

<details>
<summary>Compare system calls in the client and helper</summary>

Both processes apply their filters to all threads. When a call or its arguments fall outside the allowed set, the filter returns `ENOSYS` without running the call. Passing this check still leaves other kernel checks in place.

| Request | Client | Ident helper |
| --- | --- | --- |
| Open a file with `openat` | Landlock checks the file | Landlock checks the file |
| Create an IPv4 or IPv6 socket | TCP stream or UDP datagram | Same |
| Create a Unix socket or socket pair | Seccomp permits streams and datagrams. The packaged AppArmor profile permits only streams. | No. Uses an inherited control stream |
| Bind, listen, or accept TCP | No | Yes, subject to the port rules |
| Use `ioctl` | Selected terminal and descriptor controls | Only `FIONBIO` for nonblocking I/O |
| Lock a file with `flock` | Request a nonblocking exclusive lock or release it | No |
| Start a thread | Restricted `clone` flags | No |
| Start another program or trace a process | No | No |
| Request executable memory with `mmap` or `mprotect` | No | No |

The client can read and write `/dev/tty`. Landlock also checks device controls on newly opened devices from [ABI 5](#strict-and-compatibility-modes). The client allows `wait4` only for its known helper and limits each `mlock` request to 16 KiB.

</details>

## Network access

**Does allowing port 6697 limit Rustik to your IRC server?** No. Landlock checks the TCP destination port. Suppose Sam's startup list includes 6697 and leaves out 7001.

![Two different hosts pass the port check on TCP 6697. A connection to the first host on TCP 7001 fails the check.](linux-tcp-ports.drawio.png)

*Linux lets Rustik try either host on port 6697. The server can still refuse the connection.*

These rules limit where the client can send data. The [Landlock feature level](#strict-and-compatibility-modes), called the ABI, determines which rules Linux can enforce.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Fixed TCP port list | Connecting to services on unlisted ports. | Editing the server list can't give a running client access to a new port. |
| UDP port rules (ABI 10+) | Sending packets to arbitrary UDP ports. | Rustik can look up server names on port 53 while other UDP destinations stay blocked. |
| [TLS server checks](transport.md) | An impostor answering on an allowed port during a TLS connection. | Rustik checks the server's identity before sending login details. |

A compromised client can still send data to another host on an allowed port. Before ABI 10, Landlock leaves UDP ports unrestricted.

**Need another IRC port?** [Add it to `LinuxSandbox.ExtraPorts`](../configuration.md#linux-sandbox-settings) and restart. You can keep Strict mode.

<details>
<summary>See how Rustik builds the port list and looks up names</summary>

- **IRC over TCP.** The client includes 6667, 6697, your profile port, certificate assignment ports, server directory ports, and up to 128 extra ports. The combined limit is 512 distinct IRC ports. [Rustik checks the list](../../src/session.rs) before dialing. Landlock enforces TCP port rules from ABI 4.
- **DNS.** The client also permits TCP 53 for name lookups. From ABI 10, Landlock limits UDP to a system-chosen local port and destination port 53. Earlier ABIs don't filter UDP ports through Landlock.
- **Local resolvers.** From ABI 9, Rustik allows connections to `/run/systemd/resolve/io.systemd.Resolve` and `/run/nscd/socket` when present. A resolver that uses a different socket path can fail.

</details>

## Chat sessions and private input

Rustik also checks what each session can send and retain. These checks apply even when AppArmor is disabled.

| Situation | What Rustik does |
| --- | --- |
| You change the saved server or port | The [settings editor](../configuration.md#edit-settings-in-rustik) requires you to remove SASL, the server password setting, and custom CA first. This includes `/unset Port` if the effective port changes. Use `/cert assignments` to review identities bound to other TLS destinations. |
| You switch servers | A live session stays open. Reusing an offline session for another host, port, or transport clears its buffers, aliases, and ignores. Reconnecting preserves drafts and rejoin requests. Keyed channels may need a manual join. |
| You enter a channel key | Rustik masks keyed `JOIN` and `MODE` input, rejects it in aliases, and hides live key changes in scrollback. [Recall history](../commands.md#recall-a-line) holds up to 100 lines or 32 KiB per conversation. Ordinary chat can still expose secrets. |
| A server stops reading | Each session queues up to 1,024 batches and 1 MiB total. A batch has a 10-second deadline. Rustik remembers how many bytes it sent and services other sessions. On exit, Rustik allows up to two seconds to finish sending across all sessions. |
| You send a long message | Rustik checks the entire batch before showing a local echo. A local echo means Rustik accepted the message for sending. Delivery can still fail. |
| A reply arrives late | A tracked query follows its original conversation. If you closed it, the reply goes to the server buffer. A new conversation with the same name doesn't inherit the request. |
| The server sends too much state | Rustik limits each session to 256 buffers. Use `/close` to make room. Refresh an incomplete nickname list with `/names` and check server replies if cached ban or exception lists may be stale. |

Rustik supports up to 16 sessions. A different destination doesn't inherit the startup password, SASL login, custom CA, or autojoin list. To share a YubiKey identity with another TLS destination through `/connectcert`, type the command directly. Rustik refuses to run it through an alias. Press **F2** to check the active login.

See [input limits](input.md#resource-limits), [session behavior](../servers.md#connect-or-switch), and [credential selection](credentials.md#endpoint-selection).

## Why ident runs separately

**How can a server connect back if Rustik can't listen?** [Ident](../identd.md) is off by default. If you enable it, Rustik starts a separate program called `rustik-ident` before the client installs its filters. The helper gets its own sandbox.

![Rustik starts the IRC connection to TCP 6697. A private link carries the alias, addresses, and ports to rustik-ident. The server connects back to the helper on TCP 113.](linux-ident.drawio.png)

*The IRC client starts the chat connection. Only the helper accepts the ident connection.*

The client sends connection details and your chosen alias over a [private stream](../../src/ident/protocol.rs). The ident reply carries the alias in cleartext, outside IRC's TLS connection.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Separate ident helper | A bug in the listener exposing your profile or signing keys. | The helper gets the details it needs and can't open those files. |
| No listening calls in the client | Turning the chat client into a TCP server. | Enabling ident leaves the client's own restrictions in place. |
| One listening port for the helper | Opening additional TCP services on other ports. | Only the configured ident port is available to the helper. |
| [Registration checks](ident.md#minimize-listener-exposure) | Disclosing your alias to an unrelated computer. | The helper checks the peer and ports and closes the listener after the last registration. |
| [Router checks](ident.md#router-trust) in Auto mode | Sending setup requests to an unrelated device on an allowed port. | The helper checks the gateway address before asking for a temporary mapping. |

**Never run Rustik as root or give the client `CAP_NET_BIND_SERVICE`.** If Linux requires that privilege for TCP 113, only the [installed helper](../../packaging/linux/README.md#ident) may retain it. If the helper can't start, Rustik reports the problem and you can still use IRC.

If the router fails to renew an Auto mapping, the [worker](../../src/ident/worker.rs) switches the affected listener to Direct mode. It discards the old translated port and checks the actual IRC source port. A late failure for a previous listener can't change its replacement. Router cleanup is best effort, so a mapping may remain until its lease expires.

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

A [hardened release](builds.md#linux) combines compiler checks with [Linux memory protections](../../src/linux/kernel.rs). These examples assume Strict mode.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Seccomp memory rules | Requests to allocate executable memory or add execute permission. | A message can sit in memory for display without becoming runnable code. |
| [Memory-deny-write-execute (MDWE)](https://man7.org/linux/man-pages/man2/PR_SET_MDWE.2const.html) | Making a data page executable or creating a page that allows both writing and execution. | Even if the filter misses a request, Linux still checks the memory permissions. |
| [Memory sealing](https://docs.kernel.org/userspace-api/mseal.html) (`mseal`) | Removing or changing the permissions of protected parts of the running program. | It's harder to replace Rustik's own code in memory. |
| [Rust safety checks](builds.md#what-the-release-build-adds) | Some unsafe operations using invalid memory addresses. | A failed check stops the program before it uses the bad address. |
| Native C initialization | Accidentally reading data left on the stack by a previous function. | GCC initializes eligible variables to zero. |
| [Control-flow integrity](builds.md#linux) | A corrupted function pointer calling a function with an incompatible type. | Rust checks covered indirect calls before handing over control. Native libraries have separate coverage. |
| ARM64 return signing | Tampering with the address where a function should return. | On supported processors, even functions that call no others can check their return address. |
| Disabled crash dumps | Saving a copy of the process's memory after a crash. | Chats and credentials are less likely to end up in a crash file. |
| [Protected password storage](../../src/linux/secret.rs) | Linux writing a retained password to disk when it needs more memory. | Secret memory or [locked pages](https://man7.org/linux/man-pages/man2/mlock.2.html) keep that copy in RAM. |
| Password cleanup | Leaving a password in memory after Rustik releases it. | Rustik wipes its retained copy during normal cleanup. |

Rustik prefers `memfd_secret` and falls back to locked pages excluded from dumps. Temporary copies, environment variables, and private keys can have different protections.

The [release checks](builds.md#linux) require position-independent executables, read-only relocation data, and a non-executable stack for both programs. They reject segments that are both writable and executable and check for known build paths. Linker warnings stop the build. ARM64 builds request branch target identification and return signing. Guarded Control Stack support depends on the toolchain, linked objects, and hardware.

## Strict and Compatibility modes

Run `/usr/bin/rustik` as your regular user for the installed package. Look for the sandbox mode and Landlock feature level (ABI) in the startup messages. For example, `Linux sandbox · strict · Landlock ABI 7 · seccomp` means the client installed both filters. ABI 7 supports TCP port rules but lacks Landlock's UDP port filtering.

**Keep Strict mode for normal use.** It requires Linux 6.12 or later with `procfs` on x86-64 or ARM64. Rustik checks the running kernel's features because the version alone can't confirm support.

**What changes in Compatibility mode?** Without Landlock, seccomp still blocks shell launches. An enforced AppArmor profile can still block access to Sam's SSH key. Without either file policy, Rustik retains the file access of the account that started it.

| If this is missing | Strict (default) | Compatibility |
| --- | --- | --- |
| Landlock ABI 6 or later | Stops | Warns and uses available rules. ABI 0 means no Landlock protection |
| MDWE or executable seals | Stops | Warns and continues with the remaining protections |
| Protected storage for a configured password | Stops | Warns and can use unlocked memory |
| A working seccomp filter across all threads | Stops | Stops |

Both modes require the client to give up special privileges, disable crash dumps, and filter system calls across all threads.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| [Dropping capabilities](../../src/linux/capabilities.rs) | Keeping special Linux permissions inherited at launch. | The client can chat without keeping the special permission some systems require to listen on port 113. |
| [No new privileges](https://docs.kernel.org/userspace-api/no_new_privs.html) (`no_new_privs`) | Gaining extra permissions by running a privileged program. | Linux blocks that way of gaining privileges even before seccomp blocks program launches. |
| Landlock setup checks | Continuing after Linux detects Landlock but fails to apply Rustik's rules. | Startup stops in either mode so you don't connect with a partially installed policy. |

The ident helper always requires ABI 6 or later, MDWE, and executable seals.

<details>
<summary>Check which protections your Landlock ABI supports</summary>

The [shared policy](../../src/linux/landlock_policy.rs) uses the rights Rustik understands. Each row adds to the earlier ones. A newer kernel can support rights Rustik hasn't requested.

| Landlock protection | What it guards against | Why it helps |
| --- | --- | --- |
| File rules (ABI 1–3) | Unapproved reads, writes, program launches, folder listings, file creation, and deletion. | Rustik can't move files between folders or link them across folders. ABI 3 also blocks emptying a file when opening it. |
| TCP ports (ABI 4) | Connecting or listening on unapproved ports. | Rustik can reach IRC servers while unrelated services on other ports stay out of reach. |
| Device controls (ABI 5) | Sending commands to newly opened devices without permission. | Reading random bytes from a device doesn't grant control over it. |
| Signals (ABI 6) | Sending commands to stop unrelated programs. | Your editor can keep running even if someone takes over Rustik. |
| Local sockets (ABI 6) | Contacting other apps through private connections named outside the filesystem. | Rustik can't use those connections to control an unrelated app. |
| All threads (ABI 8) | Leaving a background thread outside the sandbox. | A thread started by a key provider gets the same restrictions. Earlier versions require a single thread when the rules take effect. |
| Socket paths (ABI 9) | Connecting to other programs through files such as local control sockets. | Rustik can use approved name lookup services without access to every local service. |
| UDP ports (ABI 10) | Sending packets to unapproved ports or choosing a fixed source port. | The client can look up names. Only the helper in Auto mode gets extra ports for router setup. |
| Capabilities and namespaces (ABI 12) | Using special permissions or switching to a different view of system resources. | Linux checks these powers again. Only the helper can retain permission to bind a privileged port when needed. |

Before ABI 8, Rustik checks `/proc/self/task` and stops if a provider has already started another thread.

Rustik uses `procfs` to identify memory regions to seal. Watch for startup warnings about unavailable checks. For example, a warning about UDP port filtering doesn't mean the TCP rules failed.

</details>

## How the package is tested

The [installed package tests](../../tests/README.md#installed-apparmor-profiles) run on native Ubuntu amd64 and arm64 runners. They check actual process labels in complain and enforce modes, then test file and shell access separately from Landlock and seccomp. They also exercise setup, TLS, SoftHSM, IPv4 and IPv6 ident, and IRC sessions. Reinstallation, removal, and purge checks cover administrator overrides.

The tests query the loaded policy for sample device paths and initialize libfido2. A real USB authenticator, hardware token, or router still needs a separate test.

[Linux installation](../../packaging/linux/README.md) · [Deployment policy](../../packaging/linux/README.md#policy) · [Sandbox tests](../../tests/README.md#security-checks) · [Security model](README.md)
