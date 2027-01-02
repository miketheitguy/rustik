# From a public channel to your screen

[Security overview](README.md) · [Deployment review](deployment.md) · [Protocol details](input.md)

Imagine someone posts a line that includes instructions to clear your terminal. The server forwards it over an encrypted connection. Should Rustik display it?

![A verified server forwards a line. Rustik checks the complete line, drops malformed data and displays supported text without terminal commands.](message.svg)

## 1. The server delivers a message

TLS protects the connection to the server. Another channel member can supply the text inside that connection. Authenticating the server tells Rustik which server delivered the bytes. It tells you nothing about the sender's intentions.

## 2. Rustik finds the end of the line

A network read might contain half a character or several messages. Rustik collects one line before decoding UTF-8, the encoding that represents characters as bytes. This preserves a character split across reads.

Consider a damaged line containing a zero byte followed by text that looks like a command. Rustik discards the rest of that line too. Otherwise, the tail could become a new command. The next complete line can still get through, including a server's check that the client is alive. See [line recovery and size limits](input.md#incoming-bytes).

## 3. The terminal receives display text

Terminals interpret special character sequences as instructions. That's how a program moves the cursor or clears the screen. Rustik translates supported IRC formatting into its own display styles and strips other control characters. In our example the sender cannot clear your screen through the message. Some visible characters from the sequence may remain.

A message that says “Your account has expired” can still look convincing. Check the account state in **F2** before acting on a request for credentials.

## 4. Suppose a bug bypasses those checks

Now assume the worst for this example. Someone can run code inside Rustik and tries to copy an unrelated file. The outcome depends on what the client already holds and what it must ask the operating system to open.

| Requested data | Why the result differs |
| --- | --- |
| A draft already in memory | The process can read it without opening a file. |
| A browser cookie file on Windows | A stolen cookie could expose an existing web session. With the installed MSIX build, a direct open fails if the package lacks the necessary grant. The desktop build has different permissions. |
| An unrelated SSH private key on Linux | The Strict client's Landlock rules exclude that path. The same process can still read its own server list. |

[Watch the Windows access checks](windows-reads-and-writes.gif) or [compare the Windows incident examples](windows-cases.md#incident-index). The Linux drawing shows two different requests. Landlock checks the file being opened. Seccomp can reject the operation of launching a shell.

![Linux permits the server list, denies an unrelated SSH key and blocks starting a shell.](linux-access-checks.drawio.png)

## Further reading

- [Microsoft's AppContainer access model](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer#appcontainer-overview) explains how user and package permissions interact.
- The Linux kernel guides explain [Landlock resource rules](https://docs.kernel.org/userspace-api/landlock.html) and [seccomp system call filters](https://docs.kernel.org/userspace-api/seccomp_filter.html).
- [Follow a line through Rustik](../architecture.md#where-a-line-goes) connects the example to the implementation.
