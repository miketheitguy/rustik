# Windows process protections

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Startup policies](#startup-policies)
  - [DLL search rules](#dll-search-rules)
  - [Executable memory](#executable-memory)
  - [Invalid handles](#invalid-handles)
  - [Build safeguards](#build-safeguards)

[Windows isolation](windows.md) limits what the installed package can access. Both builds also ask Windows to restrict how code runs inside the process. These checks have different failure modes.

## Startup policies

Before reading your profile, Rustik [asks Windows to restrict the running process](../../src/windows_security.rs). If a request fails, Rustik continues startup and tries the other protections.

### DLL search rules

Opening a terminal in Downloads doesn't put that folder on Rustik's [library search path](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security). Putting `rustik.exe` itself there does. Keep the desktop executable in a trusted folder.

![Windows prefers the System32 copy of a library and blocks remote and low-integrity copies.](media/windows-library-loading.drawio.png)

Windows loads some libraries before Rustik starts. The desktop release embeds [search flags](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag?view=msvc-170) that exclude folders found only through the working directory or `PATH`. MSIX uses the [package dependency list](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#search-order-for-packaged-apps) to find the Visual C++ runtime.

Once Rustik starts, it asks Windows to prefer `System32`, allow explicitly registered folders, and block libraries from remote shares or files marked Low integrity.

Rustik also asks Windows to [disable legacy DLL extension points](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_extension_point_disable_policy). This reduces opportunities for unrelated programs to inject DLLs through legacy hooks.

### Executable memory

Data Execution Prevention (DEP) blocks instruction fetches from a non-executable page. What if code asks Windows to change the page permissions first?

[Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) stops a process from turning a page of chat text into executable code. Rustik asks Windows to prevent individual threads from opting out and other processes from weakening the rule. Code already running can still read and send messages.

![Windows rejects a request to make the memory containing Hello! executable.](media/windows-code-guard.drawio.png)

### Invalid handles

Windows gives Rustik a handle when it opens a file. If a bug makes Rustik close the same handle twice, [strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage) raise an exception. An unhandled exception ends the process. Once enabled, these checks last until Rustik exits.

![The first close releases the handle for servers.json. The second close raises an exception.](media/windows-handle-lifetime.drawio.png)

### Build safeguards

The [release builds](builds.md#windows-safeguards) use address randomization, non-executable data pages, stack checks, and Control Flow Guard. On supported hardware, x64 can check return addresses against a second copy. ARM64 signs return addresses, including in functions that call no others.

The compiler adds checks for some unsafe Rust operations. Native C code gets stricter stack checks on x64. On ARM64, the compiler clears eligible local variables before use. Linker warnings stop the build. The [binary tests](builds.md#release-build-protections) also look for personal folder names left over from the build.

[Security model](README.md) · [Windows installation](../../packaging/windows/README.md) · [Troubleshooting](../troubleshooting.md)
