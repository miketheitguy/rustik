# Development

[Documentation](../README.md) / Development

Start with the [repository conventions](../../AGENTS.md). Run commands from the repository root. For a local change, [build the client](build.md) and [select tests for the behavior you changed](testing.md).

## Trace client behavior

Use the [architecture guide](architecture.md) to locate the code that owns a piece of state. Each session has its own connection, while the terminal and startup profile are shared.

| Question | Start in the client | Check the boundary |
| --- | --- | --- |
| Why did this network open at startup? | [Startup sequence](architecture.md#startup-sequence) | [Autoconnect](../chat/servers.md#enable-automatic-connections) |
| Why did one address win? | [Connection lifecycle](architecture.md#connection-lifecycle) | [Address racing and fallback](happy-eyeballs.md) |
| Where did a line go? | [Message routing](architecture.md#message-flow) | [Parser recovery](../security/input.md#message-boundaries) |
| Why did login fail after TLS succeeded? | [Registration](../security/transport.md) | [Credential selection](../security/credentials.md#endpoint-selection) |
| Why did a file operation fail? | [Windows](../security/windows.md) or [Linux](../security/linux.md) | [Deployment checks](../security/deployment.md) |

## Test and release Rustik

- [Test procedures](../../tests/README.md) cover local fixtures, installed packages and physical devices.
- [Protocol compatibility](../../COMPATIBILITY.md) describes intended behavior. [Conformance results](../../CONFORMANCE.md) record evidence and gaps.
- [Windows packaging](../../packaging/windows/README.md) and [Linux packaging](../../packaging/linux/README.md) cover installation and platform prerequisites.
- [Binary hardening](../security/builds.md) explains what to inspect before [publishing a release](releases.md).
- [Maintain the diagrams](diagrams.md) when a security decision or walkthrough changes.
