//! Linux-only ident worker. No configuration, passwords, IRC parser or terminal.
#[cfg(target_os = "linux")]
#[path = "../linux/filter.rs"]
mod filter;
#[cfg(target_os = "linux")]
#[path = "../linux/ident_caps.rs"]
mod ident_caps;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../linux/kernel.rs"]
mod kernel;
#[cfg(target_os = "linux")]
#[path = "../ident/protocol.rs"]
mod protocol;
#[cfg(target_os = "linux")]
#[path = "../ident/worker.rs"]
mod worker;

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::ensure;
    use protocol::{GatewayPorts, Mode};
    use std::os::{fd::AsFd, unix::net::UnixStream};
    kernel::set(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    kernel::set(libc::PR_SET_DUMPABLE, 0)?;
    kernel::set(libc::PR_SET_MDWE, libc::PR_MDWE_REFUSE_EXEC_GAIN.into())?;
    ensure!(std::env::args_os().len() == 1, "No command-line options");
    let port = std::env::var("RUSTIK_IDENT_PORT")?.parse::<u16>()?;
    ensure!(port == 113 || port >= 1024, "Invalid ident port");
    let allow_bind = ident_caps::restrict(port)?;
    let auto = std::env::var("RUSTIK_IDENT_AUTO").as_deref() == Ok("1");
    ensure!(!auto || port == 113, "Automatic ident requires TCP 113");
    let ports: GatewayPorts = serde_json::from_str(&std::env::var("RUSTIK_IDENT_GATEWAY_PORTS")?)?;
    let stream = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    stream.peer_addr()?;
    stream.set_nonblocking(true)?;
    kernel::seal_executable()?;
    sandbox(port, auto, &ports, allow_bind)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let stream = tokio::net::UnixStream::from_std(stream)?;
            worker::run(stream, if auto { Mode::Auto } else { Mode::Direct }, port).await
        })
}

#[cfg(target_os = "linux")]
fn sandbox(
    port: u16,
    auto: bool,
    ports: &protocol::GatewayPorts,
    allow_bind: bool,
) -> anyhow::Result<()> {
    use anyhow::ensure;
    use landlock::{
        ABI, Access, AccessFs as Fs, AccessNet as Net, CompatLevel, Compatible, NetPort,
        PathBeneath, PathFd, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, Scope,
    };
    // Preserve the raw version because landlock 0.4 caps its enum at ABI 10.
    let version = kernel::landlock_abi()?;
    let abi = ABI::from(version);
    ensure!(abi >= ABI::V6, "Ident needs Landlock ABI 6");
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(Fs::from_all(abi))?
        .handle_access(Net::from_all(abi))?
        .scope(Scope::Signal | Scope::AbstractUnixSocket)?
        .create()?
        .add_rule(NetPort::new(port, Net::BindTcp))?;
    if auto {
        for &gateway_port in ports.as_ref() {
            rules = rules.add_rule(NetPort::new(gateway_port, Net::ConnectTcp))?;
        }
        for path in [
            "/proc/net/route",
            "/proc/net/ipv6_route",
            "/proc/net/if_inet6",
        ] {
            if let Ok(fd) = PathFd::new(path) {
                rules = rules.add_rule(PathBeneath::new(fd, Fs::ReadFile))?;
            }
        }
    }
    if abi >= ABI::V10 {
        rules = rules
            .add_rule(NetPort::new(0, Net::BindUdp))?
            .add_rule(NetPort::new(53, Net::ConnectSendUdp))?;
        if auto {
            for port in [5351, 1900] {
                rules = rules.add_rule(NetPort::new(port, Net::ConnectSendUdp))?;
            }
        }
    }
    if abi >= ABI::V8 {
        rules = rules.all_threads(true)?;
    }
    let state = rules.restrict_self()?;
    ensure!(
        state.ruleset == RulesetStatus::FullyEnforced && state.no_new_privs,
        "Incomplete helper sandbox"
    );
    if version >= 12 {
        kernel::restrict_namespaces_and_capabilities(allow_bind && port == 113)?;
    }
    filter::install(true, None)
}

#[cfg(all(target_os = "linux", test))]
#[test]
#[ignore = "Applies irreversible Landlock and seccomp restrictions in subprocesses"]
fn helper_policy() -> anyhow::Result<()> {
    use std::{
        env, io,
        net::{TcpListener, TcpStream, UdpSocket},
        os::unix::net::UnixStream,
        process::Command,
    };
    let Ok(mode) = env::var("RUSTIK_TEST_IDENT_POLICY") else {
        for mode in ["direct", "auto", "empty"] {
            let status = Command::new(env::current_exe()?)
                .args([
                    "--ignored",
                    "--exact",
                    "helper_policy",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("RUSTIK_TEST_IDENT_POLICY", mode)
                .status()?;
            assert!(status.success(), "{mode} sandbox failed");
        }
        return Ok(());
    };
    let auto = mode != "direct";
    let version = kernel::landlock_abi()?;
    let gateways = [
        TcpListener::bind("127.0.0.1:0")?,
        TcpListener::bind("[::1]:0")?,
    ];
    // IPv4 and IPv6 can independently assign the same ephemeral port.
    let blocked = loop {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        if listener.local_addr()?.port() != gateways[1].local_addr()?.port() {
            break listener;
        }
    };
    let mut ports = Vec::new();
    if mode != "empty" {
        for listener in &gateways {
            ports.push(listener.local_addr()?.port());
        }
    }
    let port = if auto { 113 } else { 9113 };
    kernel::set(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    let bind = ident_caps::restrict(port)?;
    assert!(!bind || auto);
    let ports = protocol::GatewayPorts::try_from(ports).map_err(anyhow::Error::msg)?;
    sandbox(port, auto, &ports, bind)?;
    for listener in &gateways {
        let result = TcpStream::connect(listener.local_addr()?);
        if mode == "auto" {
            result?;
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
    let denied = io::ErrorKind::PermissionDenied;
    assert_eq!(
        TcpStream::connect(blocked.local_addr()?)
            .unwrap_err()
            .kind(),
        denied
    );
    assert_eq!(TcpListener::bind("127.0.0.1:0").unwrap_err().kind(), denied);
    assert_eq!(std::fs::read("/etc/passwd").unwrap_err().kind(), denied);
    assert_eq!(
        UnixStream::pair().unwrap_err().raw_os_error(),
        Some(libc::ENOSYS)
    );
    kernel::check_no_exec_mapping()?;
    let udp = UdpSocket::bind("127.0.0.1:0")?;
    udp.connect("127.0.0.1:53")?;
    if version >= 10 {
        assert_eq!(udp.connect("127.0.0.1:54").unwrap_err().kind(), denied);
        for p in [1900, 5351] {
            let result = udp.connect(("127.0.0.1", p));
            if auto {
                result?;
            } else {
                assert_eq!(result.unwrap_err().kind(), denied);
            }
        }
    }
    println!("Ident policy passed for {mode} on Landlock ABI {version}");
    Ok(())
}
