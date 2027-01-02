use super::*;
use crate::config::test_profile;
use std::{
    env, io,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    process::Command,
};

#[test]
fn native_modules_require_protected_paths() -> Result<()> {
    assert!(trusted_module(Path::new("module.so")).is_err());
    assert!(trusted_module(Path::new("/usr/lib")).is_err());
    let tmp = env::temp_dir().join(format!("rustik-module-{}", std::process::id()));
    fs::File::create_new(&tmp)?;
    let rejected = trusted_module(&tmp).is_err();
    fs::remove_file(tmp)?;
    assert!(rejected);
    assert!(trusted_module(Path::new("/bin/sh"))?.is_file());
    Ok(())
}

#[test]
fn default_irc_ports_are_bounded() {
    let state = State {
        ports: default_irc_ports().collect(),
        ..Default::default()
    };
    assert_eq!(state.ports.len(), 12);
    for port in (6660..=6669).chain([6697, 7000]) {
        assert!(state.check_port(port).is_ok());
    }
    for port in [6659, 6670, 6696, 6698, 6999, 7001] {
        assert!(state.check_port(port).is_err());
    }
}

#[test]
fn validate_policy() {
    assert!(Policy::default().mode == Mode::Strict);
    assert!(serde_json::from_str::<Policy>(r#"{"Mode":"Off"}"#).is_err());
    assert!(serde_json::from_str::<Policy>(r#"{"Ports":[6697]}"#).is_err());
    let policy =
        serde_json::from_str::<Policy>(r#"{"Mode":"Compatibility","ExtraPorts":[7001]}"#).unwrap();
    assert!(policy.mode == Mode::Compatibility);
    assert!(State::new(policy).is_ok());
    let policy: Policy =
        serde_json::from_str(r#"{"IdentGatewayPorts":[5431,2189,5431],"ExtraPorts":[7001]}"#)
            .unwrap();
    let state = State::new(policy).unwrap();
    assert_eq!(state.ident_gateway_ports().as_ref(), &[2189, 5431]);
    assert_eq!(
        serde_json::to_string(state.ident_gateway_ports()).unwrap(),
        "[2189,5431]"
    );
    for ports in [vec![0], vec![65535; 17]] {
        assert!(
            serde_json::from_value::<Policy>(serde_json::json!({"IdentGatewayPorts": ports}))
                .is_err()
        );
    }
    for extra_ports in [vec![0], vec![1; 129]] {
        assert!(
            State::new(Policy {
                extra_ports,
                ..Default::default()
            })
            .is_err()
        );
    }
}

#[test]
fn memory_protection_failures_follow_sandbox_mode() -> Result<()> {
    let mut notices = Vec::new();
    for label in ["MDWE", "mseal"] {
        let unavailable = || Err(anyhow::anyhow!("unsupported"));
        assert!(apply(label, unavailable(), true, &mut notices).is_err());
        assert!(notices.is_empty());
        apply(label, unavailable(), false, &mut notices)?;
        assert_eq!(
            notices.pop(),
            Some(format!("WARNING · {label} unavailable · unsupported"))
        );
    }
    Ok(())
}

#[test]
fn credentials_are_bounded_and_preserve_utf8() {
    assert!(Password::new("", false).is_err());
    assert!(Password::new("x\0y", false).is_err());
    assert!(Password::new(&"x".repeat(16385), false).is_err());
    let secret = Password::new("café 🌍", false).unwrap();
    let next = secret.clone();
    drop(secret);
    assert_eq!(next.as_str(), "café 🌍");
}

#[test]
#[ignore = "Run separately on a Linux host with the strict sandbox prerequisites"]
fn strict_policy() -> Result<()> {
    // Use a fresh process so seccomp TSYNC never affects the parent test runner.
    if env::var_os("RUSTIK_TEST_SANDBOX_CHILD").is_none() {
        let home = env::temp_dir().join(format!("rustik-sandbox-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&home)?;
        fs::write(home.join("password"), "café\r\n")?;
        let mut child = Command::new(env::current_exe()?);
        child
            .args([
                "--ignored",
                "--exact",
                "linux::tests::strict_policy",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HOME", &home)
            .env_remove("RUSTIK_SASL_PASSWORD")
            .env("RUSTIK_SASL_PASSWORD_FILE", home.join("password"));
        let isolated = child.env("RUSTIK_TEST_SANDBOX_CHILD", "landlock").status();
        let status = child.env("RUSTIK_TEST_SANDBOX_CHILD", "strict").status();
        fs::remove_dir_all(home)?;
        assert!(isolated?.success());
        assert!(status?.success());
        return Ok(());
    }
    let mut profile = test_profile(
        r#"{"Nick":"test","Server":"localhost","Sasl":"PLAIN","SaslAccount":"test","LinuxSandbox":{"ExtraPorts":[7001]}}"#,
    );
    let root = crate::config::data_dir()?;
    let outside = root.with_file_name("password");
    let executable = env::current_exe()?;
    let abi = kernel::landlock_abi()?;
    if env::var("RUSTIK_TEST_SANDBOX_CHILD")? == "landlock" {
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("themes"))?;
        let certs = root.with_file_name("certificates");
        fs::DirBuilder::new().mode(0o700).create(&certs)?;
        let allowed = certs.join("selected.pem");
        let other = certs.join("other.pem");
        fs::write(&allowed, "fixture")?;
        fs::write(&other, "unrelated")?;
        profile.linux.cert_dir = Some(certs.clone());
        profile.linux.managed_keys.push(allowed.clone());
        let redirected = certs.join("redirected.pem");
        std::os::unix::fs::symlink(&other, &redirected)?;
        profile.linux.managed_keys.push(redirected);
        assert!(client_policy(&profile, &root, abi).is_err());
        profile.linux.managed_keys.pop();
        profile.server_roots = Some(trust::load()?);
        profile.linux.ports.insert(7001);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        profile.linux.ports.insert(listener.local_addr()?.port());
        client_policy(&profile, &root, abi)?;
        check_trust_snapshot(&profile)?;
        let denied = io::ErrorKind::PermissionDenied;
        assert_eq!(fs::read_dir(&root).unwrap_err().kind(), denied);
        fs::read_dir(root.join("themes")).context("Enumerating themes")?;
        assert_eq!(fs::read_dir(&certs).unwrap_err().kind(), denied);
        let mut data = Vec::new();
        use std::io::Read;
        crate::certificate_file::open(&allowed)?.read_to_end(&mut data)?;
        assert_eq!(data, b"fixture");
        assert_eq!(fs::read(&other).unwrap_err().kind(), denied);
        assert_eq!(fs::remove_file(&other).unwrap_err().kind(), denied);
        let new = certs.join("new");
        fs::create_dir(&new).context("Creating an identity directory")?;
        // Match certificate enrollment. File::create_new also requests read access.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(new.join("key.pem"))
            .context("Creating a write-only private key")?
            .write_all(b"fixture")?;
        assert_eq!(fs::read(new.join("key.pem")).unwrap_err().kind(), denied);
        TcpStream::connect(listener.local_addr()?).context("Connecting to an allowed port")?;
        assert_eq!(
            TcpStream::connect("127.0.0.1:1").unwrap_err().kind(),
            denied
        );
        assert_eq!(TcpListener::bind("127.0.0.1:0").unwrap_err().kind(), denied);
        if abi >= 10 {
            kernel::check_udp_filter()?;
        }
        assert_eq!(
            Command::new(executable)
                .arg("--list")
                .status()
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::read(outside).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // With Landlock alone a harmless scalar prctl is still permitted.
        kernel::set(libc::PR_SET_DUMPABLE, 0)?;
        println!(
            "Client Landlock ABI {abi} · verified file, certificate, execution and network rights"
        );
        return Ok(());
    }
    let (config, notices) = prepare(profile, &root, None)?;
    assert!(notices.contains(&format!(
        "Linux sandbox · strict · Landlock ABI {abi} · seccomp"
    )));
    println!("{notices:?}");
    check_trust_snapshot(&config)?;
    assert_eq!(config.linux.sasl.as_ref().unwrap().as_str(), "café");
    for port in default_irc_ports() {
        config.linux.check_port(port)?;
    }
    config.linux.check_port(7001)?;
    assert!(config.linux.check_port(1).is_err());
    use std::io::Write;
    fs::File::create_new(root.join("data"))?.write_all(b"test")?;
    assert_eq!(fs::read(root.join("data"))?, b"test");
    assert_eq!(
        fs::write(root.join("data"), "overwrite")
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(
        "localhost:6697"
            .to_socket_addrs()?
            .any(|a| a.ip().is_loopback())
    );
    assert_eq!(
        fs::read(&outside).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs::File::create_new(root.with_file_name("outside"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        TcpStream::connect("127.0.0.1:1").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    if abi >= 10 {
        kernel::check_udp_filter()?;
    }
    assert_eq!(
        TcpListener::bind("127.0.0.1:0").unwrap_err().raw_os_error(),
        Some(libc::ENOSYS)
    );
    kernel::check_no_exec_mapping()?;
    assert!(Command::new(executable).arg("--list").status().is_err());
    std::thread::spawn(move || {
        assert_eq!(
            fs::read(outside).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            kernel::set(libc::PR_SET_DUMPABLE, 1)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOSYS)
        );
    })
    .join()
    .unwrap();
    Ok(())
}

fn check_trust_snapshot(profile: &Config) -> Result<()> {
    let roots = profile
        .server_roots
        .as_ref()
        .context("missing system roots")?;
    assert!(!roots.is_empty());
    assert_eq!(
        fs::File::open(trust::BUNDLE).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    println!("System trust available in memory, CA bundle denied after confinement");
    Ok(())
}
