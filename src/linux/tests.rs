use super::*;
use crate::config::test_profile;
use std::{
    env, io,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    process::Command,
};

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
    let profile = test_profile(
        r#"{"Nick":"test","Server":"localhost","Sasl":"PLAIN","SaslAccount":"test","LinuxSandbox":{"ExtraPorts":[7001]}}"#,
    );
    let root = crate::config::data_dir()?;
    let outside = root.with_file_name("password");
    let executable = env::current_exe()?;
    let abi = kernel::landlock_abi()?;
    if env::var("RUSTIK_TEST_SANDBOX_CHILD")? == "landlock" {
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        protect_files(&profile, &root, ABI::from(abi))?;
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
        println!("Landlock alone denied execution and unrelated reads");
        return Ok(());
    }
    let (config, notices) = prepare(profile, &root, None)?;
    println!("{notices:?}");
    assert_eq!(config.linux.sasl.as_ref().unwrap().as_str(), "café");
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
