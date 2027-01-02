//! First launch runs before client Landlock, seccomp, terminal raw mode or networking. AppArmor may already apply.
#[cfg(all(windows, feature = "msix"))]
use super::package_registry;
#[cfg(all(windows, not(feature = "msix")))]
use super::registry;
use super::{Config, Editor, Values, load_file};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
};
use tokio_rustls::rustls::pki_types::ServerName;

#[cfg(all(windows, feature = "msix"))]
const LABEL: &str = package_registry::LABEL;
#[cfg(all(windows, not(feature = "msix")))]
const LABEL: &str = r"HKCU\Software\rustik";
#[cfg(target_os = "linux")]
const LABEL: &str = "your private config.json";

#[cfg(target_os = "linux")]
pub(super) fn linux_profile(file: &Path) -> Result<(Config, Editor)> {
    match file.symlink_metadata() {
        Ok(_) => return load_file(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Checking {}", file.display())),
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "First launch requires an interactive UTF-8 terminal to create {}",
        file.display()
    );
    let values = prompt(&mut io::stdin().lock(), &mut io::stdout().lock())?;
    let profile = save_linux(file, &values)?;
    println!(
        "Saved and verified {}",
        crate::style::clean(&file.display().to_string())
    );
    Ok(profile)
}

#[cfg(target_os = "linux")]
fn save_linux(file: &Path, values: &Values) -> Result<(Config, Editor)> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let dir = file.parent().context("Missing profile directory")?;
    let data = serde_json::to_vec_pretty(values)?;
    super::json(&data, dir)?.validate_registration()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == crate::linux::user_id() && meta.mode() & 0o022 == 0,
        "Expected a user-owned configuration directory without group or other write access"
    );
    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(file)
        .with_context(|| format!("Creating {}", file.display()))?;
    output.write_all(&data)?;
    output.sync_all()?;
    drop(output);
    load_file(file)
}

#[cfg(windows)]
pub(super) fn load_or_prompt(base: &Path, file: &Path) -> Result<(Config, Editor)> {
    if file
        .try_exists()
        .with_context(|| format!("Checking {}", file.display()))?
    {
        return load_file(file);
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "First launch requires an interactive UTF-8 terminal to set up {LABEL}"
    );
    configure(
        #[cfg(feature = "msix")]
        package_registry::initialize,
        #[cfg(not(feature = "msix"))]
        registry::PATH,
        base,
        file,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

#[cfg(windows)]
pub(super) fn configure(
    #[cfg(feature = "msix")] initialize: impl FnOnce(&Values) -> Result<()>,
    #[cfg(not(feature = "msix"))] path: &str,
    base: &Path,
    file: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(Config, Editor)> {
    let values = prompt(input, output)?;
    #[cfg(feature = "msix")]
    let editor = Editor::package_registry(base, values.clone());
    #[cfg(not(feature = "msix"))]
    let editor = Editor::registry(path, base, values.clone());
    let config = editor.validate()?;
    config.validate_registration()?;
    #[cfg(feature = "msix")]
    let saved = initialize(&values);
    #[cfg(not(feature = "msix"))]
    let saved = registry::initialize(path, &values);
    match saved {
        Ok(()) => {
            writeln!(output, "Saved and verified {LABEL}")?;
            Ok((config, editor))
        }
        Err(error) => {
            // Do not mask a competing profile, invalid data, or partial write.
            #[cfg(feature = "msix")]
            let allow_file = package_registry::unconfigured()?;
            #[cfg(not(feature = "msix"))]
            let allow_file = error.downcast_ref::<io::Error>().is_some_and(|e| {
                e.kind() == io::ErrorKind::PermissionDenied
                    || e.raw_os_error()
                        == Some(windows_sys::Win32::Foundation::ERROR_RM_NOT_ACTIVE as i32)
            }) && registry::unconfigured(path)?;
            if !allow_file {
                return Err(error).with_context(|| format!("Setting up {LABEL}"));
            }
            writeln!(output, "Windows could not save {LABEL}.")?;
            writeln!(output, "{error:#}")?;
            let question = format!("Save a UTF-8 profile in {} instead? (y/N)", file.display());
            let answer = ask(input, output, &question, "N")?;
            ensure!(
                answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
                "Setup cancelled"
            );
            fs::create_dir_all(file.parent().context("Missing profile directory")?)?;
            let data = serde_json::to_vec_pretty(&values)?;
            let mut out = fs::File::create_new(file)
                .with_context(|| format!("Creating {}", file.display()))?;
            out.write_all(&data)?;
            out.sync_all()?;
            drop(out);
            load_file(file)
        }
    }
}

fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
    default: &str,
) -> Result<String> {
    write!(output, "{label} [{default}]  ")?;
    output.flush()?;
    let mut line = String::new();
    input.take(1025).read_line(&mut line)?;
    ensure!(line.len() <= 1024, "Input exceeds 1024 bytes");
    ensure!(line.ends_with('\n'), "Setup cancelled");
    let value = line.trim();
    ensure!(!value.eq_ignore_ascii_case("/quit"), "Setup cancelled");
    Ok(if value.is_empty() { default } else { value }.into())
}

fn network(input: &mut impl BufRead, output: &mut impl Write) -> Result<(String, u16)> {
    let choices = crate::servers::Directory::setup_networks()?;
    let (name, server) = &choices[0];
    writeln!(output, "\nChoose a network · TLS")?;
    writeln!(
        output,
        " 1  {name} (recommended)  {}:{}",
        server.host, server.port
    )?;
    for (i, (name, _)) in choices.iter().enumerate().skip(1) {
        write!(output, "{:>2}  {name:<19}", i + 1)?;
        if i % 3 == 0 || i + 1 == choices.len() {
            writeln!(output)?;
        }
    }
    writeln!(output, " 0  Custom TLS server")?;
    loop {
        let choice = ask(input, output, "Network number or name", "1")?;
        if choice == "0" || choice.eq_ignore_ascii_case("custom") {
            break;
        }
        let number = choice.parse::<usize>().ok();
        if let Some((_, (_, endpoint))) = choices.iter().enumerate().find(|(i, (name, _))| {
            number == Some(i + 1)
                || name.eq_ignore_ascii_case(&choice)
                || (*i == 0 && choice.eq_ignore_ascii_case("libera"))
        }) {
            return Ok((endpoint.host.clone(), endpoint.port));
        }
        writeln!(
            output,
            "Choose a listed network or enter 0 for a custom server."
        )?;
    }
    let host = loop {
        let value = ask(input, output, "Server", "irc.libera.chat")?;
        if ServerName::try_from(value.as_str()).is_ok() {
            break value;
        }
        writeln!(output, "Enter a hostname or IP address without a port.")?;
    };
    let port = loop {
        let value = ask(input, output, "TLS port", "6697")?;
        if let Ok(n @ 1..) = value.parse::<u16>() {
            break n;
        }
        writeln!(output, "Enter a port from 1 to 65535.")?;
    };
    Ok((host, port))
}

fn prompt(input: &mut impl BufRead, output: &mut impl Write) -> Result<Values> {
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("Cannot generate guest nickname"))?;
    let id = u32::from_be_bytes(bytes);
    let guest = format!("Rustik{id:08x}");
    writeln!(
        output,
        "Welcome to Rustik. Press Enter to accept a suggestion or /quit to cancel."
    )?;
    writeln!(
        output,
        "Rustik will save your settings in {LABEL}. Use /connect for TLS or /networks for autoconnect."
    )?;
    writeln!(
        output,
        "\nIRC identity · Other users may see these details. You can use aliases."
    )?;
    let nick = loop {
        let value = ask(input, output, "Nickname", &guest)?;
        if crate::login::validate_nick(&value).is_ok() {
            break value;
        }
        writeln!(output, "Enter a valid IRC nickname.")?;
    };
    let mut backup = format!("{nick}_");
    if crate::login::validate_nick(&backup).is_err() {
        backup = guest;
    }
    let alt = loop {
        let value = ask(
            input,
            output,
            "Alternate nickname if yours is taken",
            &backup,
        )?;
        if crate::login::validate_nick(&value).is_ok()
            && !crate::features::Features::default().same(&nick, &value)
        {
            break value;
        }
        writeln!(
            output,
            "Enter a valid nickname different from your first choice."
        )?;
    };
    let user = loop {
        let value = ask(input, output, "IRC username", "rustik")?;
        if crate::login::validate_user(&value).is_ok() {
            break value;
        }
        writeln!(output, "Enter a short username without spaces or @.")?;
    };
    let real_name = loop {
        let value = ask(input, output, "Real name (an alias is fine)", "rustik")?;
        if !value.contains(char::is_control)
            && crate::wire::validate(&format!("USER {user} 0 * :{value}")).is_ok()
        {
            break value;
        }
        writeln!(output, "Enter a shorter name without control characters.")?;
    };
    writeln!(
        output,
        "\nEmail stays in your local profile. IRC does not require it."
    )?;
    writeln!(
        output,
        "For privacy, keep the generated address or enter one of your own."
    )?;
    let email = loop {
        let value = ask(
            input,
            output,
            "Email",
            &format!("guest{id:08x}@example.invalid"),
        )?;
        if super::valid_email(&value) {
            break value;
        }
        writeln!(output, "Enter an address like name@example.invalid.")?;
    };
    let (host, port) = network(input, output)?;
    Ok(Values::from_iter([
        ("Server".into(), host.into()),
        ("Port".into(), port.into()),
        ("Nick".into(), nick.into()),
        ("AltNick".into(), alt.into()),
        ("User".into(), user.into()),
        ("RealName".into(), real_name.into()),
        ("Email".into(), email.into()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_for_tls_without_credentials() -> Result<()> {
        let mut output = Vec::new();
        let values = prompt(&mut "\r\n".repeat(6).as_bytes(), &mut output)?;
        let output = String::from_utf8(output)?;
        assert_eq!(
            output.contains(r"HKCU\Software\rustik"),
            cfg!(all(windows, not(feature = "msix")))
        );
        assert_eq!(
            output.contains("AppContainer registry"),
            cfg!(all(windows, feature = "msix"))
        );
        let config = super::super::json(&serde_json::to_vec(&values)?, Path::new(""))?;
        config.validate_registration()?;
        assert_eq!(config.server, "irc.libera.chat");
        assert_eq!(config.port, 6697);
        assert!(config.nick.starts_with("Rustik") && config.tls);
        assert_eq!(values["AltNick"], format!("{}_", config.nick));
        assert!(output.contains("1  Libera.Chat (recommended)"));
        assert!(output.contains("For privacy"));
        assert!(
            values["Email"]
                .as_str()
                .unwrap()
                .ends_with("@example.invalid")
        );
        let (_, lines) = config.registration()?;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2], "USER rustik 0 * :rustik");
        assert!(!lines.join(" ").contains('@'));
        assert!(matches!(config.auth, crate::config::Authentication::None));
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_first_launch_is_private_and_never_overwrites() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir().join(format!("rustik-setup-{}", std::process::id()));
        fs::create_dir(&root)?;
        let file = root.join("rustik/config.json");
        let values = prompt(&mut "Étoile\n\n\n\n\n\n".as_bytes(), &mut Vec::new())?;
        let (config, _) = save_linux(&file, &values)?;
        assert_eq!(config.nick, "Étoile");
        assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
        assert_eq!(root.join("rustik").metadata()?.mode() & 0o777, 0o700);
        assert!(save_linux(&file, &values).is_err());
        assert_eq!(linux_profile(&file)?.0.nick, "Étoile");
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn retries_invalid_answers_and_accepts_utf8() -> Result<()> {
        let mut answers = concat!(
            "bad nick\nÉtoile\nÉtoile\nBackup\nbad user\nsun\nCafé 東京\n",
            "bad-mail\nfriend@example.invalid\nno-such-network\n0\n",
            "bad host\nirc.example.org\n0\n65536\n7000\n"
        )
        .as_bytes();
        let values = prompt(&mut answers, &mut Vec::new())?;
        assert_eq!(values["Server"], "irc.example.org");
        assert_eq!(values["Port"], 7000);
        assert_eq!(values["Nick"], "Étoile");
        assert_eq!(values["AltNick"], "Backup");
        assert_eq!(values["User"], "sun");
        assert_eq!(values["RealName"], "Café 東京");
        assert_eq!(values["Email"], "friend@example.invalid");
        let config = super::super::json(&serde_json::to_vec(&values)?, Path::new(""))?;
        assert_eq!(
            &*config.registration()?.1,
            &["CAP LS 302", "NICK Étoile", "USER sun 0 * :Café 東京"]
        );
        Ok(())
    }

    #[test]
    fn network_choices_use_the_advertised_tls_endpoint() -> Result<()> {
        let choices = crate::servers::Directory::setup_networks()?;
        assert!(choices.len() > 1);
        for (i, (name, endpoint)) in choices.iter().enumerate() {
            assert!(endpoint.tls);
            for choice in [(i + 1).to_string(), name.to_ascii_uppercase()] {
                let selection = network(&mut format!("{choice}\n").as_bytes(), &mut Vec::new())?;
                assert_eq!(selection, (endpoint.host.clone(), endpoint.port));
            }
        }
        Ok(())
    }

    #[test]
    fn cancellation_and_eof_do_not_produce_a_profile() {
        for step in 0..6 {
            for end in ["", "/quit\n", "partial"] {
                let text = format!("{}{end}", "\n".repeat(step));
                assert!(prompt(&mut text.as_bytes(), &mut Vec::new()).is_err());
            }
        }
    }
}
