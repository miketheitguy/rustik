//! One saved startup profile shared by every connection. Never serialize a
//! session target: it can have a different host and stripped credentials.
use super::{Config, JSON_LIMIT, Profile};
use crate::theme::Themes;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) type Values = Map<String, Value>;

enum Source {
    #[cfg(windows)]
    Registry(String),
    #[cfg(all(windows, feature = "msix"))]
    PackageRegistry,
    File {
        path: PathBuf,
        #[cfg(target_os = "linux")]
        handle: std::io::Result<fs::File>,
    },
}

pub struct Editor {
    pub pending_export: Option<crate::cert::Export>,
    certs: crate::cert::Catalog,
    source: Source,
    base: PathBuf,
    values: Values,
}

const FIELDS: &[&str] = &[
    "Nick",
    "AltNick",
    "Email",
    "User",
    "RealName",
    "Theme",
    "Server",
    "Port",
    #[cfg(target_os = "linux")]
    "CaFile",
    "Join",
    "IdentUser",
    "IdentEnabled",
    "IdentGatewayMode",
    "IdentLocalPort",
    "IdentTimeoutSeconds",
    "IdentUsers",
    "ServiceAliases",
    "UseServerPassword",
    "Sasl",
    "SaslAccount",
    "SaslAuthzid",
    "ClientCertThumbprint",
];

fn field(name: &str) -> Result<&'static str> {
    let name = match name.to_ascii_lowercase().as_str() {
        "username" => "User",
        "nickname" => "Nick",
        "thumbprint" => "ClientCertThumbprint",
        #[cfg(windows)]
        "clientcert" | "clientkey" => bail!(
            "File-based client credentials are unsupported on Windows. Use /cert select or /set Thumbprint"
        ),
        #[cfg(windows)]
        "clientcertprovider" | "clientcerturi" | "clientkeyuri" => {
            bail!("PKCS#11 settings are unsupported on Windows. Use /cert list or /set Thumbprint")
        }
        _ => name,
    };
    FIELDS
        .iter()
        .copied()
        .find(|n| n.eq_ignore_ascii_case(name))
        .context("Unknown setting. Use /config for editable names")
}

fn clear_auth(values: &mut Values) {
    for key in [
        "Sasl",
        "SaslAccount",
        "SaslAuthzid",
        "ClientCert",
        "ClientKey",
        "ClientCertThumbprint",
        "ClientCertProvider",
        "ClientCertUri",
        "ClientKeyUri",
    ] {
        values.remove(key);
    }
}

fn change(values: &mut Values, name: &str, input: &str) -> Result<()> {
    let value = match name {
        #[cfg(target_os = "linux")]
        "CaFile" => bail!("Use /unset CaFile to remove custom trust or edit the profile to set it"),
        "Port" | "IdentLocalPort" | "IdentTimeoutSeconds" => Value::from(
            input
                .parse::<u16>()
                .context("Expected an unsigned 16-bit number")?,
        ),
        "IdentEnabled" | "UseServerPassword" => {
            Value::Bool(match input.to_ascii_lowercase().as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("Use on or off"),
            })
        }
        "IdentGatewayMode" => match input.to_ascii_lowercase().as_str() {
            "auto" => "Auto".into(),
            "direct" => "Direct".into(),
            _ => bail!("Use Auto or Direct"),
        },
        "ServiceAliases" => {
            let rules: crate::services::Rules = serde_json::from_str(input).map_err(|_| {
                anyhow::anyhow!("Expected a JSON object of networks or URLs to service mappings")
            })?;
            serde_json::to_value(rules)?
        }
        "IdentUsers" => {
            let aliases: std::collections::BTreeMap<String, String> =
                serde_json::from_str(input)
                    .context("Expected a JSON object of network names or URLs to aliases")?;
            serde_json::to_value(aliases)?
        }
        "Join" => Value::from(input.split(',').map(str::trim).collect::<Vec<_>>()),
        "Server" => {
            tokio_rustls::rustls::pki_types::ServerName::try_from(input)
                .context("Expected a server hostname or IP address")?;
            input.into()
        }
        "Sasl" => {
            let (mode, arg) = input.split_once(' ').unwrap_or((input, ""));
            match mode.to_ascii_uppercase().as_str() {
                "NONE" if arg.is_empty() => clear_auth(values),
                "PLAIN" if !arg.is_empty() && !arg.contains(char::is_whitespace) => {
                    clear_auth(values);
                    values.insert("Sasl".into(), "PLAIN".into());
                    values.insert("SaslAccount".into(), arg.into());
                }
                "EXTERNAL" if !arg.is_empty() => change(values, "ClientCertThumbprint", arg)?,
                _ => bail!(
                    "Use /set Sasl NONE or /set Sasl PLAIN account. Never enter passwords here"
                ),
            }
            return Ok(());
        }
        "ClientCertThumbprint" => {
            let bytes = super::thumbprint(input)?;
            let authzid = values.remove("SaslAuthzid");
            clear_auth(values);
            values.insert("Sasl".into(), "EXTERNAL".into());
            if let Some(id) = authzid {
                values.insert("SaslAuthzid".into(), id);
            }
            Value::String(bytes.iter().map(|b| format!("{b:02X}")).collect())
        }
        _ => input.into(),
    };
    values.insert(name.into(), value);
    Ok(())
}

impl Editor {
    #[cfg(all(windows, feature = "msix"))]
    pub(super) fn package_registry(base: &Path, values: Values) -> Self {
        Self {
            certs: Default::default(),
            pending_export: None,
            source: Source::PackageRegistry,
            base: base.into(),
            values,
        }
    }

    #[cfg(windows)]
    pub(super) fn registry(path: &str, base: &Path, values: Values) -> Self {
        Self {
            certs: Default::default(),
            pending_export: None,
            source: Source::Registry(path.into()),
            base: base.into(),
            values,
        }
    }

    pub(crate) fn file(path: &Path, data: &str) -> Result<Self> {
        Ok(Self {
            certs: Default::default(),
            pending_export: None,
            source: Source::File {
                path: path.into(),
                #[cfg(target_os = "linux")]
                handle: open_profile(path),
            },
            base: path.parent().context("Expected a config file")?.into(),
            values: serde_json::from_str(data.trim_start_matches('\u{feff}'))?,
        })
    }

    #[cfg(windows)]
    pub(super) fn validate(&self) -> Result<Config> {
        validate(&self.values, &self.base)
    }

    pub fn prepare_certificates(
        &mut self,
        config: &mut Config,
        notices: &mut Vec<String>,
    ) -> Result<()> {
        self.certs = crate::cert::Catalog::open(&self.base, config, notices)?;
        Ok(())
    }

    pub async fn poll_certificate(
        &mut self,
        setup: &mut crate::cert::Setup,
    ) -> Option<Result<Vec<String>>> {
        self.certs.poll(setup, &self.values).await
    }

    pub fn certificate(
        &mut self,
        args: &str,
        setup: &mut crate::cert::Setup,
        target: &Config,
        themes: &mut Themes,
    ) -> Result<Vec<String>> {
        ensure!(
            !args.chars().any(char::is_control),
            "Control characters are not allowed"
        );

        let mut words = args.split_whitespace();
        let op = words.next().unwrap_or_default().to_ascii_lowercase();
        if matches!(op.as_str(), "assign" | "assignments" | "unassign") {
            let mut next = self.values.clone();
            let rows = super::assignments::edit(
                &mut next,
                &self.certs,
                &self.base,
                &op,
                &words.collect::<Vec<_>>(),
            )?;
            if next != self.values {
                validate(&next, &self.base)?.validate_registration()?;
                self.save(&next)?;
                self.values = next;
            }
            return Ok(rows);
        }
        use crate::cert::Edit;
        match self
            .certs
            .command(args.trim(), &self.values, &self.base, setup, target)?
        {
            Edit::Info(rows) => Ok(rows),
            Edit::Export(target) => {
                self.pending_export = Some(target);
                Ok(Vec::new())
            }
            Edit::Clear => {
                ensure!(
                    self.values.get("Sasl").and_then(Value::as_str) == Some("EXTERNAL"),
                    "No EXTERNAL selection"
                );
                let rows = self.command("UNSET", "Sasl", themes)?;
                setup.selected();
                Ok(rows)
            }
            Edit::Select(fields) => {
                let mut next = self.values.clone();
                clear_auth(&mut next);
                next.insert("Sasl".into(), "EXTERNAL".into());
                next.extend(fields);
                validate(&next, &self.base)?.validate_registration()?;
                if next != self.values {
                    self.save(&next)?;
                    self.values = next;
                }
                setup.selected();
                Ok(vec!["Saved SASL EXTERNAL · restart Rustik to apply".into()])
            }
        }
    }

    pub fn command(&mut self, op: &str, args: &str, themes: &mut Themes) -> Result<Vec<String>> {
        ensure!(
            !args.chars().any(char::is_control),
            "Control characters are not allowed"
        );
        let args = args.trim();
        if args.is_empty() && op != "UNSET" {
            let source = match &self.source {
                #[cfg(windows)]
                Source::Registry(path) => format!(r"HKCU\{path}"),
                #[cfg(all(windows, feature = "msix"))]
                Source::PackageRegistry => super::package_registry::LABEL.into(),
                Source::File { path, .. } => path.display().to_string(),
            };
            let mut rows = vec![
                format!("Startup profile · {source}"),
                "/config name · /set name value · /unset name".into(),
            ];
            rows.extend(FIELDS.chunks(5).map(|fields| fields.join("  ")));
            rows.push(
                "/set Sasl PLAIN account · /set Sasl NONE · never type passwords here".into(),
            );
            rows.push("/set Thumbprint hex selects SASL EXTERNAL".into());
            return Ok(rows);
        }
        let (name, input) = args.split_once(' ').unwrap_or((args, ""));
        let name = field(name)?;
        let input = input.trim();
        let mut next = self.values.clone();
        match op {
            "CONFIG" if input.is_empty() => {
                let value = self
                    .values
                    .get(name)
                    .map_or_else(|| "(default)".to_owned(), Value::to_string);
                return Ok(vec![format!("{name} = {value}")]);
            }
            "SET" if !input.is_empty() => change(&mut next, name, input)?,
            "UNSET" if input.is_empty() => {
                if name == "Sasl"
                    || (name == "ClientCertThumbprint"
                        && next.get(name).is_some_and(Value::is_string))
                {
                    clear_auth(&mut next);
                } else {
                    next.remove(name);
                }
            }
            _ => bail!("Use /config name, /set name value or /unset name"),
        }
        let port = |v: &Values| {
            v.get("Port")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| super::default_port().into())
        };
        if !self
            .values
            .get("Server")
            .and_then(Value::as_str)
            .zip(next.get("Server").and_then(Value::as_str))
            .is_some_and(|(old, new)| old.eq_ignore_ascii_case(new))
            || port(&self.values) != port(&next)
        {
            ensure!(
                next.get("Sasl").and_then(Value::as_str).unwrap_or("NONE") == "NONE"
                    && next.get("UseServerPassword") != Some(&Value::Bool(true))
                    && next.get("CaFile").is_none_or(Value::is_null),
                if cfg!(windows) {
                    "Remove authentication before changing servers or ports"
                } else {
                    "Remove authentication and custom CA settings before changing servers or ports"
                }
            );
        }
        let candidate = validate(&next, &self.base)?;
        #[cfg(target_os = "linux")]
        if op == "SET"
            && matches!(name, "Sasl" | "ClientCertThumbprint")
            && let super::Authentication::External {
                identity: super::Identity::Managed(selection),
                ..
            } = &candidate.auth
        {
            self.certs.check(selection)?;
        }
        candidate.validate_registration()?;
        let theme = (name == "Theme")
            .then(|| themes.lookup(&candidate.theme).cloned())
            .transpose()?;
        let changed = next != self.values;
        if changed {
            self.save(&next)?;
            self.values = next;
        }
        let status = if changed { "Saved" } else { "Unchanged" };
        if let Some(theme) = theme {
            themes.current = theme;
            Ok(vec![format!(
                "{status} Theme · {} · applied here",
                themes.current.name
            )])
        } else {
            let mut rows = vec![format!("{status} {name} · restart Rustik to apply")];
            if matches!(name, "Sasl" | "Server" | "Port")
                && candidate
                    .assignments
                    .lookup(&candidate.server, candidate.port)
                    .is_some()
            {
                rows.push("A certificate assignment enables SASL EXTERNAL at startup. Use /cert assignments to review it and /cert unassign to remove it.".into());
            }
            Ok(rows)
        }
    }

    fn save(&self, next: &Values) -> Result<()> {
        match &self.source {
            #[cfg(windows)]
            Source::Registry(path) => super::registry::save(path, &self.values, next)
                .with_context(|| format!(r"Saving HKCU\{path}")),
            #[cfg(all(windows, feature = "msix"))]
            Source::PackageRegistry => super::package_registry::save(&self.values, next),
            Source::File { path, .. } => {
                let mut data = serde_json::to_vec_pretty(next)?;
                data.push(b'\n');
                ensure!(data.len() as u64 <= JSON_LIMIT, "JSON file exceeds one MiB");
                self.save_file(path, data)
                    .with_context(|| format!("Saving {}", path.display()))
            }
        }
    }

    fn check_unchanged(&self, text: &str) -> Result<()> {
        ensure!(
            serde_json::from_str::<Values>(text.trim_start_matches('\u{feff}'))? == self.values,
            "Profile changed externally. Restart before editing"
        );
        Ok(())
    }

    #[cfg(windows)]
    fn save_file(&self, path: &Path, data: Vec<u8>) -> Result<()> {
        use std::io::Write;
        let _lock = super::lock_store(path)?;
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file() && !meta.permissions().readonly(),
            "Expected a writable regular profile"
        );
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = fs::File::create_new(&tmp)?;
        let result = (|| {
            file.write_all(&data)?;
            file.sync_all()?;
            drop(file);
            self.check_unchanged(&super::read_json(path)?)?;
            fs::rename(&tmp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    #[cfg(target_os = "linux")]
    fn save_file(&self, path: &Path, mut data: Vec<u8>) -> Result<()> {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let Source::File { handle, .. } = &self.source;
        let file = handle
            .as_ref()
            .map_err(|e| anyhow::anyhow!("Profile is read-only · {e}"))?;
        // Linux updates the pinned inode in place. Release this lock even on early return.
        struct Held<'a>(&'a fs::File);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                let _ = self.0.unlock();
            }
        }
        file.try_lock()
            .context("Profile is being edited by another instance")?;
        let _lock = Held(file);
        let meta = file.metadata()?;
        let now = path.symlink_metadata()?;
        ensure!(
            meta.nlink() == 1 && meta.dev() == now.dev() && meta.ino() == now.ino(),
            "Profile was replaced or linked. Restart before editing"
        );
        ensure!(meta.len() <= JSON_LIMIT, "JSON file exceeds one MiB");
        let mut old = vec![0; meta.len() as usize];
        file.read_exact_at(&mut old, 0)?;
        self.check_unchanged(std::str::from_utf8(&old)?)?;
        // Keep the inode and permissions. JSON whitespace avoids ftruncate
        // and we never need directory write access inside the sandbox.
        data.resize(data.len().max(old.len()), b' ');
        let write = |bytes: &[u8]| file.write_all_at(bytes, 0).and_then(|()| file.sync_all());
        if let Err(error) = write(&data) {
            old.resize(data.len(), b' ');
            write(&old).context("Could not restore original JSON after a write failure")?;
            return Err(error.into());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn open_profile(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // Pin only the selected regular file before Landlock, never its directory.
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

fn validate(values: &Values, base: &Path) -> Result<Config> {
    serde_json::from_value::<Profile>(Value::Object(values.clone()))?.validate(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Authentication, load_file};

    #[cfg(windows)]
    #[test]
    fn windows_rejects_linux_certificate_management() -> Result<()> {
        let mut editor = Editor::registry(
            r"Software\rustik-test-unused",
            Path::new(""),
            serde_json::from_str(r#"{"Nick":"tester","Server":"localhost"}"#)?,
        );
        let original = editor.values.clone();
        let (mut themes, _) = Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
        let mut setup = crate::cert::Setup::default();
        let target = editor.validate()?;
        for args in ["", "list", "create"] {
            let rows = editor.certificate(args, &mut setup, &target, &mut themes)?;
            assert!(rows.join(" ").contains("/cert create"));
        }
        for args in ["CrEaTe Lab", "create extra arguments here"] {
            let err = editor
                .certificate(args, &mut setup, &target, &mut themes)
                .unwrap_err();
            assert!(err.to_string().contains("unsupported on Windows"));
        }
        for name in [
            "ClientCertUri",
            "ClientKeyUri",
            "ClientCertProvider",
            "ClientCert",
            "ClientKey",
        ] {
            let err = editor
                .command("SET", &format!("{name} pkcs11:test"), &mut themes)
                .unwrap_err();
            assert!(err.to_string().contains("unsupported on Windows"));
        }
        assert_eq!(editor.values, original);
        Ok(())
    }

    #[test]
    fn assignments_round_trip_and_reject_invalid_edits() -> Result<()> {
        let path = std::env::temp_dir().join(format!("rustik-assign-{}.json", std::process::id()));
        let data = r#"{"Server":"one.invalid","Nick":"Tester"}"#;
        use std::io::Write;
        fs::File::create_new(&path)?.write_all(data.as_bytes())?;
        let result = (|| -> Result<()> {
            let (config, mut editor) = load_file(&path)?;
            editor.certs = crate::cert::Catalog::test_slots()?;
            let (mut themes, _) = Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
            let mut setup = crate::cert::Setup::default();
            let mut cmd = |args: &str| editor.certificate(args, &mut setup, &config, &mut themes);
            cmd("AsSiGn IrCs://ONE.invalid 1")?;
            cmd("assign ircs://two.invalid:7001 2")?;
            let listing = cmd("AsSiGnMeNtS")?.join(" ");
            assert!(
                listing.contains("ircs://one.invalid:6697")
                    && listing.contains("ircs://two.invalid:7001")
            );
            let (saved, _) = load_file(&path)?;
            assert!(matches!(config.auth, Authentication::None));
            let slot = |auth: &Authentication| match auth {
                Authentication::External {
                    identity: crate::config::Identity::YubiKey(s),
                    ..
                } => s.provider(),
                _ => panic!("Expected a YubiKey slot"),
            };
            assert_ne!(
                slot(&saved.auth),
                slot(saved.assignments.lookup("two.invalid", 7001).unwrap())
            );
            let before = fs::read(&path)?;
            for invalid in [
                "assign irc://one.invalid 2",
                "assign ircs://two.invalid/chan 1",
                "assign ircs://one.invalid 0",
                "assign ircs://one.invalid 999",
                "assign ircs://one.invalid 2 extra",
                "unassign ircs://two.invalid",
                "assignments extra",
            ] {
                assert!(cmd(invalid).is_err(), "{invalid}");
            }
            assert_eq!(before, fs::read(&path)?);
            cmd("assign ircs://one.invalid:6697 2")?;
            assert_eq!(
                slot(&load_file(&path)?.0.auth),
                slot(saved.assignments.lookup("two.invalid", 7001).unwrap())
            );
            let rows = editor.command("SET", "Sasl NONE", &mut themes)?;
            assert!(rows.join(" ").contains("SASL EXTERNAL"));
            assert!(rows.join(" ").contains("/cert unassign"));
            assert!(matches!(
                load_file(&path)?.0.auth,
                Authentication::External { .. }
            ));
            let mut cmd = |args: &str| editor.certificate(args, &mut setup, &config, &mut themes);
            cmd("unassign ircs://one.invalid")?;
            assert!(matches!(load_file(&path)?.0.auth, Authentication::None));
            cmd("unassign ircs://TWO.invalid:7001")?;
            assert!(!fs::read_to_string(&path)?.contains("CertificateAssignments"));
            editor.command("SET", "Sasl PLAIN guest", &mut themes)?;
            let rows = editor.command("SET", "Sasl NONE", &mut themes)?;
            assert!(!rows.join(" ").contains("EXTERNAL"));
            assert!(matches!(load_file(&path)?.0.auth, Authentication::None));
            Ok(())
        })();
        fs::remove_file(path)?;
        result
    }

    #[test]
    fn edits_round_trip_without_exposing_secrets_or_overwriting_external_changes() -> Result<()> {
        let path = std::env::temp_dir().join(format!("rustik-profile-{}.json", std::process::id()));
        let mut file = fs::File::create_new(&path)?;
        use std::io::Write;
        let mut profile = serde_json::json!({"Server":"localhost","Nick":"old","Port":7000});
        if cfg!(target_os = "linux") {
            profile["CaFile"] = "ca.pem".into();
        }
        file.write_all(format!("\u{feff}{profile}").as_bytes())?;
        drop(file);
        let result = check_edits(&path);
        #[cfg(windows)]
        fs::remove_file(path.with_extension("json.lock"))?;
        fs::remove_file(path)?;
        result
    }

    fn check_edits(path: &Path) -> Result<()> {
        #[cfg(windows)]
        let held = super::super::lock_store(path)?;
        #[cfg(target_os = "linux")]
        let held = {
            let file = fs::File::open(path)?;
            file.try_lock()?;
            file
        };
        let (_, mut other) = load_file(path)?;
        let (mut palette, _) = Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
        assert!(
            other
                .command("SET", "Nick competing", &mut palette)
                .is_err()
        );
        drop(held);
        let (_, mut editor) = load_file(path)?;
        let (mut themes, _) = Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
        assert!(
            editor
                .command("CONFIG", "", &mut themes)?
                .join(" ")
                .contains("IdentUser")
        );
        for cmd in [
            "nickname Étoile",
            "AltNick BrightStar",
            "Email star@example.invalid",
            "USERNAME guest",
            "RealName Café 東京",
            "port 7000",
            "Theme Dusk",
            "Join #hello, #東京",
            "IdentUser guest",
            "IdentEnabled on",
            "IdentLocalPort 113",
            "IdentGatewayMode auto",
            "IdentTimeoutSeconds 12",
            r#"IdentUsers {"Libera.Chat":"alias"}"#,
            r#"ServiceAliases {"Libera.Chat":{"ns":"Login","cs":null}}"#,
            "Sasl PLAIN test",
        ] {
            editor.command("SET", cmd, &mut themes)?;
        }
        assert!(other.command("SET", "Nick stale", &mut palette).is_err());
        let (saved, _) = load_file(path)?;
        assert_eq!(saved.nick, "Étoile");
        assert_eq!(saved.alt_nick.as_deref(), Some("BrightStar"));
        assert_eq!(saved.user, "guest");
        assert_eq!(saved.real_name, "Café 東京");
        assert_eq!(saved.port, 7000);
        assert_eq!(saved.join, ["#hello", "#東京"]);
        assert_eq!(saved.theme, "Dusk");
        assert_eq!(themes.current.name, "Dusk");
        assert_eq!(saved.ident.seconds, 12);
        let mut network = saved.clone();
        network.network = Some("libera.chat".into());
        let routes = network.service_aliases.resolve(&network);
        assert_eq!(routes.target(0), Some("Login"));
        assert_eq!(routes.target(1), None);
        assert_eq!(
            saved
                .ident
                .for_target(
                    "ircs",
                    "irc.libera.chat",
                    6697,
                    Some(("Libera.Chat", "libera")),
                    false
                )
                .user
                .as_deref(),
            Some("alias")
        );
        assert!(matches!(saved.auth, Authentication::Plain(account) if account == "test"));
        #[cfg(target_os = "linux")]
        assert_eq!(
            saved.ca_file.map(|ca| ca.path),
            path.parent().map(|p| p.join("ca.pem"))
        );
        let bytes = fs::read(path)?;
        for (op, cmd) in [
            ("SET", "Nick #bad"),
            ("SET", "AltNick Étoile"),
            ("SET", "AltNick two words"),
            ("SET", "Email not-an-address"),
            ("SET", "User two words"),
            ("SET", "Port 7001"),
            ("UNSET", "Port"),
            ("SET", "Port 0"),
            ("SET", "Port 65536"),
            ("SET", "IdentLocalPort 1113"),
            ("SET", "IdentUser !"),
            ("SET", "IdentTimeoutSeconds 121"),
            ("SET", "IdentEnabled yes"),
            ("SET", "Server another.test"),
            ("SET", "Theme Missing"),
            ("SET", "Thumbprint abc"),
            ("SET", "Sasl PLAIN user password"),
            ("SET", "SaslPassword secret"),
            ("SET", r##"ServiceAliases {"Libera.Chat":{"ns":"#oops"}}"##),
            ("SET", "Join #a,,#b"),
            ("UNSET", "Nick"),
            ("UNSET", "IdentUser"),
            ("CONFIG", "ClientKey"),
        ] {
            assert!(editor.command(op, cmd, &mut themes).is_err(), "{op} {cmd}");
        }
        assert_eq!(fs::read(path)?, bytes);
        assert_eq!(themes.current.name, "Dusk");
        assert_eq!(
            editor.command("CONFIG", "Nick", &mut themes)?,
            [r#"Nick = "Étoile""#]
        );
        editor.command("UNSET", "Sasl", &mut themes)?;
        #[cfg(target_os = "linux")]
        {
            assert!(editor.command("UNSET", "Port", &mut themes).is_err());
            editor.command("UNSET", "CaFile", &mut themes)?;
        }
        editor.command("SET", "UseServerPassword on", &mut themes)?;
        assert!(editor.command("SET", "Port 7002", &mut themes).is_err());
        editor.command("UNSET", "UseServerPassword", &mut themes)?;
        editor.command("UNSET", "Port", &mut themes)?;
        assert_eq!(load_file(path)?.0.port, 6697);
        assert!(matches!(load_file(path)?.0.auth, Authentication::None));
        let outside = r#"{"Server":"localhost","Nick":"another"}"#;
        fs::write(path, outside)?;
        assert!(editor.command("SET", "Theme Paper", &mut themes).is_err());
        assert_eq!(themes.current.name, "Dusk");
        assert_eq!(fs::read_to_string(path)?, outside);
        Ok(())
    }
}
