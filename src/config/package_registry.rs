//! Default profile for the isolated Windows client.
use super::{Config, Editor, JSON_LIMIT, Values, registry};
use anyhow::{Context, Result, ensure};
use std::{io, path::Path};
use windows::Win32::Security::Isolation::GetAppContainerRegistryLocation;
use winreg::{
    RegKey,
    enums::{KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ},
};

pub(super) const LABEL: &str = "AppContainer registry (RustikProfile)";
const NAME: &str = "RustikProfile";

#[allow(unsafe_code)]
fn open(access: u32) -> Result<RegKey> {
    // SAFETY: This call takes only an access mask. Windows returns an owned
    // HKEY for the current token. RegKey closes this non-predefined handle
    // exactly once with RegCloseKey on drop.
    let key = unsafe { GetAppContainerRegistryLocation(access) }
        .context("GetAppContainerRegistryLocation")?;
    ensure!(!key.is_invalid(), "Invalid AppContainer registry handle");
    Ok(RegKey::predef(key.0))
}

fn read(key: &RegKey) -> Result<Option<Values>> {
    let raw = match key.get_raw_value(NAME) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("Reading RustikProfile"),
    };
    ensure!(raw.vtype == REG_SZ, "Invalid RustikProfile type");
    let text = registry::decode(&raw.bytes)?;
    ensure!(
        text.len() as u64 <= JSON_LIMIT,
        "RustikProfile exceeds one MiB"
    );
    Ok(Some(
        serde_json::from_str(&text).context("Invalid RustikProfile")?,
    ))
}

pub(super) fn load(base: &Path) -> Result<(Config, Editor)> {
    load_from(&open(KEY_QUERY_VALUE)?, base, || {
        registry::load(base, || Ok(base.join("config.json")))
    })
}

fn load_from(
    key: &RegKey,
    base: &Path,
    fallback: impl FnOnce() -> Result<(Config, Editor)>,
) -> Result<(Config, Editor)> {
    // A missing value permits legacy profiles. Never change identity because
    // the primary profile was unreadable or invalid.
    let Some(values) = read(key)? else {
        return fallback();
    };
    let editor = Editor::package_registry(base, values);
    Ok((editor.validate().context("Reading RustikProfile")?, editor))
}

pub(super) fn unconfigured() -> Result<bool> {
    Ok(read(&open(KEY_QUERY_VALUE)?)?.is_none())
}

fn write(key: &RegKey, before: Option<&Values>, after: &Values) -> Result<()> {
    // One replacement keeps SASL and certificate fields together without KTM.
    let data = serde_json::to_string(after)?;
    ensure!(
        data.len() as u64 <= JSON_LIMIT,
        "RustikProfile exceeds one MiB"
    );
    ensure!(
        read(key)?.as_ref() == before,
        "AppContainer profile changed externally. Restart before editing"
    );
    key.set_value(NAME, &data)
        .context("Writing RustikProfile")?;
    Ok(())
}

fn verify(after: &Values) -> Result<()> {
    ensure!(
        read(&open(KEY_QUERY_VALUE)?)?.as_ref() == Some(after),
        "Could not verify RustikProfile. Restart before editing"
    );
    Ok(())
}

pub(super) fn initialize(values: &Values) -> Result<()> {
    let _lock = super::registry_lock()?;
    write(&open(KEY_QUERY_VALUE | KEY_SET_VALUE)?, None, values)?;
    verify(values)
}

pub(super) fn save(before: &Values, after: &Values) -> Result<()> {
    let _lock = super::registry_lock()?;
    write(&open(KEY_QUERY_VALUE | KEY_SET_VALUE)?, Some(before), after)?;
    verify(after)
}

#[cfg(test)]
pub(super) fn test_store(key: &RegKey, base: &Path) -> Result<()> {
    let mut output = Vec::new();
    let (first, mut setup) = load_from(key, base, || {
        super::setup::configure(
            |values| write(key, None, values),
            base,
            &base.join("unused.json"),
            &mut "Étoile\nBackup\n\n\n\n0\nirc.example.org\n6699\n".as_bytes(),
            &mut output,
        )
    })?;
    let (mut themes, _) = crate::theme::Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
    ensure!(
        String::from_utf8(output)?.contains(&format!("Saved and verified {LABEL}"))
            && setup.command("CONFIG", "", &mut themes)?[0].contains(LABEL),
        "Wrong first-launch store"
    );
    let previous = read(key)?.context("Missing profile")?;
    ensure!(
        previous["Nick"] == "Étoile"
            && previous["Port"] == 6699
            && first.nick == "Étoile"
            && first.alt_nick.as_deref() == Some("Backup")
            && previous.contains_key("Email"),
        "UTF-8 profile changed"
    );
    let mut values = previous.clone();
    ensure!(write(key, None, &values).is_err(), "Overwrote a profile");
    values.insert("Sasl".into(), "PLAIN".into());
    values.insert("SaslAccount".into(), "alice".into());
    values.insert("CertificateAssignments".into(),serde_json::json!([{
        "Network":"Lab","Endpoint":"ircs://other.invalid:7001","ClientCertThumbprint":"cd".repeat(64)
    }]));
    values.insert(
        "ServiceAliases".into(),
        serde_json::json!({"Lab":{"ns":"Accounts"}}),
    );
    write(key, Some(&previous), &values)?;
    ensure!(
        write(key, Some(&previous), &previous).is_err(),
        "Stale save"
    );
    let (profile, mut editor) = load_from(key, base, || anyhow::bail!("Unexpected HKCU lookup"))?;
    ensure!(profile.nick == "Étoile", "Wrong profile on restart");
    ensure!(
        profile.assignments.lookup("other.invalid", 7001).is_some(),
        "Lost AppContainer certificate assignment"
    );
    ensure!(
        editor.command("CONFIG", "ServiceAliases", &mut themes)?[0].contains("Accounts"),
        "Lost service overrides in AppContainer registry"
    );
    ensure!(
        matches!(editor.validate()?.auth, super::Authentication::Plain(_)),
        "Invalid SASL"
    );
    ensure!(
        editor.command("CONFIG", "", &mut themes)?[0].contains(LABEL),
        "Wrong source"
    );
    for invalid in ["invalid", "{}"] {
        key.set_value(NAME, &invalid)?;
        ensure!(
            load_from(key, base, || panic!(
                "Invalid private profile fell back to HKCU"
            ))
            .is_err(),
            "Invalid profile ignored"
        );
    }
    key.delete_value(NAME)?;
    Ok(())
}
