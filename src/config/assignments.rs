//! Network names are labels. Only an explicitly saved TLS authority can select a key.
use super::{Authentication, Identity, Values, thumbprint};
use crate::servers::{Directory, Endpoint, valid_name};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FIELD: &str = "CertificateAssignments";
const LIMIT: usize = 64;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub(super) struct Saved {
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_cert_provider: Option<String>,
    client_cert_thumbprint: String,
}

fn authority(host: &str, port: u16) -> String {
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        format!("ircs://[{ip}]:{port}")
    } else {
        format!("ircs://{}:{port}", host.to_ascii_lowercase())
    }
}

fn canonical(url: &str) -> Result<String> {
    let ep = Endpoint::parse(url)?;
    ensure!(
        ep.tls && ep.channel.is_none(),
        "Use ircs://host[:port] without a channel"
    );
    Ok(authority(&ep.host, ep.port))
}

#[derive(Clone)]
pub(crate) struct Binding {
    network: Option<String>,
    pub endpoint: String,
    #[cfg(target_os = "linux")]
    pub port: u16,
    pub auth: Authentication,
}

#[derive(Clone, Default)]
pub(crate) struct Bindings(pub Vec<Binding>);

impl Bindings {
    pub(super) fn new(saved: Vec<Saved>, startup: &Authentication) -> Result<Self> {
        ensure!(
            saved.len() <= LIMIT,
            "Too many certificate assignments (maximum {LIMIT})"
        );
        let mut slots = BTreeMap::new();
        if let Authentication::External {
            identity: Identity::YubiKey(s),
            ..
        } = startup
        {
            slots.insert(s.provider(), s.clone());
        }
        let mut names = std::collections::BTreeSet::new();
        let mut endpoints = std::collections::BTreeSet::new();
        let mut rows = Vec::new();
        for row in saved {
            if let Some(name) = &row.network {
                valid_name(name)?;
                ensure!(
                    names.insert(name.to_lowercase()),
                    "Duplicate certificate assignment for {name}"
                );
            }
            let endpoint = canonical(&row.endpoint)?;
            ensure!(
                endpoints.insert(endpoint.clone()),
                "Certificate already assigned to {endpoint} · unassign it first"
            );
            let hash = thumbprint(&row.client_cert_thumbprint)?;
            ensure!(hash.len() == 64, "Assignments require a SHA-512 thumbprint");
            let identity = match row.client_cert_provider.as_deref() {
                Some(provider) if provider.starts_with("YUBIKEY:") => {
                    let selected = crate::vault::Selection::parse(
                        provider,
                        Some(&row.client_cert_thumbprint),
                    )?;
                    let shared = slots
                        .entry(provider.to_owned())
                        .or_insert_with(|| selected.clone());
                    ensure!(
                        shared.same_identity(&selected),
                        "Conflicting certificate pins for a YubiKey slot"
                    );
                    Identity::YubiKey(shared.clone())
                }
                #[cfg(windows)]
                None => Identity::Windows(hash),
                #[cfg(target_os = "linux")]
                Some("PEM" | "PKCS11") => Identity::Managed(Box::new(
                    crate::cert::Selection::parse(
                        row.client_cert_provider,
                        None,
                        None,
                        Some(&row.client_cert_thumbprint),
                    )?
                    .context("Missing managed certificate")?,
                )),
                _ => bail!("Unsupported certificate provider for {endpoint}"),
            };
            rows.push(Binding {
                network: row.network,
                #[cfg(target_os = "linux")]
                port: Endpoint::parse(&endpoint)?.port,
                endpoint,
                auth: Authentication::External {
                    identity,
                    authzid: String::new(),
                },
            });
        }
        Ok(Self(rows))
    }

    pub fn lookup(&self, host: &str, port: u16) -> Option<&Authentication> {
        let endpoint = authority(host, port);
        self.0
            .iter()
            .find(|b| b.endpoint == endpoint)
            .map(|b| &b.auth)
    }

    pub fn check_name(&self, name: &str, ep: &Endpoint) -> Result<()> {
        let name = name.to_lowercase();
        if let Some(binding) = self
            .0
            .iter()
            .find(|b| b.network.as_ref().is_some_and(|n| n.to_lowercase() == name))
        {
            ensure!(
                ep.tls && authority(&ep.host, ep.port) == binding.endpoint,
                "Certificate assignment for {name} is pinned to {} · review /servers show and /cert assignments",
                binding.endpoint
            );
        }
        Ok(())
    }
}

impl Saved {
    fn describe(&self) -> String {
        let provider = self.client_cert_provider.as_deref().unwrap_or("Windows");
        let name = self.network.as_deref().unwrap_or("URL");
        format!(
            "{name} · {} · {provider} · SHA-512 {}",
            self.endpoint, self.client_cert_thumbprint
        )
    }
}

fn resolve(target: &str) -> Result<(Option<String>, String)> {
    if target.contains("://") {
        return Ok((None, canonical(target)?));
    }
    valid_name(target)?;
    let dir = Directory::open()?;
    let name = dir
        .key(target)
        .context("Unknown network · use /servers or an ircs:// URL")?;
    let ep = dir.lookup(name)?.context("Missing endpoint")?;
    ensure!(ep.tls, "The network has no TLS endpoint");
    Ok((Some(name.into()), authority(&ep.host, ep.port)))
}

pub(super) fn edit(
    values: &mut Values,
    catalog: &crate::cert::Catalog,
    base: &std::path::Path,
    op: &str,
    args: &[&str],
) -> Result<Vec<String>> {
    let mut rows: Vec<Saved> = values
        .get(FIELD)
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let message = match (op, args) {
        ("assignments", []) => {
            let mut output = vec![format!(
                "{} saved certificate assignments · changes apply after restart",
                rows.len()
            )];
            output.extend(rows.iter().map(Saved::describe));
            return Ok(output);
        }
        ("assign", [target, id]) => {
            let (network, endpoint) = resolve(target)?;
            let fields = catalog.assignment_fields(id, base)?;
            let row = Saved {
                network,
                endpoint,
                client_cert_provider: fields
                    .get("ClientCertProvider")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                client_cert_thumbprint: fields
                    .get("ClientCertThumbprint")
                    .and_then(|v| v.as_str())
                    .context("Assign a managed certificate from /cert list")?
                    .to_owned(),
            };
            let message = format!("Assigned {}", row.describe());
            let existing = rows
                .iter_mut()
                .find(|old| match (&old.network, &row.network) {
                    (Some(a), Some(b)) => a.to_lowercase() == b.to_lowercase(),
                    (None, None) => canonical(&old.endpoint).is_ok_and(|url| url == row.endpoint),
                    _ => false,
                });
            if let Some(old) = existing {
                ensure!(
                    canonical(&old.endpoint)? == row.endpoint,
                    "Network endpoint changed · review /cert assignments and unassign the old endpoint first"
                );
                *old = row;
            } else {
                rows.push(row);
            }
            message
        }
        ("unassign", [target]) => {
            let url = target
                .contains("://")
                .then(|| canonical(target))
                .transpose()?;
            let index = rows
                .iter()
                .position(|row| match &url {
                    Some(url) => canonical(&row.endpoint).is_ok_and(|s| s == *url),
                    None => row
                        .network
                        .as_ref()
                        .is_some_and(|n| n.to_lowercase() == target.to_lowercase()),
                })
                .context(
                    "No matching assignment · use the name or URL shown by /cert assignments",
                )?;
            format!("Unassigned {}", rows.remove(index).describe())
        }
        _ => bail!(
            "Use /cert assign <network|ircs://host[:port]> <number>, /cert assignments or /cert unassign <network|URL>"
        ),
    };
    if rows.is_empty() {
        values.remove(FIELD);
    } else {
        values.insert(FIELD.into(), serde_json::to_value(rows)?);
    }
    Ok(vec![message,"Restart Rustik to apply · running connections and reconnects keep their current credentials".into()])
}
