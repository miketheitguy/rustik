//! A local directory. No service is contacted to browse or change the list.
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::Ipv6Addr,
    path::{Path, PathBuf},
};
use tokio_rustls::rustls::pki_types::ServerName;

const BUNDLED: &str = include_str!("../servers.json");

#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub channel: Option<String>,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self> {
        let (scheme, address) = url
            .split_once("://")
            .context("Use ircs://host[:port] or irc://host[:port]")?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "ircs" => true,
            "irc" => false,
            _ => bail!("Expected ircs:// or irc://"),
        };
        ensure!(
            !address.contains(['?', '@', '\\']) && !address.contains(char::is_whitespace),
            "Invalid IRC URL or embedded credentials"
        );
        let (authority, path) = address.split_once('/').unwrap_or((address, ""));
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let (ip, tail) = ip.split_once(']').context("Missing ] in IPv6 address")?;
            ip.parse::<Ipv6Addr>()?;
            (
                ip,
                if tail.is_empty() {
                    None
                } else {
                    Some(tail.strip_prefix(':').context("Invalid IPv6 URL")?)
                },
            )
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        ServerName::try_from(host).context("Invalid IRC server hostname")?;
        let port = match port {
            None if tls => 6697,
            None => 6667,
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|&n| n > 0 && !p.starts_with('+'))
                .context("Invalid IRC port")?,
        };
        let channel = if path.is_empty() {
            None
        } else {
            Some(decode_channel(path)?)
        };
        Ok(Self {
            host: host.into(),
            port,
            tls,
            channel,
        })
    }
}

fn decode_channel(path: &str) -> Result<String> {
    let mut bytes = path.bytes();
    let mut decoded = vec![];
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut hex = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .context("Invalid URL escape")
            };
            decoded.push((hex()? * 16 + hex()?) as u8);
        } else {
            decoded.push(b);
        }
    }
    let mut name = String::from_utf8(decoded).context("IRC channel must be UTF-8")?;
    ensure!(
        !name.contains(['/', ',', ':'])
            && !name.contains(char::is_whitespace)
            && !name.contains(char::is_control),
        "Invalid channel in IRC URL"
    );
    if !name.starts_with(['#', '&', '+', '!']) {
        name.insert(0, '#');
    }
    ensure!(
        name.len() > 1 && name.len() <= 505,
        "Invalid channel length"
    );
    Ok(name)
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Network {
    Manual(Vec<String>),
    Configured {
        #[serde(rename = "Servers")]
        servers: Vec<String>,
        #[serde(rename = "AutoConnect")]
        auto_connect: bool,
    },
}

#[derive(Debug)]
pub struct Directory {
    path: PathBuf,
    original: String,
    enabled: BTreeSet<String>,
    networks: BTreeMap<String, Vec<String>>,
}

pub(crate) fn valid_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && !name.contains(char::is_whitespace)
            && !name.contains(char::is_control)
            && !name.contains(['/', ':', '@']),
        "Use a single word for the network name"
    );
    Ok(())
}

impl Directory {
    /// First launch can browse the bundled TLS networks without writing any files.
    pub(crate) fn setup_networks() -> Result<Vec<(String, Endpoint)>> {
        let directory = Self::parse(Path::new("servers.json"), BUNDLED.into())?;
        let mut choices = Vec::new();
        for (name, urls) in directory.networks {
            let endpoint = Endpoint::parse(&urls[0])?;
            if endpoint.tls {
                choices.push((name, endpoint));
            }
        }
        choices.sort_by_key(|(name, _)| {
            (
                !name.eq_ignore_ascii_case("Libera.Chat"),
                name.to_lowercase(),
            )
        });
        ensure!(
            choices
                .first()
                .is_some_and(|(name, _)| name == "Libera.Chat"),
            "Missing Libera.Chat TLS endpoint"
        );
        Ok(choices)
    }

    pub fn open() -> Result<Self> {
        let path = crate::config::data_dir()?.join("servers.json");
        Self::load(&path).with_context(|| format!("Reading {}", path.display()))
    }

    fn load(path: &Path) -> Result<Self> {
        if !path.try_exists()? {
            fs::create_dir_all(path.parent().context("Missing directory")?)?;
            fs::File::create_new(path)?.write_all(BUNDLED.as_bytes())?;
        }
        let data = crate::config::read_json(path)?;
        Self::parse(path, data)
    }

    pub(crate) fn parse(path: &Path, data: String) -> Result<Self> {
        let entries: BTreeMap<String, Network> =
            serde_json::from_str(data.trim_start_matches('\u{feff}'))?;
        let mut enabled = BTreeSet::new();
        let mut networks = BTreeMap::new();
        for (name, entry) in entries {
            let urls = match entry {
                Network::Manual(urls) => urls,
                Network::Configured {
                    servers,
                    auto_connect,
                } => {
                    if auto_connect {
                        enabled.insert(name.clone());
                    }
                    servers
                }
            };
            networks.insert(name, urls);
        }
        let mut keys = std::collections::BTreeSet::new();
        for (name, urls) in &mut networks {
            valid_name(name)?;
            ensure!(keys.insert(name.to_lowercase()), "Duplicate network {name}");
            ensure!(!urls.is_empty(), "No servers for {name}");
            for url in urls.iter() {
                Endpoint::parse(url).with_context(|| format!("Invalid server for {name}"))?;
            }
            prefer_tls(urls);
        }
        Ok(Self {
            path: path.into(),
            original: data,
            enabled,
            networks,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.networks
            .values()
            .flatten()
            .filter_map(|url| Endpoint::parse(url).ok().map(|e| e.port))
    }

    pub(crate) fn key(&self, name: &str) -> Option<&str> {
        let query = name.to_lowercase();
        self.networks
            .keys()
            .find(|k| k.to_lowercase() == query)
            .or_else(|| {
                self.networks
                    .keys()
                    .find(|k| query == "libera" && k.eq_ignore_ascii_case("Libera.Chat"))
            })
            .map(String::as_str)
    }

    pub fn lookup(&self, name: &str) -> Result<Option<Endpoint>> {
        self.key(name)
            .map(|key| Endpoint::parse(&self.networks[key][0]))
            .transpose()
    }

    // Resolve direct connections from local data only. An ambiguous address
    // cannot select a network's service destinations.
    pub fn network_for(&self, host: &str, port: u16, tls: bool) -> Option<&str> {
        let mut matching = self.networks.iter().filter(|(_, urls)| {
            urls.iter().any(|url| {
                Endpoint::parse(url).is_ok_and(|e| {
                    e.tls == tls && e.port == port && e.host.eq_ignore_ascii_case(host)
                })
            })
        });
        let (name, _) = matching.next()?;
        matching.next().is_none().then_some(name.as_str())
    }

    pub fn automatic(&self) -> impl Iterator<Item = &str> {
        self.enabled.iter().map(String::as_str)
    }

    pub fn rows(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.networks
            .iter()
            .map(|(name, urls)| (name.as_str(), urls[0].as_str(), self.enabled.contains(name)))
    }

    pub fn toggle(&mut self, name: &str) -> Result<()> {
        ensure!(self.networks.contains_key(name), "Unknown network");
        if !self.enabled.remove(name) {
            ensure!(
                self.enabled.len() < 16,
                "Turn off another network first (16 maximum)"
            );
            self.enabled.insert(name.to_owned());
        }
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let _lock = crate::config::lock_store(&self.path)?;
        ensure!(
            crate::config::read_json(&self.path)? == self.original,
            "Server directory changed externally. Reopen the directory"
        );
        let tmp = self
            .path
            .with_extension(format!("{}.tmp", std::process::id()));
        let mut file = fs::File::create_new(&tmp)?;
        let result = (|| -> Result<()> {
            let entries: BTreeMap<_, _> = self
                .networks
                .iter()
                .map(|(name, urls)| {
                    let entry = if self.enabled.contains(name) {
                        Network::Configured {
                            servers: urls.clone(),
                            auto_connect: true,
                        }
                    } else {
                        Network::Manual(urls.clone())
                    };
                    (name, entry)
                })
                .collect();
            serde_json::to_writer_pretty(&mut file, &entries)?;
            writeln!(file)?;
            file.flush()?;
            ensure!(
                file.metadata()?.len() <= crate::config::JSON_LIMIT,
                "Server list exceeds one MiB"
            );
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &self.path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    pub fn command(mut self, args: &str) -> Result<Vec<String>> {
        let mut words = args.split_whitespace();
        let op = words.next().unwrap_or_default();
        let name = words.next().unwrap_or_default();
        match op.to_ascii_uppercase().as_str() {
            "ADD" => {
                let url = words
                    .next()
                    .context("Use /servers add name ircs://host:port")?;
                ensure!(words.next().is_none(), "Use /servers add name URL");
                valid_name(name)?;
                Endpoint::parse(url)?;
                let key = self.key(name).unwrap_or(name).to_owned();
                let urls = self.networks.entry(key).or_default();
                ensure!(!urls.iter().any(|u| u == url), "Server already listed");
                urls.push(url.into());
                prefer_tls(urls);
                self.save()?;
                Ok(vec![format!("Added {name} · {url}")])
            }
            "REMOVE" => {
                ensure!(
                    !name.is_empty() && words.next().is_none(),
                    "Use /servers remove name"
                );
                let key = self.key(name).context("Unknown network")?.to_owned();
                self.networks.remove(&key);
                self.save()?;
                Ok(vec![format!("Removed network {key}")])
            }
            "SHOW" => {
                ensure!(
                    !name.is_empty() && words.next().is_none(),
                    "Use /servers show name"
                );
                let key = self.key(name).context("Unknown network")?;
                Ok(self.networks[key]
                    .iter()
                    .map(|url| format!("{key} · {url}"))
                    .collect())
            }
            _ => {
                let filter = args.to_lowercase();
                let mut rows = vec![];
                for (name, urls) in &self.networks {
                    if name.to_lowercase().contains(&filter)
                        || urls.iter().any(|url| url.to_lowercase().contains(&filter))
                    {
                        rows.push(format!("{name} · {}", urls[0]));
                    }
                }
                rows.push(format!(
                    "{} networks · /networks for autoconnect · /servers show name · /connect name",
                    rows.len()
                ));
                Ok(rows)
            }
        }
    }
}

fn prefer_tls(urls: &mut [String]) {
    urls.sort_by_key(|url| !url.to_ascii_lowercase().starts_with("ircs://"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn autoconnect_is_opt_in_and_bounded() -> Result<()> {
        let mut dir = Directory::parse(Path::new("unused"), BUNDLED.into())?;
        assert_eq!(dir.automatic().count(), 0);
        let names: Vec<_> = dir
            .rows()
            .take(17)
            .map(|(name, _, _)| name.to_owned())
            .collect();
        assert_eq!(names.len(), 17);
        for name in &names[..16] {
            dir.toggle(name)?;
        }
        assert!(dir.toggle(&names[16]).is_err());
        dir.toggle(&names[0])?;
        dir.toggle(&names[16])?;
        assert_eq!(dir.automatic().count(), 16);
        assert!(dir.toggle("not a network").is_err());
        for data in [
            r#"{"Lab":{"AutoConnect":"false","Servers":["ircs://one.invalid"]}}"#,
            r#"{"Lab":{"AutoConnect":true,"Servers":[]}}"#,
            r#"{"Lab":{"AutoConnect":true,"Servers":["ircs://one.invalid"],"Extra":true}}"#,
        ] {
            assert!(Directory::parse(Path::new("unused"), data.into()).is_err());
        }
        Ok(())
    }

    #[test]
    fn mutated_server_urls_keep_authority_and_channel_separate() {
        crate::mutations::exercise(b"ircs://[2001:db8::1]:6697/%23caf%C3%A9", |data| {
            if let Ok(url) = std::str::from_utf8(data)
                && let Ok(parsed) = Endpoint::parse(url)
            {
                assert_ne!(parsed.port, 0);
                assert!(!parsed.host.contains(['@', '/', '\0']));
                if let Some(channel) = parsed.channel {
                    assert!(!channel.contains(char::is_control));
                    assert!(!channel.contains([' ', '/', ',', ':']));
                }
            }
        });
    }

    #[test]
    fn urls_validate_authority_utf8_and_one_channel() {
        let e = Endpoint::parse("IRCS://[::1]:7001/%23caf%C3%A9").unwrap();
        assert_eq!(
            e,
            Endpoint {
                host: "::1".into(),
                port: 7001,
                tls: true,
                channel: Some("#café".into())
            }
        );
        assert_eq!(Endpoint::parse("ircs://example.org/").unwrap().port, 6697);
        assert_eq!(Endpoint::parse("irc://example.org").unwrap().port, 6667);
        for s in [
            "https://host",
            "ircs://user:pass@host",
            "ircs://:22",
            "irc://host:0",
            "irc://host:65536",
            "ircs://host/a/b",
            "ircs://host/%ff",
            "ircs://host/%0d%0aQUIT",
            "ircs://host/%23a,%23b",
            "irc://host?pass=p",
            "ircs://[::1]bad",
        ] {
            assert!(Endpoint::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn seeds_libera_once_and_prefers_tls_even_after_user_edits() {
        let path = std::env::temp_dir().join(format!(
            "rustik-servers-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let directory = Directory::load(&path).unwrap();
        assert_eq!(
            directory.network_for("IRC.Libera.chat", 6697, true),
            Some("Libera.Chat")
        );
        assert_eq!(directory.network_for("irc.libera.chat", 6697, false), None);
        for name in ["Libera.Chat", "libera", "LIBERA.CHAT"] {
            assert_eq!(
                directory.lookup(name).unwrap(),
                Some(Endpoint::parse("ircs://irc.libera.chat:6697").unwrap())
            );
        }
        let stale = Directory::load(&path).unwrap();
        directory.command("add Démo irc://plain.example").unwrap();
        assert!(stale.command("remove Libera.Chat").is_err());
        Directory::load(&path)
            .unwrap()
            .command("add démo ircs://secure.example")
            .unwrap();
        let d = Directory::load(&path).unwrap();
        assert_eq!(d.lookup("DÉMO").unwrap().unwrap().host, "secure.example");
        assert_eq!(d.command("show Démo").unwrap().len(), 2);
        Directory::load(&path)
            .unwrap()
            .command("remove Démo")
            .unwrap();
        assert!(
            Directory::load(&path)
                .unwrap()
                .lookup("Démo")
                .unwrap()
                .is_none()
        );
        fs::write(&path, "bad json").unwrap();
        assert!(Directory::load(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "bad json");
        fs::remove_file(path.with_extension("json.lock")).unwrap();
        fs::remove_file(path).unwrap();
    }
}
