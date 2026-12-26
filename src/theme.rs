//! Starter files and user themes share a single UTF-8 JSON format and parser.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

pub(crate) const STARTERS: &[&str] = &[
    include_str!("../themes/Harbor.json"),
    include_str!("../themes/Dusk.json"),
    include_str!("../themes/Ember.json"),
    include_str!("../themes/Glacier.json"),
    include_str!("../themes/Paper.json"),
];
const MAX_FILES: usize = 128;
const MAX_BYTES: u64 = 16 * 1024;

mod color {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
        let text = String::deserialize(d)?;
        let digits = text
            .strip_prefix('#')
            .filter(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| D::Error::custom("expected #RRGGBB"))?;
        u32::from_str_radix(digits, 16).map_err(D::Error::custom)
    }

    pub fn serialize<S: Serializer>(rgb: &u32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("#{rgb:06X}"))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Theme {
    pub name: String,
    #[serde(with = "color")]
    pub base: u32,
    #[serde(with = "color")]
    pub panel: u32,
    #[serde(with = "color")]
    pub ink: u32,
    #[serde(with = "color")]
    pub muted: u32,
    #[serde(with = "color")]
    pub accent: u32,
    #[serde(with = "color")]
    pub nick: u32,
    #[serde(with = "color")]
    pub alert: u32,
}

// Names are also used as filenames when exporting. Keep them portable.
pub fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.chars().count() <= 48
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-')),
        "Use 1–48 letters, numbers, underscores or hyphens for a theme name"
    );
    let lower = name.to_lowercase();
    let device = lower
        .strip_prefix("com")
        .or_else(|| lower.strip_prefix("lpt"));
    ensure!(
        !matches!(
            lower.as_str(),
            "aux" | "con" | "nul" | "prn" | "path" | "reload" | "validate" | "export"
        ) && !device.is_some_and(|n| matches!(
            n,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )),
        "Reserved theme name"
    );
    Ok(())
}

impl Theme {
    pub fn parse(data: &str) -> Result<Self> {
        let theme: Self = serde_json::from_str(data.strip_prefix('\u{feff}').unwrap_or(data))?;
        check_name(&theme.name)?;
        Ok(theme)
    }

    fn read(path: &Path) -> Result<Self> {
        let meta = plain_metadata(path)?;
        ensure!(meta.is_file(), "Expected a regular theme file");
        let mut data = String::new();
        fs::File::open(path)?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut data)?;
        ensure!(data.len() as u64 <= MAX_BYTES, "Theme exceeds 16 KiB");
        Self::parse(&data)
    }

    fn min_contrast(&self) -> f64 {
        [self.base, self.panel]
            .into_iter()
            .flat_map(|bg| {
                [self.ink, self.muted, self.accent, self.nick, self.alert]
                    .into_iter()
                    .map(move |fg| contrast(fg, bg))
            })
            .fold(f64::INFINITY, f64::min)
    }
}

fn plain_metadata(path: &Path) -> Result<fs::Metadata> {
    let meta = path.symlink_metadata()?;
    ensure!(!meta.is_symlink(), "Theme links are not allowed");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Theme reparse points are not allowed"
        );
    }
    Ok(meta)
}

fn check_dir(dir: &Path) -> Result<()> {
    let root = dir.parent().context("Missing theme parent")?;
    ensure!(
        plain_metadata(root)?.is_dir() && plain_metadata(dir)?.is_dir(),
        "Invalid theme directory"
    );
    Ok(())
}

fn seed(dir: &Path) -> Result<()> {
    let root = dir.parent().context("Missing theme parent")?;
    fs::create_dir_all(root)?;
    ensure!(plain_metadata(root)?.is_dir(), "Invalid data directory");
    fs::create_dir_all(dir)?;
    check_dir(dir)?;
    for data in STARTERS {
        let theme = Theme::parse(data)?;
        let path = dir.join(format!("{}.json", theme.name));
        match fs::File::create_new(path) {
            Ok(mut file) => file.write_all(data.as_bytes())?,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

type Palettes = BTreeMap<String, Theme>;

fn scan(dir: &Path) -> Result<(Palettes, Vec<String>)> {
    check_dir(dir)?;
    let mut paths = Vec::new();
    for (n, entry) in fs::read_dir(dir)?.enumerate() {
        ensure!(n < 1024, "Too many entries in the themes directory");
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("json"))
        {
            ensure!(
                paths.len() < MAX_FILES,
                "At most {MAX_FILES} theme files are supported"
            );
            paths.push(path);
        }
    }
    paths.sort();
    let mut themes = Palettes::new();
    let mut notices = vec![];
    for path in paths {
        let result = Theme::read(&path).and_then(|t| {
            let key = t.name.to_lowercase();
            ensure!(!themes.contains_key(&key), "Duplicate theme {}", t.name);
            themes.insert(key, t);
            Ok(())
        });
        if let Err(e) = result {
            let file = path.file_name().unwrap_or_default().to_string_lossy();
            let message = format!("Skipped {file} · {e}");
            notices.push(crate::style::clip(&message, 180));
        }
    }
    Ok((themes, notices))
}

pub struct Themes {
    dir: Option<PathBuf>,
    available: Palettes,
    pub current: Theme,
}

impl Themes {
    pub fn open(root: Result<PathBuf>, preferred: &str) -> Result<(Self, Vec<String>)> {
        let mut notices = vec![];
        let dir = match root {
            Ok(path) => Some(path.join("themes")),
            Err(e) => {
                notices.push(format!("Theme directory unavailable · {e}"));
                None
            }
        };
        let mut available = Palettes::new();
        if let Some(path) = &dir {
            if let Err(e) = seed(path) {
                notices.push(format!("Could not create starter themes · {e}"));
            }
            match scan(path) {
                Ok((themes, warnings)) => {
                    available = themes;
                    notices.extend(warnings);
                }
                Err(e) => notices.push(format!("Could not load themes · {e}")),
            }
        }
        // A broken or unwritable directory must not prevent startup.
        if available.is_empty() {
            for data in STARTERS {
                let starter = Theme::parse(data)?;
                available.insert(starter.name.to_lowercase(), starter);
            }
        }
        let current = if let Some(t) = available.get(&preferred.to_lowercase()) {
            t.clone()
        } else {
            notices.push(format!("Theme {preferred} unavailable · using Harbor"));
            available
                .entry("harbor".to_owned())
                .or_insert(Theme::parse(STARTERS[0])?)
                .clone()
        };
        Ok((
            Self {
                dir,
                available,
                current,
            },
            notices,
        ))
    }

    fn directory(&self) -> Result<&Path> {
        self.dir.as_deref().context("Theme directory unavailable")
    }

    pub fn lookup(&self, name: &str) -> Result<&Theme> {
        self.available
            .get(&name.to_lowercase())
            .context("Unknown theme. Use /theme to list themes")
    }

    pub fn command(&mut self, args: &str) -> Result<Vec<String>> {
        let words: Vec<_> = args.split_whitespace().collect();
        let Some(first) = words.first() else {
            let names = self
                .available
                .values()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>();
            let mut rows = vec![format!(
                "Current theme  {}   ·   /theme <name>",
                self.current.name
            )];
            rows.extend(names.chunks(8).map(|chunk| chunk.join(", ")));
            return Ok(rows);
        };
        match (first.to_lowercase().as_str(), &words[1..]) {
            ("path", []) => Ok(vec![crate::style::clean(
                &self.directory()?.display().to_string(),
            )]),
            ("reload", []) => {
                let (available, mut notices) = scan(self.directory()?)?;
                if let Some(t) = available.get(&self.current.name.to_lowercase()) {
                    self.current = t.clone();
                } else {
                    notices.push(format!(
                        "Keeping last working colors for {}",
                        self.current.name
                    ));
                }
                self.available = available;
                notices.push(format!(
                    "Loaded {} themes · active {}",
                    self.available.len(),
                    self.current.name
                ));
                Ok(notices)
            }
            ("validate", [name]) => {
                check_name(name)?;
                let (available, mut notices) = scan(self.directory()?)?;
                if let Some(t) = available.get(&name.to_lowercase()) {
                    let ratio = t.min_contrast();
                    let status = if ratio >= 4.5 { "OK" } else { "low contrast" };
                    notices.push(format!(
                        "{} · valid JSON · minimum contrast {ratio:.2}:1 ({status})",
                        t.name
                    ));
                } else {
                    notices.push(format!("No valid theme named {name}"));
                }
                Ok(notices)
            }
            ("export", [source] | [source, _]) => {
                let dir = self.directory()?;
                let mut copy = self
                    .available
                    .get(&source.to_lowercase())
                    .context("Unknown source theme")?
                    .clone();
                copy.name = words
                    .get(2)
                    .map_or_else(|| format!("{}-copy", copy.name), |name| name.to_string());
                check_name(&copy.name)?;
                let key = copy.name.to_lowercase();
                let (disk, skipped) = scan(dir)?;
                ensure!(
                    disk.len() + skipped.len() < MAX_FILES
                        && !disk.contains_key(&key)
                        && !self.available.contains_key(&key),
                    "Theme already exists or limit reached"
                );
                let path = dir.join(format!("{}.json", copy.name));
                let data = serde_json::to_string_pretty(&copy)?;
                fs::File::create_new(&path)?.write_all(data.as_bytes())?;
                let message = format!(
                    "Exported {}.json · edit it and use /theme reload",
                    copy.name
                );
                self.available.insert(key, copy);
                Ok(vec![message])
            }
            (name, []) if !matches!(name, "export" | "validate") => {
                self.current = self.lookup(name)?.clone();
                Ok(vec![])
            }
            _ => bail!("Use /theme [name | path | reload | validate name | export name [copy]]"),
        }
    }
}

fn contrast(fg: u32, bg: u32) -> f64 {
    let a = luminance(fg) + 0.05;
    let b = luminance(bg) + 0.05;
    a.max(b) / a.min(b)
}

fn luminance(rgb: u32) -> f64 {
    let channel = |shift: u32| {
        let v = f64::from((rgb >> shift) & 255) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
}

// Keep the sender's exact foreground. If it disappears into the theme,
// give just that run a contrasting background unless one was specified.
impl Theme {
    pub fn backdrop(&self, fg: u32) -> u32 {
        if contrast(fg, self.base) >= 4.5 {
            self.base
        } else if luminance(fg) + 0.05 >= (1.05_f64 * 0.05).sqrt() {
            0x000000
        } else {
            0xffffff
        }
    }
}

#[cfg(test)]
mod tests;
