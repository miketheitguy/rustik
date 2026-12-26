use super::*;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rustik-themes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn open(&self, name: &str) -> (Themes, Vec<String>) {
        Themes::open(Ok(self.0.clone()), name).unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn starters_and_user_files_follow_the_same_rules() {
    let root = Sandbox::new();
    let (mut themes, warnings) = root.open("dUsK");
    assert!(warnings.is_empty());
    assert_eq!(themes.current.name, "Dusk");
    let dir = root.0.join("themes");
    assert_eq!(themes.command("path").unwrap()[0], dir.to_string_lossy());
    assert_eq!(themes.available.len(), 5);
    for data in STARTERS {
        let t = Theme::parse(data).unwrap();
        assert!(t.min_contrast() >= 4.5);
        assert_eq!(
            fs::read_to_string(dir.join(format!("{}.json", t.name))).unwrap(),
            *data
        );
        assert_eq!(themes.available[&t.name.to_lowercase()], t);
    }
    let path = dir.join("Dusk.json");
    let original = fs::read_to_string(&path).unwrap();
    let modified = original.replace("#F6A4D5", "#1c162B");
    fs::write(&path, &modified).unwrap();
    assert!(themes.command("validate dusk").unwrap()[0].contains("low contrast"));
    assert_eq!(themes.current.accent, 0xf6a4d5);
    themes.command("reload").unwrap();
    assert_eq!(themes.current.accent, 0x1c162b);
    themes.command("export dUsK Café").unwrap();
    assert!(themes.command("export Paper CAFÉ").is_err());
    assert!(themes.command("export Dusk ../escape").is_err());
    assert!(!root.0.join("escape.json").exists());
    let (mut restarted, warnings) = root.open("café");
    assert!(warnings.is_empty());
    assert_eq!(fs::read_to_string(path).unwrap(), modified);
    assert_eq!(restarted.current.name, "Café");
    assert_eq!(restarted.current.accent, 0x1c162b);
    assert!(restarted.command("").unwrap().join(" ").contains("Café"));
    restarted.command("export Harbor").unwrap();
    assert!(dir.join("Harbor-copy.json").is_file());
    restarted.command("Ember").unwrap();
    assert!(restarted.command("missing").is_err());
    assert_eq!(restarted.current.name, "Ember");
}

#[test]
fn invalid_files_leave_other_themes_and_active_colors_intact() {
    let root = Sandbox::new();
    let (mut themes, _) = root.open("Harbor");
    let dir = root.0.join("themes");
    let before = themes.current.clone();
    fs::write(dir.join("Harbor.json"), [0xff, 0xfe]).unwrap();
    fs::write(dir.join("large.json"), vec![b' '; MAX_BYTES as usize + 1]).unwrap();
    fs::write(dir.join("z.json"), STARTERS[1].replace("Dusk", "dusk")).unwrap();
    let rows = themes.command("reload").unwrap().join(" ");
    for text in ["Harbor.json", "16 KiB", "Duplicate", "Keeping last working"] {
        assert!(rows.contains(text), "{rows}");
    }
    assert_eq!(themes.current, before);
    themes.command("Paper").unwrap();
    let (restarted, warnings) = root.open("Harbor");
    assert!(!warnings.is_empty());
    assert_eq!(restarted.current, before);
    assert_eq!(fs::read(dir.join("Harbor.json")).unwrap(), [0xff, 0xfe]);
}

#[test]
fn reject_invalid_names_json_and_colors() {
    for name in [
        "", "../a", "C:bad", r"x\y", "COM1", "NUL", "LPT³", "path", "Reload", "\x1b[2J",
    ] {
        assert!(check_name(name).is_err());
    }
    for invalid in [
        "#abcdef00",
        "#abcdefg",
        "#abc",
        "0f1926",
        "#+11111",
        "#abcdeg",
    ] {
        assert!(Theme::parse(&STARTERS[0].replace("#0F1926", invalid)).is_err());
    }
    assert!(Theme::parse(&STARTERS[0].replace("Base", "X")).is_err());
    assert!(Theme::parse(&STARTERS[0].replace('{', r#"{"Extra":null,"#)).is_err());
    assert!(Theme::parse(&STARTERS[0].replace('{', r#"{"Name":"bad","#)).is_err());
    assert!(Theme::parse(&format!("\u{feff}{}", STARTERS[0])).is_ok());
}

#[test]
fn directory_limits_do_not_replace_the_working_catalog() {
    let root = Sandbox::new();
    let (mut themes, _) = root.open("Ember");
    for i in STARTERS.len()..MAX_FILES {
        fs::write(root.0.join(format!("themes/{i}.json")), "{}").unwrap();
    }
    assert!(themes.command("export Ember").is_err());
    fs::write(root.0.join("themes/extra.json"), "{}").unwrap();
    assert!(themes.command("reload").is_err());
    assert_eq!(themes.available.len(), 5);
    assert_eq!(themes.current.name, "Ember");
}

#[cfg(unix)]
#[test]
fn reject_linked_theme_files_and_directories() {
    use std::os::unix::fs::symlink;
    let root = Sandbox::new();
    let (mut themes, _) = root.open("Harbor");
    let dir = root.0.join("themes");
    symlink(dir.join("Paper.json"), dir.join("link.json")).unwrap();
    assert!(themes.command("reload").unwrap()[0].contains("links"));
    let other = Sandbox::new();
    symlink(&dir, other.0.join("themes")).unwrap();
    let (mut linked, warnings) = other.open("Harbor");
    assert!(!warnings.is_empty());
    assert!(linked.command("export Paper").is_err());
    assert!(!dir.join("Paper-copy.json").exists());
}
