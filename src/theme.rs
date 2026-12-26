//! Truecolor UI palettes. IRC's indexed colors are independent of the theme.
use anyhow::{Context, Result};

#[derive(Debug)]
pub struct Theme {
    pub name: &'static str,
    pub base: u32,
    pub panel: u32,
    pub ink: u32,
    pub muted: u32,
    pub accent: u32,
    pub nick: u32,
    pub alert: u32,
}

pub const DEFAULT: &Theme = &THEMES[0];

pub const THEMES: &[Theme] = &[
    Theme {
        name: "Harbor",
        base: 0x0f1926,
        panel: 0x192839,
        ink: 0xdbe5ef,
        muted: 0x869db5,
        accent: 0x59e4bf,
        nick: 0x83bdff,
        alert: 0xffc170,
    },
    Theme {
        name: "Dusk",
        base: 0x1c162b,
        panel: 0x302442,
        ink: 0xf0e7ff,
        muted: 0xb09dc8,
        accent: 0xf6a4d5,
        nick: 0xbfa6ff,
        alert: 0xffc888,
    },
    Theme {
        name: "Ember",
        base: 0x201915,
        panel: 0x382921,
        ink: 0xf6e6cd,
        muted: 0xb8a18e,
        accent: 0xffb263,
        nick: 0xb9d691,
        alert: 0xff9382,
    },
    Theme {
        name: "Glacier",
        base: 0x030911,
        panel: 0x102139,
        ink: 0xeaf6ff,
        muted: 0x8ba7c3,
        accent: 0x54e3ff,
        nick: 0x85aaff,
        alert: 0xff9aaf,
    },
    Theme {
        name: "Paper",
        base: 0xfffaf0,
        panel: 0xefe6d5,
        ink: 0x282735,
        muted: 0x6b6159,
        accent: 0x00665f,
        nick: 0x844059,
        alert: 0x974008,
    },
];

pub fn names() -> String {
    THEMES.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")
}

pub fn named(name: &str) -> Result<&'static Theme> {
    THEMES
        .iter()
        .find(|t| t.name.eq_ignore_ascii_case(name.trim()))
        .with_context(|| format!("Unknown theme. Choose from {}", names()))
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
        let a = luminance(fg) + 0.05;
        let b = luminance(self.base) + 0.05;
        if a.max(b) >= 4.5 * a.min(b) {
            self.base
        } else if a / 0.05 >= 1.05 / a {
            0x000000
        } else {
            0xffffff
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_contrast() {
        for t in THEMES {
            for bg in [t.base, t.panel] {
                for fg in [t.ink, t.muted, t.accent, t.nick, t.alert] {
                    let a = luminance(fg) + 0.05;
                    let b = luminance(bg) + 0.05;
                    assert!(
                        a.max(b) / a.min(b) >= 4.5,
                        "{} {fg:06x} on {bg:06x}",
                        t.name
                    );
                }
            }
        }
    }
}
