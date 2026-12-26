//! Translate IRC control codes to Ratatui spans, stripping other controls.
use crate::theme::Theme;
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub fn clip(s: &str, width: usize) -> String {
    let mut budget = width;
    clean(s)
        .graphemes(true)
        .take_while(|g| {
            if let Some(left) = budget.checked_sub(g.width()) {
                budget = left;
                true
            } else {
                false
            }
        })
        .collect()
}

pub const fn rgb(c: u32) -> Color {
    Color::Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

const PALETTE: [u32; 99] = [
    0xffffff, 0x000000, 0x00007f, 0x009300, 0xff0000, 0x7f0000, 0x9c009c, 0xfc7f00, 0xffff00,
    0x00fc00, 0x009393, 0x00ffff, 0x0000fc, 0xff00ff, 0x7f7f7f, 0xd2d2d2, 0x470000, 0x472100,
    0x474700, 0x324700, 0x004700, 0x00472c, 0x004747, 0x002747, 0x000047, 0x2e0047, 0x470047,
    0x47002a, 0x740000, 0x743a00, 0x747400, 0x517400, 0x007400, 0x007449, 0x007474, 0x004074,
    0x000074, 0x4b0074, 0x740074, 0x740045, 0xb50000, 0xb56300, 0xb5b500, 0x7db500, 0x00b500,
    0x00b571, 0x00b5b5, 0x0063b5, 0x0000b5, 0x7500b5, 0xb500b5, 0xb5006b, 0xff0000, 0xff8c00,
    0xffff00, 0xb2ff00, 0x00ff00, 0x00ffa0, 0x00ffff, 0x008cff, 0x0000ff, 0xa500ff, 0xff00ff,
    0xff0098, 0xff5959, 0xffb459, 0xffff71, 0xcfff60, 0x6fff6f, 0x65ffc9, 0x6dffff, 0x59b4ff,
    0x5959ff, 0xc459ff, 0xff66ff, 0xff59bc, 0xff9c9c, 0xffd39c, 0xffff9c, 0xe2ff9c, 0x9cff9c,
    0x9cffdb, 0x9cffff, 0x9cd3ff, 0x9c9cff, 0xdc9cff, 0xff9cff, 0xff94d3, 0x000000, 0x131313,
    0x282828, 0x363636, 0x4d4d4d, 0x656565, 0x818181, 0x9f9f9f, 0xbcbcbc, 0xe2e2e2, 0xffffff,
];

fn color(input: &mut &str, hex: bool) -> Option<u32> {
    let n = if hex {
        6
    } else {
        input.bytes().take(2).take_while(u8::is_ascii_digit).count()
    };
    let digits = input.get(..n)?;
    if n == 0 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(digits, if hex { 16 } else { 10 }).ok()?;
    *input = &input[n..];
    if hex {
        Some(value)
    } else {
        PALETTE.get(value as usize).copied()
    }
}

#[derive(Default)]
struct IrcStyle {
    fg: Option<u32>,
    bg: Option<u32>,
    flags: u8,
}

impl IrcStyle {
    fn style(&self, theme: &Theme) -> Style {
        let bg = self
            .bg
            .unwrap_or_else(|| self.fg.map_or(theme.base, |fg| theme.backdrop(fg)));
        let mut style = Style::default()
            .fg(rgb(self.fg.unwrap_or(theme.ink)))
            .bg(rgb(bg));
        for (bit, modifier) in [
            (1, Modifier::BOLD),
            (2, Modifier::ITALIC),
            (4, Modifier::UNDERLINED),
            (8, Modifier::CROSSED_OUT),
            (16, Modifier::REVERSED),
        ] {
            if self.flags & bit != 0 {
                style = style.add_modifier(modifier);
            }
        }
        style
    }

    fn control(&mut self, c: char, text: &mut &str) {
        match c {
            '\x0f' => *self = Self::default(),
            '\x02' => self.flags ^= 1,
            '\x1d' => self.flags ^= 2,
            '\x1f' => self.flags ^= 4,
            '\x1e' => self.flags ^= 8,
            '\x16' => self.flags ^= 16,
            '\x03' | '\x04' => {
                let before = text.len();
                self.fg = color(text, c == '\x04');
                if before == text.len() {
                    self.bg = None;
                } else if let Some(mut rest) = text.strip_prefix(',') {
                    let len = rest.len();
                    let value = color(&mut rest, c == '\x04');
                    if len != rest.len() {
                        self.bg = value;
                        *text = rest;
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn wrap<'a>(mut text: &'a str, width: usize, theme: &Theme) -> Vec<Line<'a>> {
    let mut style = IrcStyle::default();
    let mut line = Line::default();
    let mut lines = vec![];
    let mut used = 0;
    while !text.is_empty() {
        let n = text.find(char::is_control).unwrap_or(text.len());
        let mut start = 0;
        let run = &text[..n];
        for (i, g) in run.grapheme_indices(true) {
            let w = g.width();
            if used + w > width {
                if start < i {
                    line.push_span(Span::styled(&run[start..i], style.style(theme)));
                }
                if used > 0 {
                    lines.push(std::mem::take(&mut line));
                }
                start = i;
                used = 0;
            }
            if w > width {
                start = i + g.len();
                continue;
            }
            used += w;
        }
        if start < n {
            line.push_span(Span::styled(&run[start..], style.style(theme)));
        }
        text = &text[n..];
        if let Some(c) = text.chars().next() {
            text = &text[c.len_utf8()..];
            style.control(c, &mut text);
        }
    }
    lines.push(line);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_and_terminal_control() {
        assert_eq!(clip("a界😃", 4), "a界");
        assert_eq!(clean("x\x1b]52;c;test\x07\u{009b}"), "x]52;c;test");
        let lines = wrap(
            "\x04123456,00ffaa界界e\u{301}\x1b[2J",
            4,
            &Theme::parse(crate::theme::STARTERS[0]).unwrap(),
        );
        assert_eq!(lines[0].spans[0].style.fg, Some(Color::Rgb(18, 52, 86)));
        assert_eq!(lines[1].spans[0].style.bg, Some(Color::Rgb(0, 255, 170)));
        assert!(lines.iter().all(|l| !l.to_string().contains('\x1b')));
    }
    #[test]
    fn light_theme_preserves_irc_colors_and_reset() {
        let paper = &Theme::parse(include_str!("../themes/Paper.json")).unwrap();
        let lines = wrap("\x0459e4bf界\x04abcdef,123456ä\x0f!", 40, paper);
        let spans = &lines[0].spans;
        assert_eq!(spans[0].style.fg, Some(rgb(0x59e4bf)));
        assert_eq!(spans[0].style.bg, Some(rgb(0)));
        assert_eq!(spans[1].style.fg, Some(rgb(0xabcdef)));
        assert_eq!(spans[1].style.bg, Some(rgb(0x123456)));
        assert_eq!(spans[2].style.fg, Some(rgb(paper.ink)));
        assert_eq!(spans[2].style.bg, Some(rgb(paper.base)));
    }

    #[test]
    fn decimal_and_toggles() {
        let lines = wrap(
            "\x0304,hello\x02bold\x02\x0f!",
            60,
            &Theme::parse(crate::theme::STARTERS[0]).unwrap(),
        );
        let spans = &lines[0].spans;
        assert_eq!(spans[0].style.fg, Some(Color::Rgb(255, 0, 0)));
        assert_eq!(spans[0].content, ",hello");
        assert_eq!(spans[1].content, "bold");
        assert!(spans[1].style.add_modifier.contains(Modifier::BOLD));
        assert!(!spans[2].style.add_modifier.contains(Modifier::BOLD));
    }
}
