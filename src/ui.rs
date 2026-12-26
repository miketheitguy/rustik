use crate::{chat::Chat, style::*};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{
        DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
    },
    execute, queue,
    style::Print,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::io::{self, Write, stdout};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

fn restore() {
    let _ = execute!(
        stdout(),
        Print(RESET),
        Show,
        DisableBracketedPaste,
        LeaveAlternateScreen
    );
    let _ = terminal::disable_raw_mode();
}

pub struct Terminal {
    previous: Vec<String>,
    cursor: usize,
}

impl Drop for Terminal {
    fn drop(&mut self) {
        restore();
    }
}

impl Terminal {
    pub fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let term = Self {
            previous: vec![],
            cursor: 0,
        };
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            hook(info);
        }));
        execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste, Hide)?;
        Ok(term)
    }

    pub fn draw(&mut self, c: &Chat, host: &str, tls: &str) -> io::Result<()> {
        let (width, height) = terminal::size()?;
        if width == 0 || height < 6 {
            return Ok(());
        }
        self.cursor = self.cursor.min(c.current().draft.len());
        let (lines, x) = frame(c, host, tls, self.cursor, width.into(), height.into());
        let mut out = stdout().lock();
        queue!(out, Hide)?;
        for (i, line) in lines.iter().enumerate() {
            if self.previous.get(i) != Some(line) {
                queue!(
                    out,
                    MoveTo(0, i as u16),
                    Print(line),
                    Clear(ClearType::UntilNewLine),
                    Print(RESET)
                )?;
            }
        }
        self.previous = lines;
        queue!(out, MoveTo(x as u16, height - 1), Show)?;
        out.flush()
    }

    pub fn switch(&mut self, c: &Chat) {
        self.cursor = c.current().draft.len();
    }

    pub fn event(&mut self, c: &mut Chat, event: Event) -> Option<String> {
        let key = match event {
            Event::Resize(..) => {
                self.previous.clear();
                return None;
            }
            Event::Paste(s) => {
                let text = clean(&s.replace(['\n', '\r', '\t'], " "));
                if c.current().draft.len() + text.len() <= 8192 {
                    c.current_mut().draft.insert_str(self.cursor, &text);
                    self.cursor += text.len();
                } else {
                    c.info("Paste exceeds 8192 bytes");
                }
                return None;
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => key,
            _ => return None,
        };
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c' | 'q') => return Some("/quit".into()),
                KeyCode::Char('u') => {
                    c.current_mut().draft.clear();
                    self.cursor = 0;
                }
                KeyCode::Char('l') => self.previous.clear(),
                _ => {}
            }
            return None;
        }
        match key.code {
            KeyCode::Enter => {
                self.cursor = 0;
                let line = std::mem::take(&mut c.current_mut().draft);
                if !line.is_empty() {
                    return Some(line);
                }
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let n = c.buffers.len();
                let delta = if key.code == KeyCode::Tab { 1 } else { n - 1 };
                c.select((c.active + delta) % n);
                self.switch(c);
            }
            KeyCode::PageUp => {
                c.current_mut().scroll =
                    (c.current().scroll + 8).min(c.current().log.len().saturating_sub(1))
            }
            KeyCode::PageDown => c.current_mut().scroll = c.current().scroll.saturating_sub(8),
            code => edit(&mut c.current_mut().draft, &mut self.cursor, code),
        }
        None
    }
}

fn edit(s: &mut String, pos: &mut usize, key: KeyCode) {
    let prev = s[..*pos]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(i, _)| i);
    let next = *pos + s[*pos..].graphemes(true).next().map_or(0, str::len);
    match key {
        KeyCode::Home => *pos = 0,
        KeyCode::End => *pos = s.len(),
        KeyCode::Left => *pos = prev,
        KeyCode::Right => *pos = next,
        KeyCode::Backspace => {
            s.drain(prev..*pos);
            *pos = prev;
        }
        KeyCode::Delete => {
            s.drain(*pos..next);
        }
        KeyCode::Char(c) if !c.is_control() && s.len() + c.len_utf8() <= 8192 => {
            s.insert(*pos, c);
            *pos += c.len_utf8();
        }
        _ => {}
    }
}

fn bar(color: u32, text: &str, w: usize) -> String {
    format!("{}{}{}", bg(PANEL), fg(color), clip(text, w))
}

fn tabs(chat: &Chat, w: usize) -> String {
    let mut s = bg(BASE);
    let mut used = 0;
    for (i, b) in chat
        .buffers
        .iter()
        .enumerate()
        .cycle()
        .skip(chat.active)
        .take(chat.buffers.len())
    {
        let name = if i == 0 { "server" } else { &b.name };
        let unread = if b.unread > 0 {
            format!(" +{}", b.unread)
        } else {
            String::new()
        };
        let label = clip(&format!(" {i} {name}{unread} "), w - used);
        let color = if i == chat.active {
            MINT
        } else if b.unread > 0 {
            GOLD
        } else {
            MUTED
        };
        s += &fg(color);
        s += &label;
        used += label.width();
        if used >= w {
            break;
        }
    }
    s
}

fn frame(
    c: &Chat,
    host: &str,
    transport: &str,
    cursor: usize,
    width: usize,
    height: usize,
) -> (Vec<String>, usize) {
    let w = width.saturating_sub(1);
    let b = c.current();
    let network = c.features.get("NETWORK", host);
    let status = if !c.login.ready {
        "registering"
    } else if c.away {
        "away"
    } else {
        "online"
    };
    let head = format!(
        " rustik   /   {network}   ·   {transport}   ·   {}   {status}",
        c.nick
    );
    let detail = if b.joined {
        let modes = b.modes.keys().collect::<String>();
        format!(" {} people   +{}   {}", b.users.len(), modes, b.topic)
    } else if c.active == 0 {
        format!(" {host}   ·   /join #channel   /query nick   /help")
    } else {
        format!(" {}", b.name)
    };
    let mut rows = vec![bar(MINT, &head, w), tabs(c, w), bar(INK, &detail, w)];
    let available = height - 5;
    let mut history = vec![];
    let gutter = if w > 45 {
        21
    } else if w > 18 {
        10
    } else {
        0
    };
    for entry in b.log.iter().rev().skip(b.scroll) {
        let mut lines = wrap(&entry.body, w - gutter);
        let sender = clip(
            &entry.sender,
            gutter.saturating_sub(if gutter == 21 { 8 } else { 2 }),
        );
        let clock = if gutter == 21 {
            format!("{}{} ", fg(MUTED), clip(&entry.time, 5))
        } else {
            String::new()
        };
        let color = if entry.sender == c.nick {
            MINT
        } else if entry.sender == "error" {
            GOLD
        } else {
            SKY
        };
        let pad = gutter.saturating_sub(sender.width() + if gutter == 21 { 6 } else { 0 });
        let label = format!("{clock}{}{sender}{}", fg(color), " ".repeat(pad));
        for (idx, line) in lines.drain(..).enumerate().rev() {
            let prefix = if idx == 0 {
                label.clone()
            } else {
                " ".repeat(gutter)
            };
            history.push(format!("{}{prefix}{line}{}", bg(BASE), bg(BASE)));
            if history.len() == available {
                break;
            }
        }
        if history.len() == available {
            break;
        }
    }
    rows.resize(height - 2 - history.len(), bg(BASE));
    rows.extend(history.into_iter().rev());
    let hints = if b.scroll > 0 {
        format!(" ↑ {} messages back   PgDn to resume", b.scroll)
    } else {
        " Tab  switch     PgUp  history     /help  commands     Ctrl+C  quit".into()
    };
    rows.push(bar(if b.scroll > 0 { GOLD } else { MUTED }, &hints, w));
    let prompt = clip(&format!(" {} › ", c.nick), w / 2);
    let budget = w - prompt.width();
    let mut left = 0;
    let mut start = cursor;
    for (i, g) in b.draft[..cursor].grapheme_indices(true).rev() {
        if left + g.width() > budget {
            break;
        }
        start = i;
        left += g.width();
    }
    rows.push(format!(
        "{}{}{prompt}{}{}",
        bg(BASE),
        fg(MINT),
        fg(INK),
        clip(&b.draft[start..], budget)
    ));
    (rows, left + prompt.width())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;
    #[test]
    fn edits_whole_graphemes() {
        let mut s = "a👨‍👩‍👧e\u{301}".to_string();
        let mut pos = s.len();
        edit(&mut s, &mut pos, KeyCode::Left);
        edit(&mut s, &mut pos, KeyCode::Backspace);
        assert_eq!(s, "ae\u{301}");
        assert_eq!(pos, 1);
        edit(&mut s, &mut pos, KeyCode::Delete);
        assert_eq!(s, "a");
    }

    #[test]
    fn no_escape_injection_and_tiny_windows() {
        let mut chat = Chat::new("nick", Login::default());
        chat.info("hello \x1b]0;pwned\x07界🌐");
        chat.current_mut().draft = "long draft 界".into();
        let pos = chat.current().draft.len();
        for width in [1, 9, 30, 60, 130] {
            let (lines, col) = frame(
                &chat,
                "server\x1b[5m",
                "TLS 1.3 X25519MLKEM768",
                pos,
                width,
                14,
            );
            assert_eq!(lines.len(), 14);
            assert!(col < width);
            assert!(!lines.concat().contains("\x1b]"));
            assert!(!lines.concat().contains("\x1b[5m"));
        }
    }
}
