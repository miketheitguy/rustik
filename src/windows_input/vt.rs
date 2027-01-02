//! With virtual terminal input enabled ConPTY preserves paste boundaries.
//! It also reports navigation and pointer input as VT sequences.
use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const END: &str = "\x1b[201~";
const ESC_WAIT: Duration = Duration::from_millis(55);

struct Paste {
    text: Zeroizing<String>,
    matched: usize,
}

impl Paste {
    fn append(&mut self, ch: char) {
        // Retain at most one scalar over the draft limit so both input
        // handlers can reject the whole paste. Drain through the closing tag.
        if self.text.len() <= 8192 {
            self.text.push(ch);
        }
    }

    fn push(&mut self, ch: char) -> bool {
        if self.matched > 0 && ch as u32 != u32::from(END.as_bytes()[self.matched]) {
            for c in END[..self.matched].chars() {
                self.append(c);
            }
            self.matched = 0;
        }
        if ch as u32 == u32::from(END.as_bytes()[self.matched]) {
            self.matched += 1;
        } else {
            self.append(ch);
        }
        self.matched == END.len()
    }
}

#[derive(Default)]
pub(super) struct Decoder {
    high: Option<u16>,
    seq: String,
    since: Option<Instant>,
    paste: Option<Paste>,
}

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

impl Decoder {
    pub(super) fn pasting(&self) -> bool {
        self.paste.is_some()
    }

    pub(super) fn idle(&mut self) -> Option<Event> {
        if self.since.is_some_and(|t| t.elapsed() >= ESC_WAIT) {
            self.since = None;
            let escape = self.seq == "\x1b";
            self.seq.clear();
            return escape.then(|| key(KeyCode::Esc));
        }
        None
    }

    pub(super) fn unit(&mut self, unit: u16) -> Option<Event> {
        let ch = match unit {
            0xd800..=0xdbff => {
                self.high = Some(unit);
                return None;
            }
            0xdc00..=0xdfff => char::decode_utf16([self.high.take()?, unit]).next()?.ok()?,
            n => {
                self.high = None;
                char::from_u32(n.into())?
            }
        };
        if let Some(paste) = &mut self.paste {
            if !paste.push(ch) {
                return None;
            }
            let mut paste = self.paste.take()?;
            return Some(Event::Paste(std::mem::take(&mut *paste.text)));
        }
        if ch == '\x1b' {
            self.seq.clear();
            self.seq.push(ch);
            self.since = Some(Instant::now());
            return None;
        }
        if self.seq == "\x1b" && !matches!(ch, '[' | 'O') {
            // Alt+printable or a quickly followed Escape.
            self.seq.clear();
            self.since = None;
        }
        if !self.seq.is_empty() {
            self.seq.push(ch);
            if !ch.is_ascii() || self.seq.len() > 40 {
                self.seq.clear();
                self.since = None;
                return None;
            }
            if self.seq.len() == 2 || !('@'..='~').contains(&ch) {
                self.since = Some(Instant::now());
                return None;
            }
            self.since = None;
            let event = match &self.seq[2..] {
                "200~" => {
                    self.paste = Some(Paste {
                        text: Zeroizing::new(String::with_capacity(8196)),
                        matched: 0,
                    });
                    None
                }
                s if s.starts_with('<') => mouse(s),
                s => navigation(s),
            };
            self.seq.clear();
            return event;
        }
        Some(match ch {
            '\r' | '\n' => key(KeyCode::Enter),
            '\t' => key(KeyCode::Tab),
            '\x08' | '\x7f' => key(KeyCode::Backspace),
            '\x01'..='\x1a' => Event::Key(KeyEvent::new(
                KeyCode::Char((ch as u8 + b'a' - 1) as char),
                KeyModifiers::CONTROL,
            )),
            c if !c.is_control() => key(KeyCode::Char(c)),
            _ => return None,
        })
    }
}

fn navigation(seq: &str) -> Option<Event> {
    if matches!(seq, "1;5A" | "1;5B") {
        let code = if seq.ends_with('A') {
            KeyCode::Up
        } else {
            KeyCode::Down
        };
        return Some(Event::Key(KeyEvent::new(code, KeyModifiers::CONTROL)));
    }
    Some(key(match seq {
        "A" => KeyCode::Up,
        "B" => KeyCode::Down,
        "C" => KeyCode::Right,
        "D" => KeyCode::Left,
        "H" | "1~" | "7~" => KeyCode::Home,
        "F" | "4~" | "8~" => KeyCode::End,
        "3~" => KeyCode::Delete,
        "5~" => KeyCode::PageUp,
        "6~" => KeyCode::PageDown,
        "Z" => KeyCode::BackTab,
        "Q" | "12~" => KeyCode::F(2),
        "R" | "13~" => KeyCode::F(3),
        "S" | "14~" => KeyCode::F(4),
        _ => return None,
    }))
}

fn mouse(seq: &str) -> Option<Event> {
    use MouseEventKind::*;
    let release = seq.ends_with('m');
    let mut fields = seq.strip_prefix('<')?.strip_suffix(['M', 'm'])?.split(';');
    let code = fields.next()?.parse::<u8>().ok()?;
    let column = fields.next()?.parse::<u16>().ok()?.checked_sub(1)?;
    let row = fields.next()?.parse::<u16>().ok()?.checked_sub(1)?;
    if fields.next().is_some() || code & 0x1c != 0 {
        return None;
    }
    let kind = match (code, release) {
        (0, false) => Down(MouseButton::Left),
        (0, true) => Up(MouseButton::Left),
        (32, false) => Drag(MouseButton::Left),
        (64, false) => ScrollUp,
        (65, false) => ScrollDown,
        _ => return None,
    };
    Some(Event::Mouse(MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn feed(d: &mut Decoder, s: &str) -> Vec<Event> {
        s.encode_utf16().filter_map(|u| d.unit(u)).collect()
    }
    #[test]
    fn incomplete_navigation_expires_without_swallowing_input() {
        for prefix in ["\x1b[", "\x1bO", "\x1b[1;"] {
            let mut d = Decoder::default();
            assert!(feed(&mut d, prefix).is_empty());
            assert!(d.since.is_some());
            d.since = Some(Instant::now() - ESC_WAIT);
            assert_eq!(d.idle(), None);
            assert_eq!(feed(&mut d, "x"), [key(KeyCode::Char('x'))]);
        }
    }
    #[test]
    fn fragmented_paste_keeps_controls_as_data() {
        let mut d = Decoder::default();
        for chunk in ["\x1b[20", "0~🌐\r\n", "\x03/quit\t界\x1b[20", "x\x1b[201"] {
            assert!(feed(&mut d, chunk).is_empty());
            assert_eq!(d.idle(), None);
        }
        assert_eq!(
            feed(&mut d, "~\r"),
            [
                Event::Paste("🌐\r\n\x03/quit\t界\x1b[20x".into()),
                key(KeyCode::Enter)
            ]
        );
    }
    #[test]
    fn oversized_paste_drains_through_the_end_before_resuming() {
        let mut d = Decoder::default();
        assert!(feed(&mut d, "\x1b[200~").is_empty());
        assert!(feed(&mut d, &"界".repeat(10000)).is_empty());
        let events = feed(&mut d, "\r/quit\r\x1b[201~x");
        assert!(matches!(events.first(),Some(Event::Paste(s)) if (8193..=8196).contains(&s.len())));
        assert_eq!(events[1..], [key(KeyCode::Char('x'))]);
    }
    #[test]
    fn arrows_mouse_selection_and_standalone_escape() {
        let mut d = Decoder::default();
        assert_eq!(
            feed(&mut d, "\x1b[A\x1b[B\x1b[1;5A\x1b[1;5B"),
            [
                key(KeyCode::Up),
                key(KeyCode::Down),
                Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::CONTROL)),
                Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::CONTROL)),
            ]
        );
        assert_eq!(
            feed(&mut d, "\x1bOR\x1b[13~\x1b[Z\x1b[D\x1b[5~"),
            [
                key(KeyCode::F(3)),
                key(KeyCode::F(3)),
                key(KeyCode::BackTab),
                key(KeyCode::Left),
                key(KeyCode::PageUp)
            ]
        );
        assert_eq!(
            feed(&mut d, "\x1b[<64;5;6M"),
            [Event::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: 4,
                row: 5,
                modifiers: KeyModifiers::NONE,
            })]
        );
        assert!(feed(&mut d, "\x1b[<4;5;6M\x1b[<64;0;1M\x1b").is_empty());
        d.since = Some(Instant::now() - ESC_WAIT);
        assert_eq!(d.idle(), Some(key(KeyCode::Esc)));
        assert_eq!(d.idle(), None);
    }
}
