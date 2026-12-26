mod export;
mod status;
use crate::{chat::Chat, session::Session, style::*, theme::Theme};
use crossterm::{
    cursor::{Hide, Show},
    event::{
        DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
    },
    execute,
    style::ResetColor,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    Frame, Terminal as Screen,
    backend::CrosstermBackend,
    layout::{
        Constraint::{Length, Min},
        Layout,
    },
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph, Tabs},
};
use std::io::{self, Stdout, stdout};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

fn restore() {
    let _ = execute!(
        stdout(),
        ResetColor,
        Show,
        DisableBracketedPaste,
        LeaveAlternateScreen
    );
    let _ = terminal::disable_raw_mode();
}

pub struct Terminal {
    pub export: Option<export::Dialog>,
    screen: Screen<CrosstermBackend<Stdout>>,
    cursor: usize,
    status: status::Window,
}

impl Drop for Terminal {
    fn drop(&mut self) {
        restore();
    }
}

impl Terminal {
    pub fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            hook(info);
        }));
        let result = (|| {
            execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste, Hide)?;
            Ok(Self {
                export: None,
                screen: Screen::new(CrosstermBackend::new(stdout()))?,
                cursor: 0,
                status: status::Window::default(),
            })
        })();
        if result.is_err() {
            restore();
        }
        result
    }

    pub fn draw(&mut self, session: &Session) -> io::Result<()> {
        let c = &session.chat;
        let theme = &session.themes.current;
        self.cursor = self.cursor.min(c.current().draft.len());
        self.screen.draw(|f| {
            if c.status.open {
                self.status.draw(f, c, theme, session.connection_info());
            } else {
                render(f, c, theme, session.host(), session.status(), self.cursor);
            }
            if let Some(dialog) = &mut self.export {
                dialog.draw(f, theme);
            }
        })?;
        Ok(())
    }

    pub fn switch(&mut self, c: &Chat) {
        self.cursor = c.current().draft.len();
        if !c.status.open {
            self.status = status::Window::default();
        }
    }

    pub fn event(&mut self, c: &mut Chat, event: Event) -> Option<String> {
        if let Some(dialog) = &mut self.export {
            if dialog.closed(event) {
                self.export = None;
            }
            return None;
        }
        let key = match event {
            Event::Paste(s) if !c.status.open => {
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
                KeyCode::Char('u') if !c.status.open => {
                    c.current_mut().draft.clear();
                    self.cursor = 0;
                }
                KeyCode::Char('l') => {
                    // Invalidate the previous frame without querying the cursor
                    // while the asynchronous input stream owns terminal reads.
                    self.screen.swap_buffers();
                }
                _ => {}
            }
            return None;
        }
        if key.code == KeyCode::F(2) {
            c.status.open = !c.status.open;
            self.status = status::Window::default();
            return None;
        }
        if c.status.open {
            match key.code {
                KeyCode::Esc | KeyCode::Tab | KeyCode::BackTab | KeyCode::Enter => {
                    c.status.open = false;
                    self.status = status::Window::default();
                }
                KeyCode::Char('/') if c.current().draft.is_empty() => {
                    c.status.open = false;
                    self.status = status::Window::default();
                    c.current_mut().draft.push('/');
                    self.cursor = 1;
                }
                code => self.status.navigate(code),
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

fn bar(theme: &Theme, color: u32, text: &str) -> Paragraph<'static> {
    Paragraph::new(clean(text)).style(Style::default().bg(rgb(theme.panel)).fg(rgb(color)))
}

fn tabs(chat: &Chat, theme: &Theme) -> Tabs<'static> {
    let labels = chat
        .buffers
        .iter()
        .enumerate()
        .cycle()
        .skip(chat.active)
        .take(chat.buffers.len())
        .map(|(i, b)| {
            let name = if i == 0 {
                "server".into()
            } else {
                clean(&b.name)
            };
            let unread = if b.unread > 0 {
                format!(" +{}", b.unread)
            } else {
                String::new()
            };
            let color = if b.unread > 0 {
                theme.alert
            } else {
                theme.muted
            };
            Line::styled(
                format!("{i} {name}{unread}"),
                Style::default().fg(rgb(color)),
            )
        });
    Tabs::new(labels).select(0).divider(" ").highlight_style(
        Style::default()
            .bg(rgb(theme.accent))
            .fg(rgb(theme.base))
            .add_modifier(Modifier::BOLD),
    )
}

fn render(f: &mut Frame, c: &Chat, theme: &Theme, host: &str, transport: &str, cursor: usize) {
    let area = f.area();
    if area.height < 6 || area.width == 0 {
        return;
    }
    let [header, tabbar, detailbar, log, help, input] = Layout::vertical([
        Length(1),
        Length(1),
        Length(1),
        Min(1),
        Length(1),
        Length(1),
    ])
    .areas(area);
    f.render_widget(
        Block::default().style(Style::default().bg(rgb(theme.base)).fg(rgb(theme.ink))),
        area,
    );
    let w = usize::from(area.width) - 1;
    let b = c.current();
    let network = c.features.get("NETWORK", host);
    let status = if matches!(transport, "offline" | "connecting") {
        ""
    } else if !c.login.ready {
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
    let detail = if transport == "offline" {
        " /servers   /connect [network or URL]   /reconnect   /help   /quit".into()
    } else if transport == "connecting" {
        " /disconnect to cancel   /quit to exit".into()
    } else if b.joined {
        let modes = b.modes.keys().collect::<String>();
        format!(" {} people   +{}   {}", b.users.len(), modes, b.topic)
    } else if c.active == 0 {
        format!(" {host}   ·   /join #channel   /query nick   /help")
    } else {
        format!(" {}", b.name)
    };
    f.render_widget(
        bar(
            theme,
            if transport == "PLAINTEXT" {
                theme.alert
            } else {
                theme.accent
            },
            &head,
        ),
        header,
    );
    f.render_widget(tabs(c, theme), tabbar);
    f.render_widget(bar(theme, theme.ink, &detail), detailbar);
    let available = usize::from(log.height);
    let mut history = vec![];
    let gutter = if w > 45 {
        21
    } else if w > 18 {
        10
    } else {
        0
    };
    for entry in b.log.iter().rev().skip(b.scroll) {
        let lines = wrap(&entry.body, w - gutter, theme);
        let sender = clip(
            &entry.sender,
            gutter.saturating_sub(if gutter == 21 { 8 } else { 2 }),
        );
        let clock = if gutter == 21 {
            format!("{} ", clip(&entry.time, 5))
        } else {
            String::new()
        };
        let color = if entry.sender == c.nick {
            theme.accent
        } else if entry.sender == "error" {
            theme.alert
        } else {
            theme.nick
        };
        let pad = gutter.saturating_sub(sender.width() + if gutter == 21 { 6 } else { 0 });
        for (idx, line) in lines.into_iter().enumerate().rev() {
            let mut row = if idx == 0 {
                Line::from(vec![
                    Span::styled(clock.clone(), Style::default().fg(rgb(theme.muted))),
                    Span::styled(sender.clone(), Style::default().fg(rgb(color))),
                    Span::raw(" ".repeat(pad)),
                ])
            } else {
                Line::raw(" ".repeat(gutter))
            };
            row.spans.extend(line.spans);
            history.push(row);
            if history.len() == available {
                break;
            }
        }
        if history.len() == available {
            break;
        }
    }
    history.reverse();
    let mut viewport = log;
    viewport.height = history.len() as u16;
    viewport.y = log.bottom() - viewport.height;
    f.render_widget(Paragraph::new(history), viewport);
    let hints = if b.scroll > 0 {
        format!(" ↑ {} messages back   PgDn to resume", b.scroll)
    } else {
        " F2  status    Tab  switch    PgUp  history    /help  commands    Ctrl+C  quit".into()
    };
    f.render_widget(
        bar(
            theme,
            if b.scroll > 0 {
                theme.alert
            } else {
                theme.muted
            },
            &hints,
        ),
        help,
    );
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
    let x = (left + prompt.width()) as u16;
    let draft = Line::from(vec![
        Span::styled(prompt, Style::default().fg(rgb(theme.accent))),
        Span::raw(clip(&b.draft[start..], budget)),
    ]);
    f.render_widget(draft, input);
    f.set_cursor_position((input.x + x, input.y));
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
    fn switching_theme_repaints_existing_messages() {
        let mut chat = Chat::new("nick", Login::default());
        chat.info("hello");
        let mut screen = Screen::new(ratatui::backend::TestBackend::new(80, 10)).unwrap();
        for data in crate::theme::STARTERS {
            let theme = Theme::parse(data).unwrap();
            screen
                .draw(|f| render(f, &chat, &theme, "server", "offline", 0))
                .unwrap();
            let buffer = screen.backend().buffer();
            assert_eq!(buffer[(1, 0)].fg, rgb(theme.accent));
            assert_eq!(buffer[(1, 0)].bg, rgb(theme.panel));
            let body = &buffer[(21, 7)];
            assert_eq!(body.symbol(), "h");
            assert_eq!(body.fg, rgb(theme.ink));
            assert_eq!(body.bg, rgb(theme.base));
        }
    }

    #[test]
    fn no_escape_injection_and_tiny_windows() {
        let mut chat = Chat::new("nick", Login::default());
        chat.info("hello \x1b]0;pwned\x07界🌐");
        chat.current_mut().draft = "long draft 界".into();
        let pos = chat.current().draft.len();
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        for width in [1, 9, 30, 60, 130] {
            let backend = ratatui::backend::TestBackend::new(width, 14);
            let mut screen = Screen::new(backend).unwrap();
            screen
                .draw(|f| {
                    render(
                        f,
                        &chat,
                        &theme,
                        "server\x1b[5m",
                        "TLS 1.3 X25519MLKEM768",
                        pos,
                    )
                })
                .unwrap();
            assert!(screen.get_cursor_position().unwrap().x < width);
            let cells = screen.backend().buffer().content();
            assert!(cells.iter().all(|cell| !cell.symbol().contains('\x1b')));
        }
    }
}
