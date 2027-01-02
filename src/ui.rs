mod export;
mod history;
pub(crate) mod networks;
mod nicklist;
mod pointer;
mod status;
mod topic;
use crate::{chat::Chat, session::Session, style::*, theme::Theme};
#[cfg(windows)]
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::{
    cursor::{Hide, Show},
    event::{
        DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
    },
    execute,
    style::ResetColor,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use pointer::{Pane, Pointer, View};
use ratatui::{
    Frame, Terminal as Screen,
    backend::CrosstermBackend,
    layout::{
        Constraint::{Length, Min},
        Layout, Rect,
    },
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph, Tabs},
};
use std::io::{self, Stdout, stdout};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

// ConPTY needs the outer terminal to forward events as well as the Win32
// console to deliver records. Button motion avoids reporting every hover.
const MOUSE_ON: crossterm::style::Print<&str> = crossterm::style::Print("\x1b[?1002h\x1b[?1006h");
const MOUSE_OFF: crossterm::style::Print<&str> =
    crossterm::style::Print("\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l");

#[derive(Default, PartialEq)]
enum Selection {
    #[default]
    Live,
    Starting,
    Frozen,
}

fn restore() {
    let _ = execute!(stdout(), MOUSE_OFF);
    #[cfg(windows)]
    let _ = execute!(stdout(), DisableMouseCapture);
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
    view: View,
    pointer: Pointer,
    selection: Selection,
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
            #[cfg(windows)]
            execute!(stdout(), EnableMouseCapture)?;
            execute!(stdout(), MOUSE_ON)?;
            Ok(Self {
                export: None,
                screen: Screen::new(CrosstermBackend::new(stdout()))?,
                cursor: 0,
                status: status::Window::default(),
                view: View::default(),
                pointer: Pointer::default(),
                selection: Selection::Live,
            })
        })();
        if result.is_err() {
            restore();
        }
        result
    }

    pub fn draw(&mut self, session: &mut Session) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if crate::vault::linux::active() {
            self.screen.draw(crate::vault::linux::draw)?;
            return Ok(());
        }
        if let Some(menu) = &mut session.menu {
            self.screen
                .draw(|f| menu.draw(f, &session.themes.current))?;
            return Ok(());
        }
        // Leave the terminal's selected cells untouched. Network processing
        // and scrollback continue independently of this snapshot.
        if self.selection == Selection::Frozen {
            return Ok(());
        }
        let c = &session.chat;
        let theme = &session.themes.current;
        self.cursor = self.cursor.min(c.current().draft.len());
        self.screen.draw(|f| {
            if c.status.open {
                self.status.draw(f, c, theme, session.connection_info());
            } else {
                self.view = render(f, c, theme, session.host(), session.status(), self.cursor);
            }
            if let Some(dialog) = &mut self.export {
                dialog.draw(f, theme);
            }
            if self.selection == Selection::Starting {
                let area = f.area();
                let from_bottom = if c.status.open && self.export.is_none() {
                    1
                } else {
                    2
                };
                let footer = Rect::new(0, area.height.saturating_sub(from_bottom), area.width, 1);
                f.render_widget(ratatui::widgets::Clear, footer);
                f.render_widget(
                    bar(
                        theme,
                        theme.accent,
                        " Select text · F3/Esc resume · Drag to highlight · Ctrl+Shift+C copy",
                    ),
                    footer,
                );
            }
        })?;
        if self.selection == Selection::Starting {
            self.selection = Selection::Frozen;
        }
        if !c.status.open && !self.view.history.is_empty() {
            let buffer = session.chat.current_mut();
            (buffer.scroll, buffer.clipped_rows) = self.view.anchor;
        }
        Ok(())
    }

    pub fn switch(&mut self, c: &Chat) {
        self.pointer = Pointer::default();
        self.cursor = c.current().draft.len();
        if !c.status.open {
            self.status = status::Window::default();
        }
    }

    pub fn event(&mut self, session: &mut Session, event: Event) -> Option<String> {
        let c = &mut session.chat;
        let theme = &session.themes.current;
        if let Some(menu) = &mut session.menu {
            if let Event::Key(key) = event
                && key.kind != KeyEventKind::Release
            {
                if key.code == KeyCode::Esc {
                    session.menu = None;
                } else if menu.handle(key) {
                    session.menu = None;
                    c.info("Network settings saved · apply at next startup");
                }
            }
            return None;
        }
        let selecting = self.selection != Selection::Live;
        let toggle = matches!(&event, Event::Key(k) if k.kind == KeyEventKind::Press
            && (k.code == KeyCode::F(3) || (selecting && k.code == KeyCode::Esc)));
        if selecting && matches!(event, Event::Resize(..)) {
            self.selection = Selection::Starting;
            return None;
        }
        if toggle || (selecting && matches!(event, Event::Paste(_))) {
            self.pointer = Pointer::default();
            // Let the host terminal own selection and the clipboard. Never
            // request clipboard access or forward selection text to IRC.
            let mode = if selecting { MOUSE_ON } else { MOUSE_OFF };
            if let Err(e) = execute!(stdout(), mode) {
                c.info(format!("Unable to change terminal mouse mode · {e}"));
                return None;
            }
            self.selection = if selecting {
                Selection::Live
            } else {
                Selection::Starting
            };
            if toggle {
                return None;
            }
        } else if selecting {
            return None;
        }
        if let Event::Mouse(mouse) = event {
            let hit = if self.export.is_some() {
                Some(Pane::Export)
            } else if c.status.open {
                Some(Pane::Status)
            } else {
                self.view.hit(mouse)
            };
            if let Some((pane, rows)) = self.pointer.motion(mouse, hit) {
                match pane {
                    Pane::Export => self.export.as_mut()?.scroll(rows),
                    Pane::Status => self.status.scroll(rows),
                    Pane::Nicks => nicklist::scroll(c.current_mut(), self.view.nicks.height, rows),
                    Pane::History | Pane::Older | Pane::Newer => {
                        history::scroll(c.current_mut(), self.view.history, theme, rows)
                    }
                }
            }
            return None;
        }
        self.pointer = Pointer::default();
        if let Some(dialog) = &mut self.export {
            if dialog.closed(event) {
                self.export = None;
            }
            return None;
        }
        let key = match event {
            Event::Paste(s) => {
                let text = zeroize::Zeroizing::new(s);
                if !c.status.open && !paste(&mut c.current_mut().draft, &mut self.cursor, &text) {
                    c.info("Paste exceeds 8192 bytes");
                }
                return None;
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => key,
            _ => return None,
        };
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                // Windows Terminal may pass through a copy shortcut when the
                // selection is empty. It must never disconnect a Windows user.
                #[cfg(not(windows))]
                KeyCode::Char('c') => return Some("/quit".into()),
                KeyCode::Char('q') => return Some("/quit".into()),
                KeyCode::Up | KeyCode::Down
                    if !c.status.open && c.current().joined && !self.view.nicks.is_empty() =>
                {
                    let rows = if key.code == KeyCode::Up { -1 } else { 1 };
                    nicklist::scroll(c.current_mut(), self.view.nicks.height, rows);
                }
                KeyCode::Char('u') if !c.status.open => {
                    c.current_mut().clear_draft();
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
        if key.code == KeyCode::F(4) {
            return Some("/networks".into());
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
                let line = c.take_input();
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
            KeyCode::PageUp | KeyCode::PageDown => {
                let rows = if key.code == KeyCode::PageUp { -8 } else { 8 };
                history::scroll(c.current_mut(), self.view.history, theme, rows);
            }
            KeyCode::Up | KeyCode::Down if key.modifiers.is_empty() => {
                c.current_mut()
                    .browse_input(&mut self.cursor, key.code == KeyCode::Up);
            }
            KeyCode::Esc => c.current_mut().restore_input(&mut self.cursor),
            code => edit(&mut c.current_mut().draft, &mut self.cursor, code),
        }
        None
    }
}

fn paste(draft: &mut String, cursor: &mut usize, text: &str) -> bool {
    if text.len() > 8192 {
        return false;
    }
    let mut line = zeroize::Zeroizing::new(String::with_capacity(text.len()));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                chars.next_if_eq(&'\n');
                line.push(' ');
            }
            '\n' | '\t' => line.push(' '),
            c if !c.is_control() => line.push(c),
            _ => {}
        }
    }
    if draft.len() + line.len() > 8192 {
        return false;
    }
    draft.insert_str(*cursor, &line);
    *cursor += line.len();
    true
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
            let mut name = if i == 0 {
                "server".into()
            } else {
                clean(&b.name)
            };
            if i == chat.active && b.joined && !b.modes.is_empty() {
                name.push_str("  +");
                name.extend(b.modes.keys().copied().filter(|m| !m.is_control()));
            }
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

fn render(
    f: &mut Frame,
    c: &Chat,
    theme: &Theme,
    host: &str,
    transport: &str,
    cursor: usize,
) -> View {
    let area = f.area();
    if area.height < 6 || area.width == 0 {
        return View::default();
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
    let full_log = log;
    let (detailbar, log) = nicklist::draw(f, c, theme, detailbar, log);
    let nicks = Rect {
        width: log.x - full_log.x,
        ..full_log
    };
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
    let nick_rows = usize::from(log.height);
    let log = if b.joined {
        topic::draw(f, theme, &b.topic, detailbar, log)
    } else {
        let detail = match transport {
            "offline" if let Some(reason) = &c.status.disconnect_reason => bar(
                theme,
                theme.alert,
                &format!(" {reason}  ·  F2 for details  ·  /reconnect"),
            ),
            "offline" => bar(
                theme,
                theme.ink,
                " F4 Networks   /connect [network or URL]   /servers   /help   /quit",
            ),
            "connecting" => bar(theme, theme.ink, " /disconnect to cancel   /quit to exit"),
            _ if c.active == 0 => bar(
                theme,
                theme.ink,
                &format!(" {host}   ·   /join #channel   /query nick   /help"),
            ),
            _ => bar(theme, theme.ink, &format!(" {}", b.name)),
        };
        f.render_widget(detail, detailbar);
        log
    };
    let (gutter, message_width) = history::columns(log);
    let available = usize::from(log.height);
    let mut history = vec![];
    let anchor = history::position(b, log, theme, 0);
    for entry in b.log.iter().rev().skip(anchor.0) {
        let mut lines = wrap(&entry.body, message_width, theme);
        if history.is_empty() {
            lines.truncate(lines.len().saturating_sub(anchor.1).max(1));
        }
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
    let paused = anchor != (0, 0);
    let hints = if paused {
        " ↑ Scrollback   PgDn to resume   F3 copy"
    } else if c.status.external_hint {
        " /cert setup · SASL EXTERNAL   /cert later   PgUp history   F2 status"
    } else if b.joined && b.users.len() > nick_rows {
        " ↑/↓ input history   Ctrl+↑/↓ nicks   PgUp chat   F2 status   F3 copy"
    } else {
        " ↑/↓ input history   F2 status   F3 copy   Tab switch   PgUp chat   /help"
    };
    let (older, newer, help) = if help.width >= 34 {
        let [older, newer, hints] =
            Layout::horizontal([Length(10), Length(10), Min(1)]).areas(help);
        f.render_widget(bar(theme, theme.accent, " [↑ Older]"), older);
        f.render_widget(bar(theme, theme.accent, " [↓ Newer]"), newer);
        (older, newer, hints)
    } else {
        (Rect::default(), Rect::default(), help)
    };
    f.render_widget(
        bar(theme, if paused { theme.alert } else { theme.muted }, hints),
        help,
    );
    let prompt = clip(&format!(" {} › ", c.nick), w / 2);
    let budget = w - prompt.width();
    let mut left = 0;
    let masked;
    let (text, cursor) = if c.sensitive_input(&b.draft) {
        let prefix = b.draft.split_whitespace().next().unwrap_or_default();
        masked = format!("{prefix} ••••••••");
        (masked.as_str(), masked.len())
    } else {
        (b.draft.as_str(), cursor)
    };
    let mut start = cursor;
    for (i, g) in text[..cursor].grapheme_indices(true).rev() {
        if left + g.width() > budget {
            break;
        }
        start = i;
        left += g.width();
    }
    let x = (left + prompt.width()) as u16;
    let draft = Line::from(vec![
        Span::styled(prompt, Style::default().fg(rgb(theme.accent))),
        Span::raw(clip(&text[start..], budget)),
    ]);
    f.render_widget(draft, input);
    f.set_cursor_position((input.x + x, input.y));
    View {
        history: log,
        nicks,
        older,
        newer,
        anchor,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;
    use crossterm::event::{MouseButton::Left, MouseEvent, MouseEventKind::*};

    #[test]
    fn paste_is_one_bounded_draft_edit_at_the_cursor() {
        let mut draft = "界!".to_owned();
        let mut cursor = "界".len();
        assert!(paste(&mut draft, &mut cursor, "🌐\r\n/quit\tñ\x03"));
        assert_eq!(draft, "界🌐 /quit ñ!");
        assert_eq!(cursor, draft.len() - 1);
        assert!(!paste(&mut draft, &mut cursor, &"é".repeat(4096)));
        assert!(!paste(&mut draft, &mut cursor, &"\n".repeat(8193)));
        assert_eq!(draft, "界🌐 /quit ñ!");
        assert_eq!(cursor, draft.len() - 1);
    }

    #[test]
    fn service_password_stays_out_of_terminal_cells() {
        let mut chat = Chat::new("Tester", Login::default());
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let mut term = Screen::new(ratatui::backend::TestBackend::new(100, 10)).unwrap();
        for line in [
            "/ns identify secret界",
            "/msg NickServ REGISTER secret界 address",
            "/nickserv SET PASSWORD secret界",
        ] {
            chat.current_mut().draft = line.into();
            term.draw(|f| {
                render(f, &chat, &theme, "server", "TLS", line.len());
            })
            .unwrap();
            let text = term
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>();
            assert!(!text.contains("secret") && !text.contains('界') && text.contains("••••"));
            assert_eq!(chat.current().draft, line);
        }
    }

    #[test]
    fn wheel_and_swipe_follow_real_pane_boundaries() {
        let mut c = Chat::new("me", Login::default());
        c.receive(&crate::wire::Message::parse(":me JOIN #dev").unwrap())
            .unwrap();
        c.current_mut().topic = "a long topic ".repeat(10);
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let mut screen = Screen::new(ratatui::backend::TestBackend::new(80, 16)).unwrap();
        let mut view = View::default();
        screen
            .draw(|f| view = render(f, &c, &theme, "server", "TLS", 0))
            .unwrap();
        let mut pointer = Pointer::default();
        let mut gesture = |kind, column, row| {
            let event = MouseEvent {
                kind,
                column,
                row,
                modifiers: KeyModifiers::NONE,
            };
            pointer.motion(event, view.hit(event))
        };
        assert_eq!(gesture(ScrollDown, 19, 3), Some((Pane::Nicks, 3)));
        assert_eq!(gesture(ScrollUp, 20, 3), None); // pinned topic
        assert_eq!(gesture(ScrollUp, 20, 8), Some((Pane::History, -3)));
        assert_eq!(gesture(Down(Left), 8, 9), None);
        assert_eq!(gesture(Drag(Left), 21, 5), Some((Pane::Nicks, 4)));
        assert_eq!(gesture(Up(Left), 24, 3), Some((Pane::Nicks, 2)));
        assert_eq!(gesture(Drag(Left), 21, 9), None);
        assert_eq!(gesture(Down(Left), 31, 8), None);
        assert_eq!(gesture(Up(Left), 31, 11), Some((Pane::History, -3)));
        assert_eq!(gesture(Down(Left), 5, 14), None);
        assert_eq!(gesture(Up(Left), 15, 14), None);
        assert_eq!(gesture(ScrollUp, 10, 15), None); // draft
    }

    #[test]
    fn scroll_wrapped_utf8_by_row_and_keep_place_on_arrival() {
        let mut c = Chat::new("me", Login::default());
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let area = Rect::new(0, 3, 5, 2);
        c.info("AAAA界界BBBBCCCCDDDD");
        history::scroll(c.current_mut(), area, &theme, -2);
        assert_eq!((c.current().scroll, c.current().clipped_rows), (0, 2));
        c.info("next");
        let mut screen = Screen::new(ratatui::backend::TestBackend::new(5, 7)).unwrap();
        screen
            .draw(|f| {
                let view = render(f, &c, &theme, "server", "TLS", 0);
                assert_eq!(view.anchor, (1, 2));
            })
            .unwrap();
        let cells = screen.backend().buffer();
        assert_eq!(cells[(0, 3)].symbol(), "界");
        assert_eq!(cells[(0, 4)].symbol(), "B");
        let b = c.current_mut();
        history::scroll(b, area, &theme, -100);
        assert_eq!((b.scroll, b.clipped_rows), (1, 3));
        history::scroll(b, area, &theme, 2);
        assert_eq!((b.scroll, b.clipped_rows), (1, 1));
        assert_eq!(
            history::position(b, Rect::new(0, 3, 80, 8), &theme, 0),
            (0, 0)
        );
        history::scroll(b, area, &theme, 20);
        assert_eq!((b.scroll, b.clipped_rows), (0, 0));
        history::scroll(b, area, &theme, -2);
        b.clear_history();
        assert_eq!((b.scroll, b.clipped_rows), (0, 0));
    }

    #[test]
    fn topic_is_pinned_wrapped_and_never_repeated_in_history() {
        let mut c = Chat::new("me", Login::default());
        let feed = |c: &mut Chat, s: &str| {
            c.receive(&crate::wire::Message::parse(s).unwrap()).unwrap();
        };
        feed(&mut c, ":me JOIN #dev");
        feed(
            &mut c,
            ":s 332 me #dev :\x0304Café 🌐  Welcome to this channel for developers",
        );
        feed(&mut c, ":s 333 me #dev op 1700000000");
        feed(&mut c, ":Ada PRIVMSG #dev :hello");
        for data in crate::theme::STARTERS {
            let theme = Theme::parse(data).unwrap();
            let mut term = Screen::new(ratatui::backend::TestBackend::new(64, 14)).unwrap();
            term.draw(|f| {
                render(f, &c, &theme, "server", "TLS", 0);
            })
            .unwrap();
            let cells = term.backend().buffer();
            let row = |y| (16..64).map(|x| cells[(x, y)].symbol()).collect::<String>();
            assert!(row(2).starts_with(" TOPIC  Café 🌐"));
            assert!(row(3).contains("developers"));
            assert_eq!(cells[(17, 2)].bg, rgb(theme.accent));
            assert!(cells[(17, 2)].modifier.contains(Modifier::BOLD));
            assert!(row(10).contains("me has joined #dev"));
            assert!(row(11).contains("hello"));
            assert!((4..12).all(|y| !row(y).contains("Café") && !row(y).contains("333")));
        }
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        feed(&mut c, &format!(":op TOPIC #dev :{}", "🌐".repeat(105)));
        for (width, height) in [(1, 6), (8, 7), (24, 9), (80, 14)] {
            let mut term = Screen::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            term.draw(|f| {
                render(f, &c, &theme, "server", "TLS", 0);
            })
            .unwrap();
            if width == 80 {
                let cells = term.backend().buffer().content();
                assert!(cells.iter().any(|cell| cell.symbol() == "…"));
            }
        }
    }

    #[test]
    fn nicklist_orders_by_highest_server_prefix_then_nickname() {
        let mut c = Chat::new("Aaron", Login::default());
        let feed = |c: &mut Chat, s: &str| {
            c.receive(&crate::wire::Message::parse(s).unwrap()).unwrap();
        };
        let visible = |c: &Chat| {
            let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
            let mut t = Screen::new(ratatui::backend::TestBackend::new(80, 14)).unwrap();
            t.draw(|f| {
                render(f, c, &theme, "server", "TLS", 0);
            })
            .unwrap();
            let cells = t.backend().buffer();
            (3..3 + c.current().users.len() as u16)
                .map(|y| {
                    (1..19)
                        .map(|x| cells[(x, y)].symbol())
                        .collect::<String>()
                        .trim_end()
                        .to_owned()
                })
                .collect::<Vec<_>>()
        };
        feed(&mut c, ":s 005 Aaron PREFIX=(qaohv)~&@%+ :ok");
        feed(&mut c, ":Aaron JOIN #lab");
        feed(
            &mut c,
            ":s 353 Aaron = #lab :Aaron @+Zed +bob +Eve ~Sam &Pam %Tao @ada",
        );
        feed(&mut c, ":s 366 Aaron #lab :done");
        assert_eq!(
            visible(&c),
            [
                "~Sam", "&Pam", "@ada", "@+Zed", "%Tao", "+bob", "+Eve", "Aaron"
            ]
        );
        feed(&mut c, ":s MODE #lab -o+o Zed Aaron");
        assert_eq!(
            visible(&c),
            [
                "~Sam", "&Pam", "@Aaron", "@ada", "%Tao", "+bob", "+Eve", "+Zed"
            ]
        );
        feed(&mut c, ":s 005 Aaron PREFIX=(vohaq)+@%&~ :ok");
        assert_eq!(visible(&c)[0], "+bob");
    }

    #[test]
    fn joined_channels_show_a_live_scrollable_nicklist() {
        let mut c = Chat::new("Me", Login::default());
        let feed = |c: &mut Chat, s: &str| {
            c.receive(&crate::wire::Message::parse(s).unwrap()).unwrap();
        };
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let screen = |c: &Chat, width, height| {
            let mut t = Screen::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            t.draw(|f| {
                render(f, c, &theme, "server", "TLS", 0);
            })
            .unwrap();
            let cells = t.backend().buffer();
            (0..height)
                .map(|y| {
                    (0..width)
                        .map(|x| cells[(x, y)].symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
        };
        feed(&mut c, ":Me JOIN #lab");
        feed(&mut c, ":s 353 Me = #lab :@Ada!a@b +Bob");
        feed(&mut c, ":s 353 Me = #lab :Me 林");
        feed(&mut c, ":s 366 Me #lab :end");
        feed(&mut c, ":Ada PRIVMSG #lab :hello");
        let rows = screen(&c, 80, 9);
        assert!(rows[2].starts_with(" Nicks  4"));
        assert!(rows[3].starts_with(" @Ada "));
        assert!(rows[4].starts_with(" +Bob "));
        assert!(rows[5].starts_with(" Me "));
        assert!(rows[6].starts_with(" 林") && rows[6].contains("hello"));
        assert!(!rows.join("\n").contains("names"));
        feed(&mut c, ":Ada NICK :Al");
        feed(&mut c, ":s MODE #lab +o Bob");
        feed(&mut c, ":Zed JOIN #lab");
        let rows = screen(&c, 80, 9);
        assert!(rows[3].starts_with(" @Al ") && rows[4].starts_with(" @+Bob "));
        nicklist::scroll(c.current_mut(), 4, 1);
        assert!(screen(&c, 80, 9)[6].starts_with(" 林"));
        assert_eq!(c.current().scroll, 0);
        nicklist::scroll(c.current_mut(), 4, -1);
        assert!(screen(&c, 80, 9)[3].starts_with(" @Al "));
        feed(&mut c, ":Bob PART #lab");
        feed(&mut c, ":Al QUIT :gone");
        feed(&mut c, ":VeryLongNicknameHere JOIN #lab");
        assert!(screen(&c, 32, 9)[4].starts_with(" VeryL…"));
        for width in [1, 12, 23, 24, 45, 100] {
            screen(&c, width, 6);
        }
        c.select(0);
        assert!(!screen(&c, 80, 9)[2].contains("Nicks"));
        c.select(1);
        feed(&mut c, ":op KICK #lab Me :bye");
        assert!(!screen(&c, 80, 9)[2].contains("Nicks"));
    }

    #[test]
    fn local_help_renders_one_entry_per_row() {
        let mut chat = Chat::new("nick", Login::default());
        assert!(chat.input("/help").unwrap().is_empty());
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let entries = &chat.current().log;
        for (width, gutter) in [(35, 10), (46, 10), (47, 21), (80, 21), (120, 21)] {
            let height = entries.len() as u16 + 5;
            let mut screen =
                Screen::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            screen
                .draw(|f| {
                    render(f, &chat, &theme, "server", "offline", 0);
                })
                .unwrap();
            let buffer = screen.backend().buffer();
            let rows: Vec<_> = (3..height - 2)
                .map(|y| {
                    let row: String = (gutter..width).map(|x| buffer[(x, y)].symbol()).collect();
                    row.trim_end().to_owned()
                })
                .collect();
            for (row, entry) in rows.iter().zip(entries) {
                assert_eq!(*row, clean(&entry.body), "terminal width {width}");
            }
            for command in ["/join #room", "/msg nick text", "/query nick", "/reconnect"] {
                assert!(rows.iter().any(|row| row == command), "{command}");
            }
        }
    }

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
                .draw(|f| {
                    render(f, &chat, &theme, "server", "offline", 0);
                })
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
                    );
                })
                .unwrap();
            assert!(screen.get_cursor_position().unwrap().x < width);
            let cells = screen.backend().buffer().content();
            assert!(cells.iter().all(|cell| !cell.symbol().contains('\x1b')));
        }
    }
}
