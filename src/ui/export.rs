//! Local only. Neither input nor output enters a draft, command, log or IRC message.
use super::*;
use crate::cert::Export;
use ratatui::widgets::{Clear, Wrap};
use zeroize::{Zeroize, Zeroizing};

const MAX: usize = 1024;
fn buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX))
}

pub(super) enum State {
    Password {
        target: Export,
        input: Zeroizing<String>,
        first: Option<Zeroizing<String>>,
        error: &'static str,
    },
    Encrypting(tokio::task::JoinHandle<String>),
    Output(String),
}
pub(crate) struct Dialog {
    state: State,
    offset: u16,
    page: u16,
    last: u16,
}
impl From<Export> for Dialog {
    fn from(target: Export) -> Self {
        Self {
            state: State::Password {
                target,
                input: buffer(),
                first: None,
                error: "",
            },
            offset: 0,
            page: 1,
            last: 0,
        }
    }
}

impl Dialog {
    pub(super) fn scroll(&mut self, rows: isize) {
        if matches!(self.state, State::Output(_)) {
            self.offset = usize::from(self.offset)
                .saturating_add_signed(rows)
                .min(self.last.into()) as u16;
        }
    }

    pub(super) fn closed(&mut self, event: Event) -> bool {
        if let Event::Paste(mut paste) = event {
            if let State::Password { input, error, .. } = &mut self.state {
                if input.len() + paste.len() <= MAX && !paste.chars().any(char::is_control) {
                    input.push_str(&paste);
                } else {
                    *error = "Paste rejected · one line, up to 1024 bytes";
                }
            }
            paste.zeroize();
            return false;
        }
        let Event::Key(k) = event else { return false };
        if k.kind == KeyEventKind::Release {
            return false;
        }
        if k.code == KeyCode::Esc
            || (k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c'))
        {
            return true;
        }
        match &mut self.state {
            State::Password {
                target,
                input,
                first,
                error,
            } => {
                *error = "";
                match k.code {
                    KeyCode::Char(c)
                        if !c.is_control() && !k.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        if input.len() + c.len_utf8() <= MAX {
                            input.push(c);
                        } else {
                            *error = "Maximum 1024 bytes";
                        }
                    }
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Enter if input.is_empty() => *error = "Password required",
                    KeyCode::Enter => {
                        if let Some(password) = first.take() {
                            if password != *input {
                                input.zeroize();
                                *error = "Passwords differ · start again";
                            } else {
                                let target = target.clone();
                                self.state =
                                    State::Encrypting(tokio::task::spawn_blocking(move || {
                                        target
                                            .render(&password)
                                            .unwrap_or_else(|e| format!("Export failed · {e:#}"))
                                    }));
                            }
                        } else {
                            *first = Some(std::mem::replace(input, buffer()));
                        }
                    }
                    _ => {}
                }
            }
            State::Encrypting(_) => {}
            State::Output(_) => match k.code {
                KeyCode::Up => self.offset = self.offset.saturating_sub(1),
                KeyCode::Down => self.offset = self.offset.saturating_add(1).min(self.last),
                KeyCode::PageUp => self.offset = self.offset.saturating_sub(self.page),
                KeyCode::PageDown => {
                    self.offset = self.offset.saturating_add(self.page).min(self.last)
                }
                KeyCode::Home => self.offset = 0,
                KeyCode::End => self.offset = self.last,
                _ => {}
            },
        }
        false
    }

    pub(crate) async fn poll(&mut self) -> bool {
        if let State::Encrypting(job) = &mut self.state
            && job.is_finished()
        {
            self.state = State::Output(job.await.unwrap_or_else(|_| "Export worker failed".into()));
            return true;
        }
        false
    }

    pub(super) fn draw(&mut self, f: &mut Frame, theme: &Theme) {
        let [_, body, footer, prompt] =
            Layout::vertical([Length(2), Min(1), Length(1), Length(1)]).areas(f.area());
        let style = Style::default().bg(rgb(theme.base)).fg(rgb(theme.ink));
        for area in [footer, prompt] {
            f.render_widget(Clear, area);
        }
        match &self.state {
            State::Password {
                input,
                first,
                error,
                ..
            } => {
                let label = if first.is_some() {
                    "Confirm password"
                } else {
                    "Export password"
                };
                let hint = if error.is_empty() {
                    " Local AES-256 PKCS#8 export · Enter to continue · Esc to cancel"
                } else {
                    error
                };
                f.render_widget(Paragraph::new(hint).style(style), footer);
                f.render_widget(
                    Paragraph::new(format!(
                        " {label}  {}",
                        "•".repeat(input.chars().count().min(48))
                    ))
                    .style(style),
                    prompt,
                );
            }
            State::Encrypting(_) => f.render_widget(
                Paragraph::new(" Encrypting locally · Esc dismisses").style(style),
                footer,
            ),
            State::Output(text) => {
                f.render_widget(Clear, body);
                self.page = body.height.saturating_sub(1).max(1);
                let rows: usize = text
                    .lines()
                    .map(|l| l.len().max(1).div_ceil(usize::from(body.width.max(1))))
                    .sum();
                self.last =
                    u16::try_from(rows.saturating_sub(body.height.into())).unwrap_or(u16::MAX);
                self.offset = self.offset.min(self.last);
                f.render_widget(
                    Paragraph::new(text.as_str())
                        .style(style)
                        .wrap(Wrap { trim: false })
                        .scroll((self.offset, 0)),
                    body,
                );
                f.render_widget(
                    Paragraph::new(" Local export · F3 copy · ↑ ↓ PgUp PgDn · Esc to dismiss")
                        .style(style),
                    footer,
                );
                if body.width < 64 {
                    f.render_widget(
                        Paragraph::new(" Widen to 64 columns before copying").style(style),
                        prompt,
                    );
                }
            }
        }
    }
}
