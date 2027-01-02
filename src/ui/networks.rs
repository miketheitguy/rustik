use super::{Frame, KeyCode, Layout, Length, Min, Paragraph, Style, Theme, bar, clean, rgb};
use crate::servers::Directory;
use crossterm::event::{KeyEvent, KeyEventKind};

pub(crate) struct Menu {
    directory: Directory,
    filter: String,
    selected: usize,
    page: usize,
    notice: String,
}

impl Menu {
    pub fn new(directory: Directory) -> Self {
        Self {
            directory,
            filter: String::new(),
            selected: 0,
            page: 1,
            notice: String::new(),
        }
    }

    fn matches(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.directory.rows().filter(|(name, _, _)| {
            self.filter.is_empty() || name.to_lowercase().contains(&self.filter)
        })
    }

    pub fn handle(&mut self, key: KeyEvent) -> bool {
        if key.kind == KeyEventKind::Repeat
            && matches!(key.code, KeyCode::Enter | KeyCode::Char(' '))
        {
            return false;
        }
        self.notice.clear();
        let last = self.matches().count().saturating_sub(1);
        match key.code {
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = (self.selected + 1).min(last),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(self.page),
            KeyCode::PageDown => self.selected = (self.selected + self.page).min(last),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            KeyCode::Backspace => {
                self.filter.pop();
                self.selected = 0;
            }
            KeyCode::Char(' ') => {
                let selected = self
                    .matches()
                    .nth(self.selected)
                    .map(|(name, _, _)| name.to_owned());
                if let Some(name) = selected
                    && let Err(error) = self.directory.toggle(&name)
                {
                    self.notice = error.to_string();
                }
            }
            KeyCode::Enter => match self.directory.save() {
                Ok(()) => return true,
                Err(error) => self.notice = clean(&format!("Save failed · {error:#}")),
            },
            KeyCode::Char(c) if !c.is_control() && self.filter.len() < 128 => {
                self.filter.extend(c.to_lowercase());
                self.selected = 0;
            }
            _ => {}
        }
        false
    }

    pub fn draw(&mut self, f: &mut Frame, theme: &Theme) {
        let [title, search, list, notice, keys] =
            Layout::vertical([Length(1), Length(1), Min(1), Length(1), Length(1)]).areas(f.area());
        let count = self.directory.automatic().count();
        f.render_widget(
            bar(
                theme,
                theme.accent,
                &format!(" Networks   ·   Autoconnect   {count}/16 enabled"),
            ),
            title,
        );
        f.render_widget(
            bar(
                theme,
                theme.ink,
                &format!(" Filter by name   {}", self.filter),
            ),
            search,
        );
        self.page = usize::from(list.height).max(1);
        let start = self.selected / self.page * self.page;
        let normal = Style::default().fg(rgb(theme.ink)).bg(rgb(theme.base));
        f.render_widget(Paragraph::new("").style(normal), list);
        let mut empty = true;
        for (i, (name, url, on)) in self.matches().skip(start).take(self.page).enumerate() {
            empty = false;
            let selected = start + i == self.selected;
            let style = if selected {
                normal.bg(rgb(theme.accent)).fg(rgb(theme.base))
            } else {
                normal
            };
            let mark = if on { "[x]" } else { "[ ]" };
            let transport = if url.to_ascii_lowercase().starts_with("ircs:") {
                "TLS"
            } else {
                "PLAIN"
            };
            let pointer = if selected { ">" } else { " " };
            let line = format!("{pointer}{mark}  {transport:5}  {name}   {url}");
            let row = ratatui::layout::Rect::new(list.x, list.y + i as u16, list.width, 1);
            f.render_widget(Paragraph::new(clean(&line)).style(style), row);
        }
        if empty {
            f.render_widget(Paragraph::new(" No matches").style(normal), list);
        }
        let hint = if self.notice.is_empty() {
            " Applies next launch · PLAIN sends messages without encryption"
        } else {
            &self.notice
        };
        f.render_widget(bar(theme, theme.alert, hint), notice);
        f.render_widget(
            bar(
                theme,
                theme.ink,
                " ↑↓ Move   Space Toggle   Enter Save   Esc Cancel   Type to filter",
            ),
            keys,
        );
    }
}
