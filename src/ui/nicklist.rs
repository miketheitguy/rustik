use super::{clip, rgb};
use crate::{
    chat::{Buffer, Chat},
    theme::Theme,
};
use ratatui::{
    Frame,
    layout::{
        Constraint::{Length, Min},
        Layout, Rect,
    },
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};
use unicode_width::UnicodeWidthStr;

pub(super) fn scroll(buffer: &mut Buffer, height: u16, rows: isize) {
    let limit = buffer.users.len().saturating_sub(usize::from(height));
    let top = buffer.nick_scroll.min(limit);
    buffer.nick_scroll = top.saturating_add_signed(rows).min(limit);
}

pub(super) fn draw(
    frame: &mut Frame,
    chat: &Chat,
    theme: &Theme,
    detail: Rect,
    history: Rect,
) -> (Rect, Rect) {
    let channel = chat.current();
    if !channel.joined || history.width < 24 {
        return (detail, history);
    }
    let width = (history.width / 4).clamp(8, 26);
    let split = Layout::horizontal([Length(width), Min(1)]);
    let [title, detail] = split.areas(detail);
    let [list, history] = split.areas(history);
    let count = channel.users.len();
    let rows = usize::from(list.height);
    let start = channel.nick_scroll.min(count.saturating_sub(rows));
    let panel = Style::default().bg(rgb(theme.panel)).fg(rgb(theme.ink));
    let border = Block::default()
        .borders(Borders::RIGHT)
        .border_style(panel.fg(rgb(theme.muted)));
    let label = if width >= 14 {
        format!(" Nicks  {count}")
    } else {
        format!(" {count}")
    };
    frame.render_widget(
        Paragraph::new(label)
            .block(border.clone())
            .style(panel.fg(rgb(theme.accent)).add_modifier(Modifier::BOLD)),
        title,
    );

    // Only format the visible slice of the ranked roster.
    let budget = usize::from(width - 2);
    let mut lines = Vec::with_capacity(rows.min(count));
    for nick in channel
        .nicklist(&chat.features)
        .iter()
        .skip(start)
        .take(rows)
    {
        let modes = &channel.users[nick];
        let style = if chat.features.same(nick, &chat.nick) {
            panel.fg(rgb(theme.accent)).add_modifier(Modifier::BOLD)
        } else {
            panel
        };
        let prefix = clip(modes, budget.saturating_sub(2));
        let room = budget - prefix.width();
        let name = if nick.width() > room {
            format!("{}…", clip(nick, room - 1))
        } else {
            clip(nick, room)
        };
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(prefix, panel.fg(rgb(theme.nick))),
            Span::styled(name, style),
        ]));
    }
    frame.render_widget(Paragraph::new(lines).style(panel).block(border), list);
    (detail, history)
}
