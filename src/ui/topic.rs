use super::{Theme, clip, rgb, wrap};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};

/// Keep the topic pinned above chat. Additional lines borrow space only from
/// the chat column, leaving the nicklist and input untouched.
pub(super) fn draw(
    frame: &mut Frame,
    theme: &Theme,
    topic: &str,
    mut header: Rect,
    mut history: Rect,
) -> Rect {
    // Consume IRC formatting (including color parameters) before applying
    // the theme. Server text cannot restyle the badge or the rest of the UI.
    let plain = wrap(topic, usize::MAX, theme)[0].to_string();
    let mut rest = plain.trim();
    let empty = rest.is_empty();
    if empty {
        rest = "No topic set";
    }
    let panel = Style::default().bg(rgb(theme.panel));
    let text = if empty {
        panel.fg(rgb(theme.muted))
    } else {
        panel.fg(rgb(theme.ink)).add_modifier(Modifier::BOLD)
    };
    let badge = Style::default()
        .bg(rgb(if empty { theme.muted } else { theme.accent }))
        .fg(rgb(theme.base))
        .add_modifier(Modifier::BOLD);
    let label = if header.width >= 16 { " TOPIC " } else { "" };
    let budget = usize::from(header.width).saturating_sub(label.len() + 2);
    let limit = 1 + (history.height / 4).min(2);
    let mut rows = Vec::new();
    for i in 0..limit {
        let mut part = clip(rest, budget);
        let more = part.len() < rest.len();
        if more && i + 1 == limit {
            part = clip(rest, budget.saturating_sub(1));
            part.push('…');
        } else if more
            && !rest[part.len()..].starts_with(char::is_whitespace)
            && let Some(space) = part.rfind(char::is_whitespace)
        {
            part.truncate(space);
        }
        let end = part.len();
        let marker = if i == 0 {
            Span::styled(label, badge)
        } else {
            Span::styled(" ".repeat(label.len()), panel)
        };
        rows.push(Line::from(vec![
            marker,
            Span::raw(" "),
            Span::styled(part, text),
        ]));
        if !more || i + 1 == limit || end == 0 {
            break;
        }
        rest = rest[end..].trim_start();
        if rest.is_empty() {
            break;
        }
    }
    header.height = rows.len() as u16;
    frame.render_widget(Paragraph::new(rows).style(panel), header);
    history.height -= header.height - 1;
    history.y = header.bottom();
    history
}
