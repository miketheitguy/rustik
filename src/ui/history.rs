use super::{Theme, wrap};
use crate::chat::Buffer;
use ratatui::layout::Rect;

pub(super) fn columns(area: Rect) -> (usize, usize) {
    let width = usize::from(area.width.saturating_sub(1));
    let gutter = match width {
        46.. => 21,
        19.. => 10,
        _ => 0,
    };
    (gutter, width - gutter)
}

/// Keep the top of the log on screen when a resize or eviction changes
/// how much history fits. Each entry occupies at least one line.
pub(super) fn position(b: &Buffer, area: Rect, theme: &Theme, delta: isize) -> (usize, usize) {
    if area.is_empty() || b.log.is_empty() {
        return (0, 0);
    }
    if b.scroll == 0 && b.clipped_rows == 0 && delta >= 0 {
        return (0, 0);
    }
    let (_, width) = columns(area);
    let measure = |back: usize| wrap(&b.log[b.log.len() - 1 - back].body, width, theme).len();
    let page = usize::from(area.height);
    let mut back = b.scroll;
    let anchor = std::cell::LazyCell::new(|| measure(b.scroll));
    let height = |index| {
        if index == b.scroll {
            *anchor
        } else {
            measure(index)
        }
    };
    let clipped = if b.clipped_rows == 0 {
        0
    } else {
        b.clipped_rows.min(*anchor - 1)
    };
    let mut rows = clipped as isize - delta;
    while rows > 0 && back < b.log.len() {
        let count = height(back);
        if rows < count as isize {
            break;
        }
        rows -= count as isize;
        back += 1;
    }
    while rows < 0 && back > 0 {
        back -= 1;
        rows += height(back) as isize;
    }
    let desired = (back, rows.max(0) as usize);
    if b.log.len() - back > page {
        return desired;
    }
    let mut needed = page;
    for index in (0..b.log.len()).rev() {
        let count = height(index);
        if count >= needed {
            return desired.min((index, count - needed));
        }
        needed -= count;
    }
    (0, 0)
}

pub(super) fn scroll(b: &mut Buffer, area: Rect, theme: &Theme, delta: isize) {
    (b.scroll, b.clipped_rows) = position(b, area, theme, delta);
}
