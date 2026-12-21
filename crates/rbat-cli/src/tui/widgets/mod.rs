//! # Shared TUI Widgets & Chrome Helpers

pub mod banner;
pub mod file_finder;
pub mod nav;
pub mod popup;
pub mod text_input;

use crate::tui::theme;
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders},
};

/// Builds a standard bordered panel block with the canonical
///  `◆ TITLE` header with custom accent color.
pub fn card_block(title: &str, title_color: Color) -> Block<'static> {
    Block::new()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::BORDER))
        .title(Line::from(vec![
            Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{title} "),
                Style::default()
                    .fg(title_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
}

/// Builds a horizontal `█░` bar string scaled to `width` characters for `ratio` in `0.0..=1.0`.
pub fn bar_string(ratio: f64, width: usize) -> String {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * (width as f64)).round() as usize).min(width);
    let empty = width - filled;
    let mut bar = String::with_capacity(width * '█'.len_utf8());
    for _ in 0..filled {
        bar.push('█');
    }
    for _ in 0..empty {
        bar.push('░');
    }
    bar
}
