//! # Detailed Shannon Entropy Tab
//!
//! Renders the full entropy metrics table for all binary sections with visual
//! distribution bars, highlighting compressed, packed, or encrypted payloads.

use std::rc::Rc;

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Cell, Paragraph, Row, StatefulWidget, Table, TableState, Widget},
};
use rbat::prelude::*;

#[derive(Debug, Default)]
pub struct EntropyTab {
    pub table_state: TableState,
}

impl EntropyTab {
    pub fn new() -> Self {
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        Self { table_state }
    }

    pub fn next(&mut self, total_sections: usize) {
        let i = match self.table_state.selected() {
            Some(i) => {
                if i >= total_sections.saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }

    pub fn previous(&mut self, total_sections: usize) {
        let i = match self.table_state.selected() {
            Some(i) => {
                if i == 0 {
                    total_sections.saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }

    pub fn handle_key(&mut self, key: KeyEvent, total_sections: usize) -> bool {
        match Keybindings::resolve(&key, KeyContext::Normal) {
            AppAction::NavigateDown => {
                self.next(total_sections);
                true
            }
            AppAction::NavigateUp => {
                self.previous(total_sections);
                true
            }
            _ => false,
        }
    }

    /// Maximum Shannon entropy for a byte stream (log₂ 256 = 8.0 bits).
    const MAX_ENTROPY: f64 = 8.0;

    /// Unicode block character for filled bar segments.
    const BAR_FILLED: char = '█';

    /// Unicode block character for unfilled bar segments.
    const BAR_EMPTY: char = '░';

    /// Entropy status classification with associated label and theme color.
    fn classify_entropy(h: f64) -> (&'static str, ratatui::style::Color) {
        if h > 7.5 {
            ("CRITICAL", theme::DANGER)
        } else if h > 6.8 {
            ("PACKED?", theme::ORANGE)
        } else if h > 5.0 {
            ("SUSPICIOUS", theme::WARNING)
        } else {
            ("NORMAL", theme::SUCCESS)
        }
    }

    /// Build a visual entropy bar string scaled to `width` characters.
    fn entropy_bar(h: f64, width: usize) -> String {
        let ratio = (h / Self::MAX_ENTROPY).clamp(0.0, 1.0);
        let filled = (ratio * width as f64).round() as usize;
        let empty = width.saturating_sub(filled);
        let mut bar = String::with_capacity(width);
        for _ in 0..filled {
            bar.push(Self::BAR_FILLED);
        }
        for _ in 0..empty {
            bar.push(Self::BAR_EMPTY);
        }
        bar
    }

    fn setup_layout(area: Rect) -> Rc<[Rect]> {
        // Split into table body + legend foote
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).split(area)
    }

    pub fn render(&mut self, analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let chunks = Self::setup_layout(area);
        // Collect and sort entries alphabetically for deterministic display
        let mut section_entries: Vec<(&String, &f64)> =
            analysis_result.section_entropy.iter().collect();
        section_entries.sort_by_key(|(name, _)| name.as_str());

        // =======================================================================
        // render entropy table
        // ====================================================================
        StatefulWidget::render(
            Table::new(
                section_entries.into_iter().map(|(name, val)| {
                    let (status_label, color) = Self::classify_entropy(*val);
                    Row::new(vec![
                        Cell::from(Span::styled(
                            name.as_str(),
                            Style::default().fg(theme::TEXT),
                        )),
                        Cell::from(Span::styled(
                            format!("{val:.4}"),
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        )),
                        Cell::from(Span::styled(
                            format!(" {status_label} "),
                            Style::default()
                                .fg(theme::BG)
                                .bg(color)
                                .add_modifier(Modifier::BOLD),
                        )),
                        Cell::from(Span::styled(
                            Self::entropy_bar(
                                *val,
                                // Compute available width for the visual bar column (~30% of table area minus borders)
                                ((chunks[0].width as f64) * 0.28).max(8.0) as usize,
                            ),
                            Style::default().fg(color),
                        )),
                    ])
                }),
                [
                    Constraint::Percentage(30),
                    Constraint::Percentage(20),
                    Constraint::Percentage(20),
                    Constraint::Percentage(30),
                ],
            )
            .block(
                Block::bordered()
                    .title(Span::styled(
                        " DETAILED SECTION ENTROPY ",
                        Style::default()
                            .fg(theme::WARNING_LIGHT)
                            .add_modifier(Modifier::BOLD),
                    ))
                    .title_bottom(Line::from(Span::styled(
                        " ↑/↓ j/k Navigate ",
                        Style::default().fg(theme::MUTED),
                    )))
                    .border_style(Style::default().fg(theme::BORDER)),
            )
            .header(
                Row::new(vec![
                    Cell::from(Span::styled(
                        "Section Name",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Cell::from(Span::styled(
                        "Entropy (H)",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Cell::from(Span::styled(
                        "Status",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Cell::from(Span::styled(
                        "Distribution",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    )),
                ])
                .bottom_margin(1),
            )
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol("▸ "),
            chunks[0],
            buf,
            &mut self.table_state,
        );

        // ====================================================
        // legend footer
        // =====================================================
        Paragraph::new(Line::from(vec![
            Span::styled("█", Style::default().fg(theme::SUCCESS)),
            Span::styled(
                " Normal (<5.0)  ",
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Span::styled("█", Style::default().fg(theme::WARNING)),
            Span::styled(
                " Suspicious (5.0-6.8)  ",
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Span::styled("█", Style::default().fg(theme::ORANGE)),
            Span::styled(
                " Packed? (6.8-7.5)  ",
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Span::styled("█", Style::default().fg(theme::DANGER)),
            Span::styled(
                " Critical (>7.5)  ",
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Span::styled("│", Style::default().fg(theme::BORDER)),
            Span::styled(
                "  Max Shannon Entropy: 8.0 bits",
                Style::default().fg(theme::MUTED),
            ),
        ]))
        .style(Style::default().bg(theme::SURFACE))
        .render(chunks[1], buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_entropy_navigation() {
        let mut tab = EntropyTab::new();
        assert_eq!(tab.table_state.selected(), Some(0));

        let key_down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        assert!(tab.handle_key(key_down, 5));
        assert_eq!(tab.table_state.selected(), Some(1));

        let key_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_k, 5));
        assert_eq!(tab.table_state.selected(), Some(0));
    }
}
