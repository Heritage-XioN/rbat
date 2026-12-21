//! # Detailed Shannon Entropy Tab
//!
//! Renders the full entropy metrics table for all binary sections with visual
//! distribution bars, highlighting compressed, packed, or encrypted payloads.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        bar_string, card_block,
        nav::{self, NavDirection},
    },
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Cell, Paragraph, Row, StatefulWidget, Table, TableState, Widget},
};
use rbat::prelude::*;

#[derive(Debug, Default)]
pub struct EntropyTab {
    pub table_state: TableState,
}

impl EntropyTab {
    /// Maximum Shannon entropy for a byte stream (log₂ 256 = 8.0 bits).
    const MAX_ENTROPY: f64 = 8.0;

    pub fn sync_selection(&mut self, total_sections: usize) {
        self.table_state.select((total_sections > 0).then_some(0));
    }

    pub fn next(&mut self, total_sections: usize) {
        nav::step_table(&mut self.table_state, total_sections, NavDirection::Next);
    }

    pub fn previous(&mut self, total_sections: usize) {
        nav::step_table(&mut self.table_state, total_sections, NavDirection::Prev);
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

    // ====================== HELPERS ===================================

    /// Entropy status classification with associated label and theme color.
    const fn classify_entropy(h: f64) -> (&'static str, Color) {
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

    fn entropy_block() -> Block<'static> {
        card_block("DETAILED SECTION ENTROPY", theme::WARNING_LIGHT)
    }

    // ================= RENDER METHODS ===========================

    fn render_legend(area: Rect, buf: &mut Buffer) {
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
        .render(area, buf);
    }

    pub fn render(&mut self, analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let [table_area, legend_area] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);

        // ==========================================
        // Empty state
        // ==========================================
        if analysis_result.section_entropy.is_empty() {
            Paragraph::new(Line::from(Span::styled(
                "No binary sections available for entropy analysis",
                Style::default()
                    .fg(theme::MUTED)
                    .add_modifier(Modifier::ITALIC),
            )))
            .alignment(Alignment::Center)
            .block(Self::entropy_block())
            .render(table_area, buf);
            Self::render_legend(legend_area, buf);
            return;
        }

        // Collect and sort entries alphabetically for deterministic display
        let mut section_entries: Vec<(&String, &f64)> =
            analysis_result.section_entropy.iter().collect();
        section_entries.sort_by_key(|(name, _)| name.as_str());

        let bar_width = (f64::from(table_area.width) * 0.28).max(8.0) as usize;
        let header_style = Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD);

        // =======================================================================
        // Render entropy table
        // =======================================================================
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
                            bar_string(*val / Self::MAX_ENTROPY, bar_width),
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
            .block(Self::entropy_block().title_bottom(Line::from(Span::styled(
                " ↑/↓ j/k Navigate ",
                Style::default().fg(theme::MUTED),
            ))))
            .header(
                Row::new(
                    ["Section Name", "Entropy (H)", "Status", "Distribution"]
                        .map(|h| Cell::from(Span::styled(h, header_style))),
                )
                .bottom_margin(1),
            )
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol("▸ "),
            table_area,
            buf,
            &mut self.table_state,
        );

        // ====================================================
        // Legend footer
        // =====================================================
        Self::render_legend(legend_area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_entropy_navigation() {
        let mut tab = EntropyTab::default();
        assert_eq!(tab.table_state.selected(), None);

        tab.sync_selection(5);
        assert_eq!(tab.table_state.selected(), Some(0));

        let key_down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        assert!(tab.handle_key(key_down, 5));
        assert_eq!(tab.table_state.selected(), Some(1));

        let key_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_k, 5));
        assert_eq!(tab.table_state.selected(), Some(0));

        assert!(tab.handle_key(key_down, 0));
        assert_eq!(tab.table_state.selected(), None);
    }

    #[test]
    fn test_entropy_empty_state_renders_cleanly() {
        let mut tab = EntropyTab::default();
        let result = AnalysisResultOwned::default();
        let area = Rect::new(0, 0, 80, 20);
        let mut buf = Buffer::empty(area);

        tab.render(&result, area, &mut buf);
        let rendered: String = buf
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered.contains("No binary sections available"));
    }
}
