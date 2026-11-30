//! # Security Recommendations & Remediation Tab
//!
//! Renders actionable threat remediation steps and analyst guidance as
//! numbered recommendation cards with a summary header and scroll indicator.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, StatefulWidget, Widget},
};
use rbat::prelude::*;

#[derive(Debug, Default)]
pub struct AdviceTab {
    pub list_state: ListState,
}

impl AdviceTab {
    pub fn new() -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Self { list_state }
    }

    pub fn next(&mut self, total_recs: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i >= total_recs.saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn previous(&mut self, total_recs: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i == 0 {
                    total_recs.saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn handle_key(&mut self, key: KeyEvent, total_recs: usize) -> bool {
        match Keybindings::resolve(&key, KeyContext::Normal) {
            AppAction::NavigateDown => {
                self.next(total_recs);
                true
            }
            AppAction::NavigateUp => {
                self.previous(total_recs);
                true
            }
            _ => false,
        }
    }

    pub fn render(&mut self, assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        let recs = &assessment.recommendations;
        // ==============================================================
        // Empty state
        // ============================================================
        if recs.is_empty() {
            let block = Block::new()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::BORDER))
                .title(Line::from(vec![
                    Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                    Span::styled(
                        "ACTIONABLE RECOMMENDATIONS ",
                        Style::default()
                            .fg(theme::SUCCESS_LIGHT)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));

            Paragraph::new(Line::from(Span::styled(
                "✓ No actionable recommendations — binary appears clean",
                Style::default()
                    .fg(theme::SUCCESS)
                    .add_modifier(Modifier::ITALIC),
            )))
            .alignment(Alignment::Center)
            .block(block)
            .render(area, buf);

            return;
        }

        // =====================================================
        // with data
        // =====================================================
        StatefulWidget::render(
            List::new(recs.iter().enumerate().map(|(i, text)| {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {:02} ", i + 1),
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("│ ", Style::default().fg(theme::BORDER)),
                    Span::styled(text.as_str(), Style::default().fg(theme::SUCCESS_LIGHT)),
                ]))
            }))
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme::BORDER))
                    .title(Line::from(vec![
                        Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                        Span::styled(
                            "ACTIONABLE RECOMMENDATIONS ",
                            Style::default()
                                .fg(theme::SUCCESS_LIGHT)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]))
                    .title_bottom(Line::from(Span::styled(
                        format!(
                            " ↑/↓ j/k Navigate | {}/{} ",
                            self.list_state.selected().map_or(0, |i| i + 1),
                            recs.len()
                        ),
                        Style::default().fg(theme::MUTED),
                    ))),
            )
            .highlight_style(
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::REVERSED),
            )
            .highlight_symbol("▸ "),
            area,
            buf,
            &mut self.list_state,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_advice_navigation() {
        let mut tab = AdviceTab::new();
        assert_eq!(tab.list_state.selected(), Some(0));

        let key_down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        assert!(tab.handle_key(key_down, 5));
        assert_eq!(tab.list_state.selected(), Some(1));

        let key_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_k, 5));
        assert_eq!(tab.list_state.selected(), Some(0));
    }
}
