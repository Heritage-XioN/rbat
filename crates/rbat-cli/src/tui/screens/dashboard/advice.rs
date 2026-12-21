//! # Security Recommendations & Remediation Tab
//!
//! Renders actionable threat remediation steps and analyst guidance as
//! numbered recommendation cards with a summary header and scroll indicator.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        card_block,
        nav::{self, NavDirection},
    },
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, List, ListItem, ListState, Paragraph, StatefulWidget, Widget},
};
use rbat::prelude::*;

#[derive(Debug, Default)]
pub struct AdviceTab {
    pub list_state: ListState,
}

impl AdviceTab {
    pub fn sync_selection(&mut self, total_recs: usize) {
        self.list_state.select((total_recs > 0).then_some(0));
    }

    pub fn next(&mut self, total_recs: usize) {
        nav::step_list(&mut self.list_state, total_recs, NavDirection::Next);
    }

    pub fn previous(&mut self, total_recs: usize) {
        nav::step_list(&mut self.list_state, total_recs, NavDirection::Prev);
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

    // ====================== HELPERS ===================================

    fn recommendations_block() -> Block<'static> {
        card_block("ACTIONABLE RECOMMENDATIONS", theme::SUCCESS_LIGHT)
    }

    // ================= RENDER METHODS ===========================

    pub fn render(&mut self, assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        // =======================================
        // Empty state
        // =====================================
        let recs = &assessment.recommendations;
        if recs.is_empty() {
            Paragraph::new(Line::from(Span::styled(
                "✓ No actionable recommendations — binary appears clean",
                Style::default()
                    .fg(theme::SUCCESS)
                    .add_modifier(Modifier::ITALIC),
            )))
            .alignment(Alignment::Center)
            .block(Self::recommendations_block())
            .render(area, buf);
            return;
        }

        // ===============================================
        // With data
        // ==============================================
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
                Self::recommendations_block().title_bottom(Line::from(Span::styled(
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
        let mut tab = AdviceTab::default();
        assert_eq!(tab.list_state.selected(), None);

        let key_down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        assert!(tab.handle_key(key_down, 5));
        assert_eq!(tab.list_state.selected(), Some(0));

        let key_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_k, 5));
        assert_eq!(tab.list_state.selected(), Some(4));

        // Empty list clears selection to None
        assert!(tab.handle_key(key_down, 0));
        assert_eq!(tab.list_state.selected(), None);
    }
}
