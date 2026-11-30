//! # Security Findings Dashboard Tab
//!
//! Displays detected packer/compiler signatures and suspicious YARA rule matches
//! in a split-pane layout with a summary bar and detail popup overlay.

use std::rc::Rc;

use crate::tui::widgets::popup;
use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, StatefulWidget, Widget},
};
use rbat::prelude::*;

#[derive(Debug, Default)]
pub struct SecurityTab {
    pub list_state: ListState,
    pub show_detail_popup: bool,
}

impl SecurityTab {
    pub fn new() -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Self {
            list_state,
            show_detail_popup: false,
        }
    }

    pub fn next(&mut self, total_items: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i >= total_items.saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn previous(&mut self, total_items: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i == 0 {
                    total_items.saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn handle_key(&mut self, key: KeyEvent, total_items: usize) -> bool {
        match self.show_detail_popup {
            true => match Keybindings::resolve(&key, KeyContext::Modal) {
                AppAction::ClosePopup => {
                    self.show_detail_popup = false;
                    true
                }
                _ => false,
            },
            false => match Keybindings::resolve(&key, KeyContext::Normal) {
                AppAction::NavigateDown => {
                    self.next(total_items);
                    true
                }
                AppAction::NavigateUp => {
                    self.previous(total_items);
                    true
                }
                AppAction::Confirm if total_items > 0 => {
                    self.show_detail_popup = true;
                    true
                }
                _ => false,
            },
        }
    }

    /// Collect and sort packer signatures alphabetically.
    fn sorted_packers(
        analysis_result: &AnalysisResultOwned,
    ) -> Vec<(&String, &Vec<YaraMatchesOwned>)> {
        let mut packers: Vec<_> = analysis_result.packer_signatures.iter().collect();
        packers.sort_by_key(|(rule, _)| rule.as_str());
        packers
    }

    /// Collect and sort YARA string indicators alphabetically.
    fn sorted_yaras(
        analysis_result: &AnalysisResultOwned,
    ) -> Vec<(&String, &Vec<YaraMatchesOwned>)> {
        let mut yaras: Vec<_> = analysis_result.string_values.iter().collect();
        yaras.sort_by_key(|(rule, _)| rule.as_str());
        yaras
    }

    // ======================== LAYOUT SETUP =================================

    fn setup_layout(area: Rect) -> (Rect, Rc<[Rect]>) {
        let rows = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).split(area);
        // ── Split pane: left 50% + right 50% ──
        let cols = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[1]);
        (rows[0], cols)
    }

    fn packer_panel_lyout(area: Rect, buf: &mut Buffer) -> Rect {
        let block = Block::new()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::BORDER))
            .title(Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                Span::styled(
                    "PACKER / CRYPTER SIGNATURES ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));

        let inner = block.inner(area);
        block.render(area, buf);
        inner
    }

    fn string_indicator_layout(area: Rect, buf: &mut Buffer) -> Rect {
        let block = Block::new()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::BORDER))
            .title(Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                Span::styled(
                    "STRING INDICATOR MATCHES ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));

        let inner = block.inner(area);
        block.render(area, buf);
        inner
    }

    // ====================== RENDER METHODS ========================================

    pub fn render(
        &mut self,
        analysis_result: &AnalysisResultOwned,
        _assessment: &RiskAssessment,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let packers = Self::sorted_packers(analysis_result);
        let yaras = Self::sorted_yaras(analysis_result);
        let (row, cols) = Self::setup_layout(area);
        let selected = self.list_state.selected().unwrap_or(0);
        // =================================================================================
        // Summary bar
        // =================================================================================
        Self::render_summary_bar(packers.len(), yaras.len(), row, buf);

        // =========================================================================
        // Left panel: Packer / Crypter Signatures
        // =========================================================================
        self.render_packer_panel(&packers, selected, cols[0], buf);

        // ==========================================================================
        //  Right panel: String Indicator Matches
        // ==========================================================================
        self.render_string_indicator_panel(&yaras, selected, packers.len(), cols[1], buf);

        // ===================================================================
        // Detail popup overlay
        // ===================================================================
        if self.show_detail_popup {
            Self::render_detail_popup(&packers, &yaras, selected, area, buf);
        }
    }

    fn render_summary_bar(packer_count: usize, yara_count: usize, area: Rect, buf: &mut Buffer) {
        Paragraph::new(Line::from(vec![
            Span::styled(" ⚠ ", Style::default().fg(theme::DANGER_LIGHT)),
            Span::styled(
                format!("{packer_count} Packer Signatures"),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled("   ◈ ", Style::default().fg(theme::ACCENT_DIM)),
            Span::styled(
                format!("{yara_count} String Indicators"),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled("   Σ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{} Total Findings ", packer_count + yara_count),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
        .style(Style::default().bg(theme::SURFACE))
        .render(area, buf);
    }

    fn render_packer_panel(
        &self,
        packers: &[(&String, &Vec<YaraMatchesOwned>)],
        selected: usize,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let inner = Self::packer_panel_lyout(area, buf);

        // empty instance
        if packers.is_empty() {
            let msg = Paragraph::new(Line::from(Span::styled(
                "(no signatures detected)",
                Style::default().fg(theme::MUTED),
            )))
            .alignment(Alignment::Center);
            // Center vertically
            let v = Layout::vertical([
                Constraint::Length(inner.height / 2),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .split(inner);
            msg.render(v[1], buf);
            return;
        }

        // local ListState for rendering the left panel only
        let mut local_state = ListState::default();
        if selected < packers.len() {
            local_state.select(Some(selected));
        }

        // with data
        StatefulWidget::render(
            List::new(packers.iter().enumerate().map(|(i, (rule, matches))| {
                let is_selected = i == selected;
                let icon_style = if is_selected {
                    Style::default()
                        .fg(theme::DANGER_LIGHT)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme::DANGER_LIGHT)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(" ⚠ ", icon_style),
                    Span::styled(rule.as_str(), Style::default().fg(theme::TEXT)),
                    Span::styled(
                        format!("  ({} matches)", matches.len()),
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                ]))
            }))
            .highlight_style(
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            )
            .highlight_symbol("▸ "),
            inner,
            buf,
            &mut local_state,
        );
    }

    fn render_string_indicator_panel(
        &self,
        yaras: &[(&String, &Vec<YaraMatchesOwned>)],
        selected: usize,
        packer_count: usize,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let inner = Self::string_indicator_layout(area, buf);

        // empty state
        if yaras.is_empty() {
            let msg = Paragraph::new(Line::from(Span::styled(
                "(no indicators detected)",
                Style::default().fg(theme::MUTED),
            )))
            .alignment(Alignment::Center);
            let v = Layout::vertical([
                Constraint::Length(inner.height / 2),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .split(inner);
            msg.render(v[1], buf);
            return;
        }

        // local ListState for rendering the right panel only
        let mut local_state = ListState::default();
        if selected >= packer_count {
            local_state.select(Some(selected - packer_count));
        }

        // with data
        StatefulWidget::render(
            List::new(yaras.iter().enumerate().map(|(i, (rule, matches))| {
                let global_idx = packer_count + i;
                let is_selected = global_idx == selected;
                let icon_style = if is_selected {
                    Style::default()
                        .fg(theme::ACCENT_DIM)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme::ACCENT_DIM)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(" ◈ ", icon_style),
                    Span::styled(rule.as_str(), Style::default().fg(theme::TEXT)),
                    Span::styled(
                        format!("  ({} matches)", matches.len()),
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                ]))
            }))
            .highlight_style(
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            )
            .highlight_symbol("▸ "),
            inner,
            buf,
            &mut local_state,
        );
    }

    fn render_detail_popup(
        packers: &[(&String, &Vec<YaraMatchesOwned>)],
        yaras: &[(&String, &Vec<YaraMatchesOwned>)],
        selected_idx: usize,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let popup_area = popup::centered_rect_fixed(72, 16, area);
        popup::clear_area(popup_area, buf);

        let mut content = Vec::new();
        content.push(Line::from(""));

        if selected_idx < packers.len() {
            let (rule, matches) = packers[selected_idx];
            content.push(Line::from(vec![
                Span::styled(
                    "  Type:      ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "Packer / Crypter Signature",
                    Style::default().fg(theme::DANGER_LIGHT),
                ),
            ]));
            content.push(Line::from(vec![
                Span::styled(
                    "  Signature: ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    rule.as_str(),
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            content.push(Line::from(vec![
                Span::styled(
                    "  Matches:   ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("{} detected occurrence(s)", matches.len())),
            ]));
            content.push(Line::from(Span::styled(
                "  ─────────────────────────────────────────",
                Style::default().fg(theme::BORDER),
            )));
            for (i, m) in matches.iter().take(4).enumerate() {
                content.push(Line::from(vec![
                    Span::styled(
                        format!("    [{}] ", i + 1),
                        Style::default().fg(theme::MUTED),
                    ),
                    Span::raw(format!(
                        "Section '{}' at file offset 0x{:X}",
                        m.section(),
                        m.offset()
                    )),
                ]));
            }
            if matches.len() > 4 {
                content.push(Line::from(Span::styled(
                    format!("    … and {} more", matches.len() - 4),
                    Style::default().fg(theme::MUTED),
                )));
            }
        } else {
            let yara_idx = selected_idx.saturating_sub(packers.len());
            if let Some((rule, matches)) = yaras.get(yara_idx) {
                content.push(Line::from(vec![
                    Span::styled(
                        "  Type:      ",
                        Style::default()
                            .fg(theme::PINK)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        "Suspicious YARA Indicator",
                        Style::default().fg(theme::ACCENT),
                    ),
                ]));
                content.push(Line::from(vec![
                    Span::styled(
                        "  Rule:      ",
                        Style::default()
                            .fg(theme::PINK)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        *rule,
                        Style::default()
                            .fg(theme::TEXT)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
                content.push(Line::from(vec![
                    Span::styled(
                        "  Matches:   ",
                        Style::default()
                            .fg(theme::PINK)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("{} pattern occurrence(s)", matches.len())),
                ]));
                content.push(Line::from(Span::styled(
                    "  ─────────────────────────────────────────",
                    Style::default().fg(theme::BORDER),
                )));
                for (i, m) in matches.iter().take(4).enumerate() {
                    content.push(Line::from(vec![
                        Span::styled(
                            format!("    [{}] ", i + 1),
                            Style::default().fg(theme::MUTED),
                        ),
                        Span::raw(format!(
                            "0x{:X} in {}: \"{}\"",
                            m.offset(),
                            m.section(),
                            m.data()
                        )),
                    ]));
                }
                if matches.len() > 4 {
                    content.push(Line::from(Span::styled(
                        format!("    … and {} more", matches.len() - 4),
                        Style::default().fg(theme::MUTED),
                    )));
                }
            }
        }

        content.push(Line::from(""));
        content.push(Line::from(vec![
            Span::styled("  ⏎ ", Style::default().fg(theme::MUTED)),
            Span::styled(
                "[Esc/Enter] Close",
                Style::default()
                    .fg(theme::TEXT_SECONDARY)
                    .add_modifier(Modifier::ITALIC),
            ),
        ]));

        Paragraph::new(content)
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme::ACCENT_DIM))
                    .title(Line::from(vec![
                        Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                        Span::styled(
                            "SECURITY FINDING DETAILS ",
                            Style::default()
                                .fg(theme::ACCENT)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]))
                    .style(Style::default().bg(theme::CARD)),
            )
            .render(popup_area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_security_popup_close_with_esc() {
        let mut tab = SecurityTab::new();
        tab.show_detail_popup = true;

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let handled = tab.handle_key(key_esc, 5);

        assert!(handled);
        assert!(!tab.show_detail_popup);
    }
}
