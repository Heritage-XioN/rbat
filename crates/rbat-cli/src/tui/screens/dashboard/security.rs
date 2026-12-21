//! # Security Findings Dashboard Tab
//!
//! Displays detected packer/compiler signatures and suspicious YARA rule matches
//! in a split-pane layout with a summary bar, dedicated per-pane scroll states,
//! and a detail popup overlay.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        card_block,
        nav::{self, NavDirection},
        popup,
    },
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, StatefulWidget, Widget},
};
use rbat::prelude::*;

/// Active panel inside [`SecurityTab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityPane {
    #[default]
    Packers,
    StringIndicators,
}

#[derive(Debug, Default)]
pub struct SecurityTab {
    pub active_pane: SecurityPane,
    pub packer_state: ListState,
    pub yara_state: ListState,
    pub show_detail_popup: bool,
}

impl SecurityTab {
    pub const fn sync_selection(&mut self, packer_count: usize, yara_count: usize) {
        if packer_count > 0 {
            self.active_pane = SecurityPane::Packers;
            self.packer_state.select(Some(0));
            self.yara_state.select(None);
        } else if yara_count > 0 {
            self.active_pane = SecurityPane::StringIndicators;
            self.packer_state.select(None);
            self.yara_state.select(Some(0));
        } else {
            self.packer_state.select(None);
            self.yara_state.select(None);
        }
    }

    pub const fn is_modal_active(&self) -> bool {
        self.show_detail_popup
    }

    pub const fn has_selection(&self) -> bool {
        self.packer_state.selected().is_some() || self.yara_state.selected().is_some()
    }

    pub const fn step(&mut self, packer_count: usize, yara_count: usize, dir: NavDirection) {
        match self.active_pane {
            SecurityPane::Packers => {
                nav::step_list(&mut self.packer_state, packer_count, dir);
                self.yara_state.select(None);
            }
            SecurityPane::StringIndicators => {
                nav::step_list(&mut self.yara_state, yara_count, dir);
                self.packer_state.select(None);
            }
        }
    }

    const fn focus_pane(
        &mut self,
        target: SecurityPane,
        packer_count: usize,
        yara_count: usize,
    ) -> bool {
        match target {
            SecurityPane::Packers if packer_count > 0 => {
                self.active_pane = SecurityPane::Packers;
                if self.packer_state.selected().is_none() {
                    self.packer_state.select(Some(0));
                }
                self.yara_state.select(None);
                true
            }
            SecurityPane::StringIndicators if yara_count > 0 => {
                self.active_pane = SecurityPane::StringIndicators;
                if self.yara_state.selected().is_none() {
                    self.yara_state.select(Some(0));
                }
                self.packer_state.select(None);
                true
            }
            _ => false,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, packer_count: usize, yara_count: usize) -> bool {
        if self.show_detail_popup {
            match Keybindings::resolve(&key, KeyContext::Modal) {
                AppAction::ClosePopup => {
                    self.show_detail_popup = false;
                    true
                }
                _ => false,
            }
        } else {
            match Keybindings::resolve(&key, KeyContext::Normal) {
                AppAction::NavigateDown => {
                    self.step(packer_count, yara_count, NavDirection::Next);
                    true
                }
                AppAction::NavigateUp => {
                    self.step(packer_count, yara_count, NavDirection::Prev);
                    true
                }
                AppAction::NavigateLeft => {
                    self.focus_pane(SecurityPane::Packers, packer_count, yara_count)
                }
                AppAction::NavigateRight => {
                    self.focus_pane(SecurityPane::StringIndicators, packer_count, yara_count)
                }
                AppAction::Confirm if self.has_selection() => {
                    self.show_detail_popup = true;
                    true
                }
                _ => false,
            }
        }
    }

    // ====================== HELPERS ===================================

    /// Collects and sorts YARA rule match entries alphabetically by rule name.
    fn sorted_yara_entries<'a>(
        entries: impl Iterator<Item = (&'a String, &'a Vec<YaraMatchesOwned>)>,
    ) -> Vec<(&'a str, &'a [YaraMatchesOwned])> {
        let mut sorted: Vec<_> = entries
            .map(|(rule, matches)| (rule.as_str(), matches.as_slice()))
            .collect();
        sorted.sort_by_key(|(rule, _)| *rule);
        sorted
    }

    // ====================== RENDER METHODS ========================================

    pub fn render(&mut self, analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let packers = Self::sorted_yara_entries(analysis_result.packer_signatures.iter());
        let yaras = Self::sorted_yara_entries(analysis_result.string_values.iter());

        let [summary_area, body_area] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
        let [packers_area, yaras_area] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(body_area);

        // =================================================================================
        // Summary bar
        // =================================================================================
        Self::render_summary_bar(packers.len(), yaras.len(), summary_area, buf);

        // =========================================================================
        // Left panel: Packer / Crypter Signatures
        // =========================================================================
        Self::render_finding_panel(
            "PACKER / CRYPTER SIGNATURES",
            &packers,
            &mut self.packer_state,
            " ⚠ ",
            theme::DANGER_LIGHT,
            "(no signatures detected)",
            packers_area,
            buf,
        );

        // ==========================================================================
        // Right panel: String Indicator Matches
        // ==========================================================================
        Self::render_finding_panel(
            "STRING INDICATOR MATCHES",
            &yaras,
            &mut self.yara_state,
            " ◈ ",
            theme::ACCENT_DIM,
            "(no indicators detected)",
            yaras_area,
            buf,
        );

        // ===================================================================
        // Detail popup overlay
        // ===================================================================
        if self.show_detail_popup {
            self.render_detail_popup(&packers, &yaras, area, buf);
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

    #[allow(clippy::too_many_arguments)]
    fn render_finding_panel(
        title: &str,
        entries: &[(&str, &[YaraMatchesOwned])],
        state: &mut ListState,
        icon: &'static str,
        icon_color: Color,
        empty_label: &'static str,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let block = card_block(title, theme::TEXT);
        let inner = block.inner(area);
        block.render(area, buf);

        if entries.is_empty() {
            let [_top, mid, _bottom] = Layout::vertical([
                Constraint::Length(inner.height / 2),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .areas(inner);
            Paragraph::new(Line::from(Span::styled(
                empty_label,
                Style::default().fg(theme::MUTED),
            )))
            .alignment(Alignment::Center)
            .render(mid, buf);
            return;
        }

        StatefulWidget::render(
            List::new(entries.iter().map(|(rule, matches)| {
                ListItem::new(Line::from(vec![
                    Span::styled(icon, Style::default().fg(icon_color)),
                    Span::styled(*rule, Style::default().fg(theme::TEXT)),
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
            state,
        );
    }

    // ====================== DETAIL POPUP HELPERS ===================================

    fn push_detail_row(
        content: &mut Vec<Line<'_>>,
        label: &'static str,
        value: impl Into<String>,
        value_style: Style,
    ) {
        content.push(Line::from(vec![
            Span::styled(
                format!("  {label:<11}"),
                Style::default()
                    .fg(theme::PINK)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(value.into(), value_style),
        ]));
    }

    fn selected_detail_entry<'a>(
        &self,
        packers: &[(&'a str, &'a [YaraMatchesOwned])],
        yaras: &[(&'a str, &'a [YaraMatchesOwned])],
    ) -> Option<(SecurityPane, &'a str, &'a [YaraMatchesOwned])> {
        match self.active_pane {
            SecurityPane::Packers => self
                .packer_state
                .selected()
                .and_then(|i| packers.get(i))
                .map(|(rule, matches)| (SecurityPane::Packers, *rule, *matches)),
            SecurityPane::StringIndicators => self
                .yara_state
                .selected()
                .and_then(|i| yaras.get(i))
                .map(|(rule, matches)| (SecurityPane::StringIndicators, *rule, *matches)),
        }
    }

    fn push_selected_detail_lines(
        content: &mut Vec<Line<'_>>,
        pane: SecurityPane,
        rule: &str,
        matches: &[YaraMatchesOwned],
    ) {
        let (type_text, type_color, rule_label, count_suffix) = match pane {
            SecurityPane::Packers => (
                "Packer / Crypter Signature",
                theme::DANGER_LIGHT,
                "Signature:",
                "detected occurrence(s)",
            ),
            SecurityPane::StringIndicators => (
                "Suspicious YARA Indicator",
                theme::ACCENT,
                "Rule:",
                "pattern occurrence(s)",
            ),
        };

        Self::push_detail_row(content, "Type:", type_text, Style::default().fg(type_color));
        Self::push_detail_row(
            content,
            rule_label,
            rule,
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        );
        Self::push_detail_row(
            content,
            "Matches:",
            format!("{} {count_suffix}", matches.len()),
            Style::default(),
        );
        content.push(Line::from(Span::styled(
            "  ─────────────────────────────────────────",
            Style::default().fg(theme::BORDER),
        )));

        for (i, m) in matches.iter().take(4).enumerate() {
            let summary = match pane {
                SecurityPane::Packers => {
                    format!(
                        "Section '{}' at file offset 0x{:X}",
                        m.section(),
                        m.offset()
                    )
                }
                SecurityPane::StringIndicators => {
                    format!("0x{:X} in {}: \"{}\"", m.offset(), m.section(), m.data())
                }
            };
            content.push(Line::from(vec![
                Span::styled(
                    format!("    [{}] ", i + 1),
                    Style::default().fg(theme::MUTED),
                ),
                Span::raw(summary),
            ]));
        }
        if matches.len() > 4 {
            content.push(Line::from(Span::styled(
                format!("    … and {} more", matches.len() - 4),
                Style::default().fg(theme::MUTED),
            )));
        }
    }

    fn render_detail_popup(
        &self,
        packers: &[(&str, &[YaraMatchesOwned])],
        yaras: &[(&str, &[YaraMatchesOwned])],
        area: Rect,
        buf: &mut Buffer,
    ) {
        let inner = popup::render_popup_frame(
            72,
            16,
            area,
            buf,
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
        );

        let mut content = vec![Line::from("")];
        if let Some((pane, rule, matches)) = self.selected_detail_entry(packers, yaras) {
            Self::push_selected_detail_lines(&mut content, pane, rule, matches);
        }

        content.push(Line::from(""));
        content.push(Line::from(vec![
            Span::styled("  ⏎ ", Style::default().fg(theme::MUTED)),
            Span::styled(
                "[Esc] Close",
                Style::default()
                    .fg(theme::TEXT_SECONDARY)
                    .add_modifier(Modifier::ITALIC),
            ),
        ]));

        Paragraph::new(content).render(inner, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_security_popup_close_with_esc() {
        let mut tab = SecurityTab {
            show_detail_popup: true,
            ..Default::default()
        };

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(tab.handle_key(key_esc, 2, 3));
        assert!(!tab.show_detail_popup);
    }

    #[test]
    fn test_security_dedicated_pane_traversal_and_empty_none() {
        let mut tab = SecurityTab::default();
        assert_eq!(tab.packer_state.selected(), None);
        assert_eq!(tab.yara_state.selected(), None);

        // Empty panes remain None
        tab.step(0, 0, NavDirection::Next);
        assert_eq!(tab.packer_state.selected(), None);
        assert_eq!(tab.yara_state.selected(), None);

        // Sync onto 2 packers and 2 yaras
        tab.sync_selection(2, 2);
        assert_eq!(tab.active_pane, SecurityPane::Packers);
        assert_eq!(tab.packer_state.selected(), Some(0));
        assert_eq!(tab.yara_state.selected(), None);

        // Step forward and backward wraps within Packers without jumping to StringIndicators
        tab.step(2, 2, NavDirection::Next);
        assert_eq!(tab.active_pane, SecurityPane::Packers);
        assert_eq!(tab.packer_state.selected(), Some(1));
        assert_eq!(tab.yara_state.selected(), None);

        tab.step(2, 2, NavDirection::Next);
        assert_eq!(tab.active_pane, SecurityPane::Packers);
        assert_eq!(tab.packer_state.selected(), Some(0));
        assert_eq!(tab.yara_state.selected(), None);

        tab.step(2, 2, NavDirection::Prev);
        assert_eq!(tab.active_pane, SecurityPane::Packers);
        assert_eq!(tab.packer_state.selected(), Some(1));
        assert_eq!(tab.yara_state.selected(), None);

        // Right arrow switches focus to StringIndicators; vertical step wraps within it
        let key_right = KeyEvent::new(KeyCode::Right, KeyModifiers::NONE);
        assert!(tab.handle_key(key_right, 2, 2));
        assert_eq!(tab.active_pane, SecurityPane::StringIndicators);
        assert_eq!(tab.packer_state.selected(), None);
        assert_eq!(tab.yara_state.selected(), Some(0));

        tab.step(2, 2, NavDirection::Prev);
        assert_eq!(tab.active_pane, SecurityPane::StringIndicators);
        assert_eq!(tab.packer_state.selected(), None);
        assert_eq!(tab.yara_state.selected(), Some(1));

        tab.step(2, 2, NavDirection::Next);
        assert_eq!(tab.active_pane, SecurityPane::StringIndicators);
        assert_eq!(tab.packer_state.selected(), None);
        assert_eq!(tab.yara_state.selected(), Some(0));

        // Left arrow switches focus back to Packers
        let key_left = KeyEvent::new(KeyCode::Left, KeyModifiers::NONE);
        assert!(tab.handle_key(key_left, 2, 2));
        assert_eq!(tab.active_pane, SecurityPane::Packers);
        assert_eq!(tab.packer_state.selected(), Some(0));
        assert_eq!(tab.yara_state.selected(), None);
    }
}
