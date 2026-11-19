//! # Results Dashboard Container
//!
//! Organizes the multi-tab interactive analysis dashboard:
//! - Overview (Target info, risk score, section entropy, top findings)
//! - Security (Packer signatures, YARA rules, finding details popup)
//! - CFG (3-pane browser with real-time function search filter & topology popup)
//! - Entropy (Detailed Shannon entropy table)
//! - Advice (Mitigation recommendations)

pub mod advice;
pub mod cfg;
pub mod entropy;
pub mod overview;
pub mod security;

use self::advice::AdviceTab;
use self::cfg::CfgTab;
use self::entropy::EntropyTab;
use self::overview::OverviewTab;
use self::security::SecurityTab;
use crate::tui::theme;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    widgets::{Block, Paragraph, Tabs, Widget},
};
use rbat::prelude::*;

/// Available dashboard views.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Overview = 0,
    Security = 1,
    Disassembly = 2, // CFG
    Entropy = 3,
    Advice = 4,
}

impl Tab {
    pub fn next(self) -> Self {
        match self {
            Tab::Overview => Tab::Security,
            Tab::Security => Tab::Disassembly,
            Tab::Disassembly => Tab::Entropy,
            Tab::Entropy => Tab::Advice,
            Tab::Advice => Tab::Overview,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Tab::Overview => Tab::Advice,
            Tab::Security => Tab::Overview,
            Tab::Disassembly => Tab::Security,
            Tab::Entropy => Tab::Disassembly,
            Tab::Advice => Tab::Entropy,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Tab::Overview => " [1] OVERVIEW ",
            Tab::Security => " [2] SECURITY ",
            Tab::Disassembly => " [3] CFG BROWSER ",
            Tab::Entropy => " [4] ENTROPY ",
            Tab::Advice => " [5] ADVICE ",
        }
    }
}

pub struct DashboardScreen {
    pub analysis_result: AnalysisResultOwned,
    pub assessment: RiskAssessment,
    pub current_tab: Tab,
    pub overview_tab: OverviewTab,
    pub security_tab: SecurityTab,
    pub cfg_tab: CfgTab,
    pub entropy_tab: EntropyTab,
    pub advice_tab: AdviceTab,
}

impl DashboardScreen {
    pub fn new(analysis_result: AnalysisResultOwned, assessment: RiskAssessment) -> Self {
        Self {
            analysis_result,
            assessment,
            current_tab: Tab::Overview,
            overview_tab: OverviewTab::new(),
            security_tab: SecurityTab::new(),
            cfg_tab: CfgTab::new(),
            entropy_tab: EntropyTab::new(),
            advice_tab: AdviceTab::new(),
        }
    }

    /// Handles keyboard events on the Dashboard.
    /// Returns `true` if user requested returning back to Welcome screen.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        // Delegate to active tab first
        let handled = match self.current_tab {
            Tab::Overview => {
                let total = self.assessment.findings.len();
                self.overview_tab.handle_key(key.code, total)
            }
            Tab::Security => {
                let total = self.analysis_result.packer_signatures.len()
                    + self.analysis_result.string_values.len();
                self.security_tab.handle_key(key.code, total)
            }
            Tab::Disassembly => {
                let cfg = self.analysis_result.cfg.as_ref();
                self.cfg_tab.handle_key(key, cfg)
            }
            Tab::Entropy => {
                let total = self.analysis_result.section_entropy.len();
                self.entropy_tab.handle_key(key.code, total)
            }
            Tab::Advice => {
                let total = self.assessment.recommendations.len();
                self.advice_tab.handle_key(key.code, total)
            }
        };

        if handled {
            return false;
        }

        // Global dashboard hotkeys
        match key.code {
            KeyCode::Char('1') => self.current_tab = Tab::Overview,
            KeyCode::Char('2') => self.current_tab = Tab::Security,
            KeyCode::Char('3') => self.current_tab = Tab::Disassembly,
            KeyCode::Char('4') => self.current_tab = Tab::Entropy,
            KeyCode::Char('5') => self.current_tab = Tab::Advice,
            KeyCode::Tab => {
                // If in CFG tab, tab switches pane inside CFG; otherwise switches tab
                if self.current_tab == Tab::Disassembly {
                    self.cfg_tab.active_pane = self.cfg_tab.active_pane.next();
                } else {
                    self.current_tab = self.current_tab.next();
                }
            }
            KeyCode::BackTab => {
                if self.current_tab == Tab::Disassembly {
                    self.cfg_tab.active_pane = self.cfg_tab.active_pane.prev();
                } else {
                    self.current_tab = self.current_tab.prev();
                }
            }
            KeyCode::Esc => {
                // Return to Welcome screen
                return true;
            }
            _ => {}
        }

        false
    }

    pub fn render(&mut self, area: Rect, buf: &mut Buffer) {
        let chunks = Layout::vertical([
            Constraint::Length(3), // Tabs bar
            Constraint::Min(0),    // Active tab body
            Constraint::Length(1), // Footer
        ])
        .split(area);

        self.render_tabs(chunks[0], buf);

        match self.current_tab {
            Tab::Overview => {
                self.overview_tab
                    .render(&self.analysis_result, &self.assessment, chunks[1], buf);
            }
            Tab::Security => {
                self.security_tab
                    .render(&self.analysis_result, &self.assessment, chunks[1], buf);
            }
            Tab::Disassembly => {
                self.cfg_tab.render(&self.analysis_result, chunks[1], buf);
            }
            Tab::Entropy => {
                self.entropy_tab
                    .render(&self.analysis_result, chunks[1], buf);
            }
            Tab::Advice => {
                self.advice_tab.render(&self.assessment, chunks[1], buf);
            }
        }

        self.render_footer(chunks[2], buf);
    }

    fn render_tabs(&self, area: Rect, buf: &mut Buffer) {
        let titles = vec![
            Tab::Overview.title(),
            Tab::Security.title(),
            Tab::Disassembly.title(),
            Tab::Entropy.title(),
            Tab::Advice.title(),
        ];

        let highlight_style = Style::default()
            .fg(match self.current_tab {
                Tab::Overview => theme::ACCENT,
                Tab::Security => theme::PINK,
                Tab::Disassembly => theme::ACCENT_DIM,
                Tab::Entropy => theme::WARNING_LIGHT,
                Tab::Advice => theme::SUCCESS_LIGHT,
            })
            .add_modifier(Modifier::BOLD);

        Tabs::new(titles)
            .block(Block::bordered().title(" RBAT - BINARY ANALYSIS DASHBOARD "))
            .highlight_style(highlight_style)
            .select(self.current_tab as usize)
            .divider("|")
            .render(area, buf);
    }

    fn render_footer(&self, area: Rect, buf: &mut Buffer) {
        let footer_text = match self.current_tab {
            Tab::Disassembly => {
                " [Tab/Arrows] Switch Pane | [Up/Down] Scroll | [/] Search | [Enter] Func Popup | [1-5] Tabs | [Esc] Welcome | [Q] Quit "
            }
            Tab::Security => {
                " [Up/Down] Scroll Findings | [Enter] Finding Popup | [Tab] Next Tab | [1-5] Tabs | [Esc] Welcome | [Q] Quit "
            }
            Tab::Overview => {
                " [Up/Down] Scroll Findings | [Enter] Hashes Popup | [Tab] Next Tab | [1-5] Tabs | [Esc] Welcome | [Q] Quit "
            }
            _ => {
                " [Up/Down] Scroll | [Tab] Next Tab | [1-5] Tabs | [Esc] Return to Welcome | [Q] Quit "
            }
        };

        Paragraph::new(footer_text)
            .style(
                Style::default()
                    .bg(theme::SURFACE)
                    .fg(theme::TEXT_SECONDARY),
            )
            .alignment(Alignment::Center)
            .render(area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tab_navigation() {
        let tab = Tab::Overview;
        let next = tab.next();
        assert_eq!(next, Tab::Security);
        let prev = next.prev();
        assert_eq!(prev, Tab::Overview);

        assert_eq!(Tab::Security.next(), Tab::Disassembly);
        assert_eq!(Tab::Disassembly.next(), Tab::Entropy);
        assert_eq!(Tab::Entropy.next(), Tab::Advice);
        assert_eq!(Tab::Advice.next(), Tab::Overview);

        assert_eq!(Tab::Overview.prev(), Tab::Advice);
        assert_eq!(Tab::Disassembly.prev(), Tab::Security);
        assert_eq!(Tab::Entropy.prev(), Tab::Disassembly);
    }

    #[test]
    fn test_dashboard_initial_state() {
        let screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );
        assert_eq!(screen.current_tab, Tab::Overview);
        assert_eq!(screen.overview_tab.list_state.selected(), Some(0));
        assert_eq!(screen.security_tab.list_state.selected(), Some(0));
        assert_eq!(screen.entropy_tab.table_state.selected(), Some(0));
        assert_eq!(screen.advice_tab.list_state.selected(), Some(0));
        assert_eq!(screen.cfg_tab.function_state.selected(), Some(0));
    }

    #[test]
    fn test_app_next_item_wrap() {
        let mut screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );

        // Overview tab with no findings
        screen.overview_tab.next(0);
        assert_eq!(screen.overview_tab.list_state.selected(), Some(0));

        // Switch to Security tab
        screen.current_tab = Tab::Security;
        screen.security_tab.next(0);
        assert_eq!(screen.security_tab.list_state.selected(), Some(0));
    }

    #[test]
    fn test_security_and_entropy_rendering_deterministic() {
        let mut result = AnalysisResult::default();
        result.packer_signatures.insert("UPX", vec![]);
        result.packer_signatures.insert("ASPack", vec![]);
        result.string_values.insert("rule_b", vec![]);
        result.string_values.insert("rule_a", vec![]);
        result.section_entropy.insert(".text", 6.2);
        result.section_entropy.insert(".data", 3.1);
        result.section_entropy.insert(".rdata", 4.5);

        let mut screen = DashboardScreen::new(result.to_owned(), RiskAssessment::default());
        let area = Rect::new(0, 0, 80, 24);
        let mut buf = Buffer::empty(area);

        // Verify render runs deterministically without panicking
        screen
            .security_tab
            .render(&screen.analysis_result, &screen.assessment, area, &mut buf);
        screen
            .entropy_tab
            .render(&screen.analysis_result, area, &mut buf);
    }
}
