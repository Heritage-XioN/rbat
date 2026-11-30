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
use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
};
use crossterm::event::KeyEvent;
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
    pub fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Tab::Overview),
            1 => Some(Tab::Security),
            2 => Some(Tab::Disassembly),
            3 => Some(Tab::Entropy),
            4 => Some(Tab::Advice),
            _ => None,
        }
    }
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
    /// Returns an [`AppAction`] indicating whether to stay, return to Welcome, or quit.
    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction {
        match self.current_tab {
            Tab::Overview
                if self
                    .overview_tab
                    .handle_key(key, self.assessment.findings.len()) =>
            {
                AppAction::None
            }
            Tab::Security
                if self.security_tab.handle_key(
                    key,
                    self.analysis_result.packer_signatures.len()
                        + self.analysis_result.string_values.len(),
                ) =>
            {
                AppAction::None
            }
            Tab::Disassembly
                if self
                    .cfg_tab
                    .handle_key(key, self.analysis_result.cfg.as_ref()) =>
            {
                AppAction::None
            }
            Tab::Entropy
                if self
                    .entropy_tab
                    .handle_key(key, self.analysis_result.section_entropy.len()) =>
            {
                AppAction::None
            }
            Tab::Advice
                if self
                    .advice_tab
                    .handle_key(key, self.assessment.recommendations.len()) =>
            {
                AppAction::None
            }
            _ => match Keybindings::resolve(&key, KeyContext::Normal) {
                AppAction::CancelOrBack => AppAction::CancelOrBack,
                AppAction::SelectTab(idx) => {
                    if let Some(tab) = Tab::from_index(idx) {
                        self.current_tab = tab;
                    }
                    AppAction::None
                }
                AppAction::NextTab => {
                    self.current_tab = self.current_tab.next();
                    AppAction::None
                }
                AppAction::PrevTab => {
                    self.current_tab = self.current_tab.prev();
                    AppAction::None
                }
                _ => AppAction::None,
            },
        }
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
        Tabs::new(vec![
            Tab::Overview.title(),
            Tab::Security.title(),
            Tab::Disassembly.title(),
            Tab::Entropy.title(),
            Tab::Advice.title(),
        ])
        .block(Block::bordered().title(" RBAT - BINARY ANALYSIS DASHBOARD "))
        .highlight_style(
            Style::default()
                .fg(match self.current_tab {
                    Tab::Overview => theme::ACCENT,
                    Tab::Security => theme::PINK,
                    Tab::Disassembly => theme::ACCENT_DIM,
                    Tab::Entropy => theme::WARNING_LIGHT,
                    Tab::Advice => theme::SUCCESS_LIGHT,
                })
                .add_modifier(Modifier::BOLD),
        )
        .select(self.current_tab as usize)
        .divider("|")
        .render(area, buf);
    }

    fn render_footer(&self, area: Rect, buf: &mut Buffer) {
        Paragraph::new(
            " [Up/Down] Scroll | [Tab] Next Tab | [1-5] Tabs | [Esc] Return to Welcome | [^C] Quit ",
        )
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

    #[test]
    fn test_dashboard_handle_key() {
        let mut screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );

        // 'Esc' returns AppAction::CancelOrBack
        let key_esc = KeyEvent::new(
            crossterm::event::KeyCode::Esc,
            crossterm::event::KeyModifiers::NONE,
        );
        assert_eq!(screen.handle_key(key_esc), AppAction::CancelOrBack);

        // '2' switches to Security tab
        let key_2 = KeyEvent::new(
            crossterm::event::KeyCode::Char('2'),
            crossterm::event::KeyModifiers::NONE,
        );
        assert_eq!(screen.handle_key(key_2), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Security);

        // Tab advances to Disassembly tab
        let key_tab = KeyEvent::new(
            crossterm::event::KeyCode::Tab,
            crossterm::event::KeyModifiers::NONE,
        );
        assert_eq!(screen.handle_key(key_tab), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Disassembly);
    }
}
