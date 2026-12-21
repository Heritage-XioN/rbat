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
    style::{Color, Modifier, Style},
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
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::Security,
        Self::Disassembly,
        Self::Entropy,
        Self::Advice,
    ];

    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::Overview),
            1 => Some(Self::Security),
            2 => Some(Self::Disassembly),
            3 => Some(Self::Entropy),
            4 => Some(Self::Advice),
            _ => None,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Security,
            Self::Security => Self::Disassembly,
            Self::Disassembly => Self::Entropy,
            Self::Entropy => Self::Advice,
            Self::Advice => Self::Overview,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::Advice,
            Self::Security => Self::Overview,
            Self::Disassembly => Self::Security,
            Self::Entropy => Self::Disassembly,
            Self::Advice => Self::Entropy,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Overview => " [1] OVERVIEW ",
            Self::Security => " [2] SECURITY ",
            Self::Disassembly => " [3] CFG BROWSER ",
            Self::Entropy => " [4] ENTROPY ",
            Self::Advice => " [5] ADVICE ",
        }
    }

    pub const fn color(self) -> Color {
        match self {
            Self::Overview => theme::ACCENT,
            Self::Security => theme::PINK,
            Self::Disassembly => theme::ACCENT_DIM,
            Self::Entropy => theme::WARNING_LIGHT,
            Self::Advice => theme::SUCCESS_LIGHT,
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
        let mut overview_tab = OverviewTab::default();
        overview_tab.sync_selection(assessment.findings.len());

        let mut security_tab = SecurityTab::default();
        security_tab.sync_selection(
            analysis_result.packer_signatures.len(),
            analysis_result.string_values.len(),
        );

        let cfg_tab = CfgTab::new(&analysis_result);

        let mut entropy_tab = EntropyTab::default();
        entropy_tab.sync_selection(analysis_result.section_entropy.len());

        let mut advice_tab = AdviceTab::default();
        advice_tab.sync_selection(assessment.recommendations.len());

        Self {
            analysis_result,
            assessment,
            current_tab: Tab::Overview,
            overview_tab,
            security_tab,
            cfg_tab,
            entropy_tab,
            advice_tab,
        }
    }

    const fn active_tab_captures_navigation(&self) -> bool {
        match self.current_tab {
            Tab::Overview => self.overview_tab.is_modal_active(),
            Tab::Security => self.security_tab.is_modal_active(),
            Tab::Disassembly => self.cfg_tab.is_overlay_active(),
            Tab::Entropy | Tab::Advice => false,
        }
    }

    /// Handles keyboard events on the Dashboard.
    /// Returns an [`AppAction`] indicating whether to stay, return to Welcome, or quit.
    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction {
        let handled = match self.current_tab {
            Tab::Overview => self
                .overview_tab
                .handle_key(key, self.assessment.findings.len()),
            Tab::Security => self.security_tab.handle_key(
                key,
                self.analysis_result.packer_signatures.len(),
                self.analysis_result.string_values.len(),
            ),
            Tab::Disassembly => self
                .cfg_tab
                .handle_key(key, self.analysis_result.cfg.as_ref()),
            Tab::Entropy => self
                .entropy_tab
                .handle_key(key, self.analysis_result.section_entropy.len()),
            Tab::Advice => self
                .advice_tab
                .handle_key(key, self.assessment.recommendations.len()),
        };

        if handled || self.active_tab_captures_navigation() {
            return AppAction::None;
        }

        match Keybindings::resolve(&key, KeyContext::Normal) {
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
        }
    }

    // ================= RENDER METHODS ===========================

    pub fn render(&mut self, area: Rect, buf: &mut Buffer) {
        let [tabs_area, body_area, footer_area] = Layout::vertical([
            Constraint::Length(3), // Tabs bar
            Constraint::Min(0),    // Active tab body
            Constraint::Length(1), // Footer
        ])
        .areas(area);

        // ============================================
        // Tabs bar
        // ============================================
        self.render_tabs(tabs_area, buf);

        // ============================================
        // Active tab body
        // ============================================
        match self.current_tab {
            Tab::Overview => {
                self.overview_tab
                    .render(&self.analysis_result, &self.assessment, body_area, buf);
            }
            Tab::Security => {
                self.security_tab
                    .render(&self.analysis_result, body_area, buf);
            }
            Tab::Disassembly => {
                self.cfg_tab.render(&self.analysis_result, body_area, buf);
            }
            Tab::Entropy => {
                self.entropy_tab
                    .render(&self.analysis_result, body_area, buf);
            }
            Tab::Advice => {
                self.advice_tab.render(&self.assessment, body_area, buf);
            }
        }

        // ============================================
        // Footer
        // ============================================
        Self::render_footer(footer_area, buf);
    }

    fn render_tabs(&self, area: Rect, buf: &mut Buffer) {
        Tabs::new(Tab::ALL.into_iter().map(Tab::title))
            .block(Block::bordered().title(" RBAT - BINARY ANALYSIS DASHBOARD "))
            .highlight_style(
                Style::default()
                    .fg(self.current_tab.color())
                    .add_modifier(Modifier::BOLD),
            )
            .select(self.current_tab as usize)
            .divider("|")
            .render(area, buf);
    }

    fn render_footer(area: Rect, buf: &mut Buffer) {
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
    use crate::tui::widgets::nav::NavDirection;
    use crossterm::event::{KeyCode, KeyModifiers};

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
    fn test_dashboard_initial_state_empty_is_none() {
        let screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );
        assert_eq!(screen.current_tab, Tab::Overview);
        assert_eq!(screen.overview_tab.list_state.selected(), None);
        assert_eq!(screen.security_tab.packer_state.selected(), None);
        assert_eq!(screen.security_tab.yara_state.selected(), None);
        assert_eq!(screen.entropy_tab.table_state.selected(), None);
        assert_eq!(screen.advice_tab.list_state.selected(), None);
        assert_eq!(screen.cfg_tab.function_state.selected(), None);
    }

    #[test]
    fn test_app_next_item_wrap_and_empty_none() {
        let mut screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );

        // Empty lists remain None
        screen.overview_tab.next(0);
        assert_eq!(screen.overview_tab.list_state.selected(), None);

        screen.current_tab = Tab::Security;
        screen.security_tab.step(0, 0, NavDirection::Next);
        assert_eq!(screen.security_tab.packer_state.selected(), None);
        assert_eq!(screen.security_tab.yara_state.selected(), None);

        // Populated list wraps cleanly
        screen.overview_tab.next(2);
        assert_eq!(screen.overview_tab.list_state.selected(), Some(0));
        screen.overview_tab.next(2);
        assert_eq!(screen.overview_tab.list_state.selected(), Some(1));
        screen.overview_tab.next(2);
        assert_eq!(screen.overview_tab.list_state.selected(), Some(0));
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
        assert_eq!(screen.security_tab.packer_state.selected(), Some(0));
        assert_eq!(screen.entropy_tab.table_state.selected(), Some(0));

        let area = Rect::new(0, 0, 80, 24);
        let mut buf = Buffer::empty(area);

        // Verify render runs deterministically without panicking
        screen
            .security_tab
            .render(&screen.analysis_result, area, &mut buf);
        screen
            .entropy_tab
            .render(&screen.analysis_result, area, &mut buf);
    }

    #[test]
    fn test_dashboard_handle_key_and_overlay_isolation() {
        let mut screen = DashboardScreen::new(
            AnalysisResult::default().to_owned(),
            RiskAssessment::default(),
        );

        // 'Esc' returns AppAction::CancelOrBack when no modal is open
        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(screen.handle_key(key_esc), AppAction::CancelOrBack);

        // Open hash popup on Overview; Tab and '2' must NOT switch tabs behind the modal
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(screen.handle_key(key_enter), AppAction::None);
        assert!(screen.overview_tab.show_hash_popup);

        let key_tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        let key_2 = KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE);
        assert_eq!(screen.handle_key(key_tab), AppAction::None);
        assert_eq!(screen.handle_key(key_2), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Overview);

        // Close hash popup with Esc
        assert_eq!(screen.handle_key(key_esc), AppAction::None);
        assert!(!screen.overview_tab.show_hash_popup);

        // Now '2' switches to Security tab
        assert_eq!(screen.handle_key(key_2), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Security);

        // Tab advances to Disassembly tab
        assert_eq!(screen.handle_key(key_tab), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Disassembly);

        // Activate CFG search; Tab must stay on Disassembly
        let key_slash = KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE);
        assert_eq!(screen.handle_key(key_slash), AppAction::None);
        assert!(screen.cfg_tab.search_active);
        assert_eq!(screen.handle_key(key_tab), AppAction::None);
        assert_eq!(screen.current_tab, Tab::Disassembly);
    }
}
