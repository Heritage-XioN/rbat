//! # Analyzer Session Configuration & Settings Modal
//!
//! Provides session-persistent configuration for the `AnalyzerBuilder`, including
//! disassembler backend selection, custom rules directory, FLIRT signatures directory,
//! and severity override tables.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{popup, text_input},
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Widget},
};
use rbat::prelude::*;
use std::path::{Path, PathBuf};
use tui_input::Input;

/// Session-persistent analyzer builder configuration.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerSessionConfig {
    /// Active disassembly engine.
    pub backend: DisassemblerBackend,
    /// Optional directory containing external capa rules.
    pub custom_rules_dir: Option<PathBuf>,
    /// Optional directory containing external FLIRT signatures.
    pub custom_signatures_dir: Option<PathBuf>,
    /// Optional path to severity overrides TOML file.
    pub severity_overrides_file: Option<PathBuf>,
}

impl AnalyzerSessionConfig {
    /// Builds an `Analyzer` configured with these session settings.
    pub fn build_analyzer(&self) -> Result<Analyzer, color_eyre::Report> {
        let mut builder = Analyzer::builder().with_backend(self.backend.clone());
        if let Some(ref dir) = self.custom_rules_dir {
            builder = builder.with_rules(dir)?;
        }
        if let Some(ref dir) = self.custom_signatures_dir {
            builder = builder.with_flirt(dir)?;
        }
        if let Some(ref file) = self.severity_overrides_file {
            builder = builder.with_classifier(file)?;
        }
        Ok(builder.build())
    }

    /// Returns the display name of the active backend.
    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }
}

/// The field currently focused in the configuration modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigField {
    Backend,
    RulesPath,
    SignaturesPath,
    OverridesPath,
}

impl ConfigField {
    pub const fn next(self) -> Self {
        match self {
            Self::Backend => Self::RulesPath,
            Self::RulesPath => Self::SignaturesPath,
            Self::SignaturesPath => Self::OverridesPath,
            Self::OverridesPath => Self::Backend,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Backend => Self::OverridesPath,
            Self::RulesPath => Self::Backend,
            Self::SignaturesPath => Self::RulesPath,
            Self::OverridesPath => Self::SignaturesPath,
        }
    }
}

/// Outcome of handling a key event inside [`AnalyzerConfigModal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigOutcome {
    Active,
    Cancelled,
    Saved,
}

/// Interactive modal dialog for modifying [`AnalyzerSessionConfig`].
#[derive(Debug, Clone)]
pub struct AnalyzerConfigModal {
    pub active_field: ConfigField,
    pub backend: DisassemblerBackend,
    pub rules_input: Input,
    pub signatures_input: Input,
    pub overrides_input: Input,
}

impl AnalyzerConfigModal {
    pub fn from_config(config: &AnalyzerSessionConfig) -> Self {
        Self {
            active_field: ConfigField::Backend,
            backend: config.backend.clone(),
            rules_input: Self::path_to_input(config.custom_rules_dir.as_deref()),
            signatures_input: Self::path_to_input(config.custom_signatures_dir.as_deref()),
            overrides_input: Self::path_to_input(config.severity_overrides_file.as_deref()),
        }
    }

    /// Applies modal input back to the session configuration.
    pub fn apply_to(&self, config: &mut AnalyzerSessionConfig) {
        config.backend = self.backend.clone();
        config.custom_rules_dir = Self::parse_optional_path(&self.rules_input);
        config.custom_signatures_dir = Self::parse_optional_path(&self.signatures_input);
        config.severity_overrides_file = Self::parse_optional_path(&self.overrides_input);
    }

    fn path_to_input(path: Option<&Path>) -> Input {
        Input::new(path.map_or_else(String::new, |p| p.to_string_lossy().into_owned()))
    }

    fn parse_optional_path(input: &Input) -> Option<PathBuf> {
        let trimmed = input.value().trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    }

    const fn active_input_mut(&mut self) -> Option<&mut Input> {
        match self.active_field {
            ConfigField::Backend => None,
            ConfigField::RulesPath => Some(&mut self.rules_input),
            ConfigField::SignaturesPath => Some(&mut self.signatures_input),
            ConfigField::OverridesPath => Some(&mut self.overrides_input),
        }
    }

    /// Handles keyboard events within the modal dialog.
    pub fn handle_key(&mut self, key: KeyEvent) -> ConfigOutcome {
        match Keybindings::resolve(&key, KeyContext::TextInput) {
            AppAction::CancelOrBack | AppAction::OpenConfig => ConfigOutcome::Cancelled,
            AppAction::Confirm => ConfigOutcome::Saved,
            AppAction::NavigateUp | AppAction::PrevTab => {
                self.active_field = self.active_field.prev();
                ConfigOutcome::Active
            }
            AppAction::NavigateDown | AppAction::NextTab => {
                self.active_field = self.active_field.next();
                ConfigOutcome::Active
            }
            _ => {
                if let Some(input) = self.active_input_mut() {
                    text_input::handle_text_input(input, key);
                } else if matches!(key.code, KeyCode::Left | KeyCode::Right)
                    || (key.code == KeyCode::Char(' ')
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT))
                {
                    self.toggle_backend();
                }
                ConfigOutcome::Active
            }
        }
    }

    fn toggle_backend(&mut self) {
        #[cfg(all(feature = "backend-capstone", feature = "backend-iced"))]
        {
            self.backend = match self.backend {
                DisassemblerBackend::Capstone => DisassemblerBackend::Iced,
                DisassemblerBackend::Iced | DisassemblerBackend::Custom(_) => {
                    DisassemblerBackend::Capstone
                }
            };
        }
    }

    // =================== LAYOUT SETUP ====================================

    fn setup_layout(area: Rect, buf: &mut Buffer) -> [Rect; 5] {
        let inner = popup::render_popup_frame(
            66,
            18,
            area,
            buf,
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::ACCENT))
                .title(Span::styled(
                    " ANALYZER BUILDER SETTINGS (Persists for session) ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ))
                .style(Style::default().bg(theme::CARD)),
        );

        Layout::vertical([
            Constraint::Length(3), // Backend
            Constraint::Length(3), // Rules
            Constraint::Length(3), // Signatures
            Constraint::Length(3), // Overrides
            Constraint::Min(1),    // Footer/help
        ])
        .areas(inner)
    }

    // ====================== HELPERS ===================================

    const fn border_color(is_focused: bool) -> Color {
        if is_focused {
            theme::ACCENT
        } else {
            theme::BORDER
        }
    }

    fn backend_radio_span(
        selected: bool,
        active_label: &'static str,
        idle_label: &'static str,
    ) -> Span<'static> {
        if selected {
            Span::styled(
                active_label,
                Style::default()
                    .fg(theme::SUCCESS_LIGHT)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(idle_label, Style::default().fg(theme::MUTED))
        }
    }

    // ================= RENDER METHODS ===========================

    fn render_path_field(
        &self,
        field: ConfigField,
        title: &'static str,
        input: &Input,
        placeholder: &'static str,
        area: Rect,
        buf: &mut Buffer,
    ) {
        Paragraph::new(if self.active_field == field {
            text_input::input_line(
                Span::raw(" > "),
                input,
                Style::default().fg(theme::TEXT),
                Style::default().fg(theme::BG).bg(theme::ACCENT),
            )
        } else {
            Line::from(vec![
                Span::raw(" > "),
                if input.value().is_empty() {
                    Span::styled(placeholder, Style::default().fg(theme::MUTED))
                } else {
                    Span::styled(input.value(), Style::default().fg(theme::TEXT))
                },
            ])
        })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(self.active_field == field)))
                .title(title),
        )
        .render(area, buf);
    }

    /// Renders the modal dialog over `area`.
    pub fn render(&self, area: Rect, buf: &mut Buffer) {
        let [
            backend_area,
            rules_area,
            sigs_area,
            overrides_area,
            footer_area,
        ] = Self::setup_layout(area, buf);

        // =============================================
        // Backend selector
        // ============================================
        Paragraph::new(Line::from(vec![
            #[cfg(feature = "backend-capstone")]
            Self::backend_radio_span(
                matches!(self.backend, DisassemblerBackend::Capstone),
                " [●] Capstone (Multi-Arch) ",
                " [ ] Capstone ",
            ),
            #[cfg(all(feature = "backend-capstone", feature = "backend-iced"))]
            Span::raw("   "),
            #[cfg(feature = "backend-iced")]
            Self::backend_radio_span(
                matches!(self.backend, DisassemblerBackend::Iced),
                " [●] Iced (x86/x64 Fast) ",
                " [ ] Iced ",
            ),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(
                    self.active_field == ConfigField::Backend,
                )))
                .title(" 1. Disassembly Engine (Left/Right to switch) "),
        )
        .render(backend_area, buf);

        // =======================================
        // Custom rules input field
        // =======================================
        self.render_path_field(
            ConfigField::RulesPath,
            " 2. Custom Rules Directory (leave blank for embedded) ",
            &self.rules_input,
            "<embedded capa rules>",
            rules_area,
            buf,
        );

        // =======================================
        // Custom flirt sig input field
        // =======================================
        self.render_path_field(
            ConfigField::SignaturesPath,
            " 3. Custom FLIRT Sig Directory (leave blank for embedded) ",
            &self.signatures_input,
            "<embedded FLIRT database>",
            sigs_area,
            buf,
        );

        // =======================================
        // Custom severity overides input field
        // =======================================
        self.render_path_field(
            ConfigField::OverridesPath,
            " 4. Severity Overrides TOML (leave blank for embedded) ",
            &self.overrides_input,
            "<embedded severity table>",
            overrides_area,
            buf,
        );

        // =======================================
        // footer
        // =======================================
        Paragraph::new(Line::from(vec![
            Span::styled("[Tab/Up/Down] ", Style::default().fg(theme::ACCENT_DIM)),
            Span::raw("Navigate  "),
            Span::styled("[Enter] ", Style::default().fg(theme::SUCCESS_LIGHT)),
            Span::raw("Save  "),
            Span::styled("[Esc] ", Style::default().fg(theme::DANGER_LIGHT)),
            Span::raw("Cancel"),
        ]))
        .style(Style::default().fg(theme::TEXT_SECONDARY))
        .render(footer_area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_modal_navigation_and_cancel() {
        let config = AnalyzerSessionConfig::default();
        let mut modal = AnalyzerConfigModal::from_config(&config);
        assert_eq!(modal.active_field, ConfigField::Backend);

        // Tab moves to RulesPath
        let key_tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_tab), ConfigOutcome::Active);
        assert_eq!(modal.active_field, ConfigField::RulesPath);

        // BackTab moves back to Backend
        let key_backtab = KeyEvent::new(KeyCode::BackTab, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_backtab), ConfigOutcome::Active);
        assert_eq!(modal.active_field, ConfigField::Backend);

        // Ctrl+S cancels modal
        let key_ctrl_s = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(modal.handle_key(key_ctrl_s), ConfigOutcome::Cancelled);

        // Esc cancels modal
        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_esc), ConfigOutcome::Cancelled);

        // Enter saves modal
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_enter), ConfigOutcome::Saved);
    }

    #[test]
    fn test_config_modal_ignores_modified_chars_and_supports_cursor() {
        let config = AnalyzerSessionConfig::default();
        let mut modal = AnalyzerConfigModal::from_config(&config);
        modal.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(modal.active_field, ConfigField::RulesPath);

        // Modified shortcuts that resolve to OpenFinder / PageUp / PageDown or Alt+char must not type
        for (code, mods) in [
            (KeyCode::Char('f'), KeyModifiers::CONTROL),
            (KeyCode::Char('u'), KeyModifiers::CONTROL),
            (KeyCode::Char('d'), KeyModifiers::CONTROL),
            (KeyCode::Char('x'), KeyModifiers::ALT),
        ] {
            assert_eq!(
                modal.handle_key(KeyEvent::new(code, mods)),
                ConfigOutcome::Active
            );
        }
        assert_eq!(modal.rules_input.value(), "");

        modal.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        modal.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        modal.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        modal.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
        assert_eq!(modal.rules_input.value(), "abc");
    }
}
