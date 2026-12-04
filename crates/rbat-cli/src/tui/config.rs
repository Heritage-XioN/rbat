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
use std::{path::PathBuf, rc::Rc};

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
    /// Builds an Analyzer configured with these session settings.
    pub fn build_analyzer(self) -> Result<Analyzer, color_eyre::Report> {
        let mut builder = Analyzer::builder().with_backend(self.backend);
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
    pub fn next(self) -> Self {
        match self {
            ConfigField::Backend => ConfigField::RulesPath,
            ConfigField::RulesPath => ConfigField::SignaturesPath,
            ConfigField::SignaturesPath => ConfigField::OverridesPath,
            ConfigField::OverridesPath => ConfigField::Backend,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            ConfigField::Backend => ConfigField::OverridesPath,
            ConfigField::RulesPath => ConfigField::Backend,
            ConfigField::SignaturesPath => ConfigField::RulesPath,
            ConfigField::OverridesPath => ConfigField::SignaturesPath,
        }
    }
}

/// Interactive modal dialog for modifying AnalyzerSessionConfig.
#[derive(Debug, Clone)]
pub struct AnalyzerConfigModal {
    pub active_field: ConfigField,
    pub backend: DisassemblerBackend,
    pub rules_input: String,
    pub signatures_input: String,
    pub overrides_input: String,
}

impl AnalyzerConfigModal {
    pub fn from_config(config: &AnalyzerSessionConfig) -> Self {
        Self {
            active_field: ConfigField::Backend,
            backend: config.backend.clone(),
            rules_input: config
                .custom_rules_dir
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            signatures_input: config
                .custom_signatures_dir
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            overrides_input: config
                .severity_overrides_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
        }
    }

    /// Applies modal input back to the session configuration.
    pub fn apply_to(&self, config: &mut AnalyzerSessionConfig) {
        config.backend = self.backend.clone();
        config.custom_rules_dir = if self.rules_input.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.rules_input.trim()))
        };
        config.custom_signatures_dir = if self.signatures_input.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.signatures_input.trim()))
        };
        config.severity_overrides_file = if self.overrides_input.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.overrides_input.trim()))
        };
    }

    /// Handles keyboard events within the modal dialog.
    /// Returns `Some(true)` if saved, `Some(false)` if cancelled, or `None` to continue.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<bool> {
        match Keybindings::resolve(&key, KeyContext::TextInput) {
            AppAction::CancelOrBack | AppAction::OpenConfig => Some(false),
            AppAction::Confirm => Some(true),
            AppAction::NavigateUp | AppAction::PrevTab => {
                self.active_field = self.active_field.prev();
                None
            }
            AppAction::NavigateDown | AppAction::NextTab => {
                self.active_field = self.active_field.next();
                None
            }
            _ => match key.code {
                KeyCode::Tab => {
                    self.active_field = self.active_field.next();
                    None
                }
                KeyCode::BackTab => {
                    self.active_field = self.active_field.prev();
                    None
                }
                KeyCode::Left | KeyCode::Right => {
                    if self.active_field == ConfigField::Backend {
                        self.toggle_backend();
                    }
                    None
                }
                KeyCode::Char(c) => {
                    match self.active_field {
                        ConfigField::Backend => {
                            if c == ' ' {
                                self.toggle_backend();
                            }
                        }
                        ConfigField::RulesPath => self.rules_input.push(c),
                        ConfigField::SignaturesPath => self.signatures_input.push(c),
                        ConfigField::OverridesPath => self.overrides_input.push(c),
                    }
                    None
                }
                KeyCode::Backspace => {
                    match self.active_field {
                        ConfigField::Backend => {}
                        ConfigField::RulesPath => {
                            self.rules_input.pop();
                        }
                        ConfigField::SignaturesPath => {
                            self.signatures_input.pop();
                        }
                        ConfigField::OverridesPath => {
                            self.overrides_input.pop();
                        }
                    }
                    None
                }
                _ => None,
            },
        }
    }

    fn toggle_backend(&mut self) {
        #[cfg(all(feature = "backend-capstone", feature = "backend-iced"))]
        {
            self.backend = match self.backend {
                DisassemblerBackend::Capstone => DisassemblerBackend::Iced,
                DisassemblerBackend::Iced => DisassemblerBackend::Capstone,
                _ => DisassemblerBackend::Capstone,
            };
        }
    }

    fn border_color(is_true: bool) -> Color {
        if is_true {
            theme::ACCENT
        } else {
            theme::BORDER
        }
    }

    fn setup_layout(area: Rect, buf: &mut Buffer) -> Rc<[Rect]> {
        let popup_area = popup::centered_rect_fixed(66, 18, area);
        popup::clear_area(popup_area, buf);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::ACCENT))
            .title(Span::styled(
                " ANALYZER BUILDER SETTINGS (Persists for session) ",
                Style::default()
                    .fg(theme::PINK)
                    .add_modifier(Modifier::BOLD),
            ))
            .style(Style::default().bg(theme::CARD));

        let inner = block.inner(popup_area);
        block.render(popup_area, buf);

        Layout::vertical([
            Constraint::Length(3), // Backend
            Constraint::Length(3), // Rules
            Constraint::Length(3), // Signatures
            Constraint::Length(3), // Overrides
            Constraint::Min(1),    // Footer/help
        ])
        .split(inner)
    }

    /// Renders the modal dialog over `area`.
    pub fn render(&self, area: Rect, buf: &mut Buffer) {
        let chunks = Self::setup_layout(area, buf);
        // ================================================
        // 1. Backend selector
        // ================================================
        Paragraph::new(Line::from(vec![
            if matches!(self.backend, DisassemblerBackend::Capstone) {
                Span::styled(
                    " [●] Capstone (Multi-Arch) ",
                    Style::default()
                        .fg(theme::SUCCESS_LIGHT)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(" [ ] Capstone ", Style::default().fg(theme::MUTED))
            },
            Span::raw("   "),
            if matches!(self.backend, DisassemblerBackend::Iced) {
                Span::styled(
                    " [●] Iced (x86/x64 Fast) ",
                    Style::default()
                        .fg(theme::SUCCESS_LIGHT)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(" [ ] Iced ", Style::default().fg(theme::MUTED))
            },
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(
                    self.active_field == ConfigField::Backend,
                )))
                .title(" 1. Disassembly Engine (Left/Right to switch) "),
        )
        .render(chunks[0], buf);

        // ====================================================
        // 2. Rules Directory
        // ====================================================
        Paragraph::new(Line::from(vec![
            Span::raw(" > "),
            if self.rules_input.is_empty() {
                Span::styled("<embedded capa rules>", Style::default().fg(theme::MUTED))
            } else {
                Span::styled(&self.rules_input, Style::default().fg(theme::TEXT))
            },
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(
                    self.active_field == ConfigField::RulesPath,
                )))
                .title(" 2. Custom Rules Directory (leave blank for embedded) "),
        )
        .render(chunks[1], buf);

        // =====================================================
        // 3. Signatures Directory
        // =====================================================
        Paragraph::new(Line::from(vec![
            Span::raw(" > "),
            if self.signatures_input.is_empty() {
                Span::styled(
                    "<embedded FLIRT database>",
                    Style::default().fg(theme::MUTED),
                )
            } else {
                Span::styled(&self.signatures_input, Style::default().fg(theme::TEXT))
            },
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(
                    self.active_field == ConfigField::SignaturesPath,
                )))
                .title(" 3. Custom FLIRT Sig Directory (leave blank for embedded) "),
        )
        .render(chunks[2], buf);

        // ============================================================
        // 4. Overrides Path
        // ============================================================
        Paragraph::new(Line::from(vec![
            Span::raw(" > "),
            if self.overrides_input.is_empty() {
                Span::styled(
                    "<embedded severity table>",
                    Style::default().fg(theme::MUTED),
                )
            } else {
                Span::styled(&self.overrides_input, Style::default().fg(theme::TEXT))
            },
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Self::border_color(
                    self.active_field == ConfigField::OverridesPath,
                )))
                .title(" 4. Severity Overrides TOML (leave blank for embedded) "),
        )
        .render(chunks[3], buf);

        // ==============================================
        // 5. Help Footer
        // ===============================================
        Paragraph::new(Line::from(vec![
            Span::styled("[Tab/Up/Down] ", Style::default().fg(theme::ACCENT_DIM)),
            Span::raw("Navigate  "),
            Span::styled("[Enter] ", Style::default().fg(theme::SUCCESS_LIGHT)),
            Span::raw("Save  "),
            Span::styled("[Esc] ", Style::default().fg(theme::DANGER_LIGHT)),
            Span::raw("Cancel"),
        ]))
        .style(Style::default().fg(theme::TEXT_SECONDARY))
        .render(chunks[4], buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    #[test]
    fn test_config_modal_navigation_and_cancel() {
        let config = AnalyzerSessionConfig::default();
        let mut modal = AnalyzerConfigModal::from_config(&config);
        assert_eq!(modal.active_field, ConfigField::Backend);

        // Tab moves to RulesPath
        let key_tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_tab), None);
        assert_eq!(modal.active_field, ConfigField::RulesPath);

        // BackTab moves back to Backend
        let key_backtab = KeyEvent::new(KeyCode::BackTab, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_backtab), None);
        assert_eq!(modal.active_field, ConfigField::Backend);

        // Ctrl+S cancels modal
        let key_ctrl_s = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(modal.handle_key(key_ctrl_s), Some(false));

        // Esc cancels modal
        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_esc), Some(false));

        // Enter saves modal
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(key_enter), Some(true));
    }
}
