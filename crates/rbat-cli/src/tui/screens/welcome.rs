//! # Welcome Screen
//!
//! Provides the entry screen for the interactive TUI:
//! - ASCII Shadow gradient banner with proper vertical padding
//! - Binary file path input field (relative, absolute, tilde, and quotes supported)
//! - Compact status indicator tags: Disassembler backend, capa rules (R), FLIRT signatures (F), severity overrides (O)
//! - Lazy Fuzzy File Finder modal popup (`Ctrl+F`) powered by `nucleo-matcher`
//! - Interactive Analyzer Configuration modal popup (`Ctrl+C`)

use crate::tui::config::{AnalyzerConfigModal, AnalyzerSessionConfig};
use crate::tui::theme;
use crate::tui::widgets::banner::get_banner_text;
use crate::tui::widgets::file_finder::FuzzyFinderModal;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Widget},
};
use std::path::PathBuf;
use std::rc::Rc;
use tui_input::{Input, InputRequest};

/// Outcome of handling an event on the Welcome screen.
pub enum WelcomeAction {
    /// Continue rendering Welcome screen.
    None,
    /// User confirmed binary path for analysis.
    StartAnalysis(PathBuf),
    /// User requested application exit.
    Quit,
}

pub struct WelcomeScreen {
    pub input: Input,
    pub config_modal: Option<AnalyzerConfigModal>,
    pub fuzzy_modal: Option<FuzzyFinderModal>,
    pub error_message: Option<String>,
}

impl Default for WelcomeScreen {
    fn default() -> Self {
        Self::new()
    }
}

impl WelcomeScreen {
    pub fn new() -> Self {
        Self {
            input: Input::default(),
            config_modal: None,
            fuzzy_modal: None,
            error_message: None,
        }
    }

    /// Resolves the entered path string (relative, absolute, quoted, or tilde-expanded)
    /// to an existing file `PathBuf`.
    pub fn resolve_path(raw: &str) -> Result<PathBuf, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("No path provided".to_string());
        }

        // Strip surrounding single or double quotes
        let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        {
            if trimmed.len() >= 2 {
                &trimmed[1..trimmed.len() - 1]
            } else {
                trimmed
            }
        } else {
            trimmed
        };

        let cleaned = unquoted.trim();
        if cleaned.is_empty() {
            return Err("No path provided".to_string());
        }

        // Expand tilde '~' if present
        let path = if cleaned == "~" {
            if let Ok(home) = std::env::var("HOME") {
                PathBuf::from(home)
            } else {
                PathBuf::from(cleaned)
            }
        } else if let Some(stripped) = cleaned.strip_prefix("~/") {
            if let Ok(home) = std::env::var("HOME") {
                PathBuf::from(home).join(stripped)
            } else {
                PathBuf::from(cleaned)
            }
        } else {
            PathBuf::from(cleaned)
        };

        // If path is relative, join with current working directory
        let candidate = if path.is_absolute() {
            path
        } else {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            cwd.join(&path)
        };

        if !candidate.exists() {
            return Err(format!("File does not exist: {cleaned}"));
        }
        if !candidate.is_file() {
            return Err(format!("Path is a directory, not a binary file: {cleaned}"));
        }

        Ok(candidate)
    }

    /// Handles keyboard events on the Welcome screen.
    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        session_config: &mut AnalyzerSessionConfig,
    ) -> WelcomeAction {
        // 1. If AnalyzerConfigModal is open, delegate events to it
        if let Some(ref mut modal) = self.config_modal {
            if let Some(saved) = modal.handle_key(key) {
                if saved {
                    modal.apply_to(session_config);
                }
                self.config_modal = None;
            }
            return WelcomeAction::None;
        }

        // 2. If FuzzyFinderModal is open, delegate events to it
        if let Some(ref mut modal) = self.fuzzy_modal {
            if let Some(outcome) = modal.handle_key(key) {
                if let Some(selected_path) = outcome {
                    self.input = Input::new(selected_path.to_string_lossy().to_string());
                    self.error_message = None;
                }
                self.fuzzy_modal = None;
            }
            return WelcomeAction::None;
        }

        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);

        // Ctrl+C: Open Analyzer Configuration modal
        if ctrl && (key.code == KeyCode::Char('c') || key.code == KeyCode::Char('C')) {
            self.config_modal = Some(AnalyzerConfigModal::from_config(session_config));
            return WelcomeAction::None;
        }

        // Ctrl+F: Open Fuzzy File Finder modal
        if ctrl && (key.code == KeyCode::Char('f') || key.code == KeyCode::Char('F')) {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            self.fuzzy_modal = Some(FuzzyFinderModal::new(&cwd));
            return WelcomeAction::None;
        }

        // Enter: Validate path and trigger analysis
        if key.code == KeyCode::Enter {
            let raw_input = self.input.value();
            match Self::resolve_path(raw_input) {
                Ok(resolved) => {
                    self.error_message = None;
                    return WelcomeAction::StartAnalysis(resolved);
                }
                Err(err) => {
                    self.error_message = Some(err);
                    return WelcomeAction::None;
                }
            }
        }

        // Esc: Clear input field if populated, otherwise request exit
        if key.code == KeyCode::Esc {
            if !self.input.value().is_empty() {
                self.input.reset();
                self.error_message = None;
            } else {
                return WelcomeAction::Quit;
            }
            return WelcomeAction::None;
        }

        // Standard text editing inside input field (ignoring control combos)
        match key.code {
            KeyCode::Char(c) if !ctrl => {
                self.input.handle(InputRequest::InsertChar(c));
                self.error_message = None;
            }
            KeyCode::Backspace => {
                self.input.handle(InputRequest::DeletePrevChar);
                self.error_message = None;
            }
            KeyCode::Delete => {
                self.input.handle(InputRequest::DeleteNextChar);
                self.error_message = None;
            }
            KeyCode::Left => {
                self.input.handle(InputRequest::GoToPrevChar);
            }
            KeyCode::Right => {
                self.input.handle(InputRequest::GoToNextChar);
            }
            KeyCode::Home => {
                self.input.handle(InputRequest::GoToStart);
            }
            KeyCode::End => {
                self.input.handle(InputRequest::GoToEnd);
            }
            _ => {}
        }

        WelcomeAction::None
    }

    fn input_border_color(&self) -> Color {
        let input_val = self.input.value();
        if self.error_message.is_some() {
            theme::DANGER
        } else if input_val.trim().is_empty() {
            theme::ACCENT
        } else if Self::resolve_path(input_val).is_ok() {
            theme::SUCCESS
        } else {
            theme::BORDER
        }
    }

    fn tag_style(is_active: bool) -> Style {
        if is_active {
            Style::default()
                .fg(theme::SUCCESS_LIGHT)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::MUTED)
        }
    }

    fn setup_layout(area: Rect) -> Rc<[Rect]> {
        Layout::vertical([
            Constraint::Length(2), // Top margin / padding
            Constraint::Length(7), // ASCII Shadow Banner
            Constraint::Length(1), // Subtitle & Version
            Constraint::Length(3), // Generous whitespace below banner
            Constraint::Length(3), // Input field box
            Constraint::Length(1), // Compact status tags & hotkeys
            Constraint::Length(2), // Error or tip message line
            Constraint::Min(2),    // Flexible lower space
            Constraint::Length(1), // Bottom footer hotkeys
        ])
        .split(area)
    }

    /// Compute horizontally centered / clamped box for input and tags
    fn input_area(chunks: Rc<[Rect]>) -> Rect {
        let input_width = 96.min(chunks[4].width.saturating_sub(4));
        let x_offset = (chunks[4].width.saturating_sub(input_width)) / 2;
        Rect {
            x: chunks[4].x + x_offset,
            y: chunks[4].y,
            width: input_width,
            height: chunks[4].height,
        }
    }

    fn tags_layout(chunks: Rc<[Rect]>, input_area: Rect) -> Rc<[Rect]> {
        Layout::horizontal([
            Constraint::Fill(1), // Left: Concise status indicators
            Constraint::Fill(1), // Right: Fast action shortcuts
        ])
        .split(Rect {
            x: input_area.x,
            y: chunks[5].y,
            width: input_area.width,
            height: 1,
        })
    }

    /// Renders the Welcome screen components.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, session_config: &AnalyzerSessionConfig) {
        let chunks = Self::setup_layout(area);
        // =================================================
        // 1. ASCII Shadow Banner
        // ================================================
        Paragraph::new(get_banner_text().clone())
            .alignment(Alignment::Center)
            .render(chunks[1], buf);

        // ===========================================
        // 2. Subtitle
        // ===========================================
        Paragraph::new(Line::from(vec![
            Span::styled(
                "Terminal-Native Static Binary Analysis Toolkit",
                Style::default()
                    .fg(theme::TEXT_SECONDARY)
                    .add_modifier(Modifier::ITALIC),
            ),
            Span::raw("  v"),
            Span::styled(
                env!("CARGO_PKG_VERSION"),
                Style::default().fg(theme::ACCENT),
            ),
        ]))
        .alignment(Alignment::Center)
        .render(chunks[2], buf);

        // ============================================
        // 3. Input field
        // ==========================================
        let input_area = Self::input_area(chunks.clone());
        let input_val = self.input.value();
        Paragraph::new(Line::from(vec![
            Span::styled(" > ", Style::default().fg(theme::PINK)),
            Span::styled(input_val, Style::default().fg(theme::TEXT)),
            Span::styled("█", Style::default().fg(theme::ACCENT)),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(self.input_border_color()))
                .title(Span::styled(
                    " TARGET BINARY PATH (Relative or Absolute) ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .render(input_area, buf);

        // ==================================================================
        // 4. Status tags below input (aligned left and right)
        // ==================================================================
        let tag_cols = Self::tags_layout(chunks.clone(), input_area);
        // Left indicators: ⚙ BACKEND  ● R  ● F  ● O
        Paragraph::new(Line::from(vec![
            Span::styled("⚙ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{}  ", session_config.backend_name().to_uppercase()),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "● ",
                Self::tag_style(session_config.custom_rules_dir.is_some()),
            ),
            Span::styled(
                "R  ",
                Self::tag_style(session_config.custom_rules_dir.is_some()),
            ),
            Span::styled(
                "● ",
                Self::tag_style(session_config.custom_signatures_dir.is_some()),
            ),
            Span::styled(
                "F  ",
                Self::tag_style(session_config.custom_signatures_dir.is_some()),
            ),
            Span::styled(
                "● ",
                Self::tag_style(session_config.severity_overrides_file.is_some()),
            ),
            Span::styled(
                "O",
                Self::tag_style(session_config.severity_overrides_file.is_some()),
            ),
        ]))
        .alignment(Alignment::Left)
        .render(tag_cols[0], buf);

        // Right shortcuts: [^C] Config   [^F] Browse
        Paragraph::new(Line::from(vec![
            Span::styled(
                "[^C] ",
                Style::default()
                    .fg(theme::PINK)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Config    ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                "[^F] ",
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Browse", Style::default().fg(theme::TEXT_SECONDARY)),
        ]))
        .alignment(Alignment::Right)
        .render(tag_cols[1], buf);

        // ====================================================
        // 5. Error line
        // ===================================================
        if let Some(ref err) = self.error_message {
            Paragraph::new(Line::from(vec![
                Span::styled(
                    "⚠ ",
                    Style::default()
                        .fg(theme::DANGER)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(err, Style::default().fg(theme::DANGER_LIGHT)),
                Span::styled(
                    "  (Use [^F] to browse valid workspace binaries)",
                    Style::default().fg(theme::MUTED),
                ),
            ]))
            .render(
                Rect {
                    x: input_area.x,
                    y: chunks[6].y,
                    width: input_area.width,
                    height: 2,
                },
                buf,
            );
        }

        // ===========================================
        // 6. Bottom footer hotkeys
        // ===========================================
        Paragraph::new(Line::from(vec![
            Span::styled(
                "[Enter] ",
                Style::default()
                    .fg(theme::SUCCESS_LIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Analyze   "),
            Span::styled(
                "[^Q] ",
                Style::default()
                    .fg(theme::DANGER_LIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Quit"),
        ]))
        .alignment(Alignment::Center)
        .style(
            Style::default()
                .bg(theme::SURFACE)
                .fg(theme::TEXT_SECONDARY),
        )
        .render(chunks[8], buf);

        // ============================================================
        // 7. Render Fuzzy Finder Modal overlay on top if active
        // ============================================================
        if let Some(ref mut modal) = self.fuzzy_modal {
            modal.render(area, buf);
        }

        // ============================================================
        // 8. Render Analyzer Config Modal overlay on top if active
        // ============================================================
        if let Some(ref modal) = self.config_modal {
            modal.render(area, buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn test_resolve_path_relative_and_absolute() {
        // Cargo.toml exists in crate / workspace
        let res = WelcomeScreen::resolve_path("Cargo.toml");
        assert!(res.is_ok(), "Failed to resolve relative Cargo.toml");

        let abs = std::env::current_dir().unwrap().join("Cargo.toml");
        let res_abs = WelcomeScreen::resolve_path(&abs.to_string_lossy());
        assert!(res_abs.is_ok(), "Failed to resolve absolute path");
    }

    #[test]
    fn test_resolve_path_quotes_and_trimming() {
        let res_double = WelcomeScreen::resolve_path("  \"Cargo.toml\"  ");
        assert!(res_double.is_ok(), "Failed to resolve double-quoted path");

        let res_single = WelcomeScreen::resolve_path(" 'Cargo.toml' ");
        assert!(res_single.is_ok(), "Failed to resolve single-quoted path");
    }

    #[test]
    fn test_resolve_path_directory_and_nonexistent() {
        let dir_res = WelcomeScreen::resolve_path(".");
        assert!(dir_res.is_err());
        assert!(dir_res.unwrap_err().contains("directory"));

        let non_res = WelcomeScreen::resolve_path("does_not_exist_at_all.bin");
        assert!(non_res.is_err());
        assert!(non_res.unwrap_err().contains("does not exist"));
    }

    #[test]
    fn test_typing_c_does_not_open_modal() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        // Typing 'c' should insert 'c' into input, NOT open config modal
        let key_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE);
        let action = screen.handle_key(key_c, &mut config);

        assert!(matches!(action, WelcomeAction::None));
        assert_eq!(screen.input.value(), "c");
        assert!(screen.config_modal.is_none());
        assert!(screen.fuzzy_modal.is_none());
    }

    #[test]
    fn test_typing_f_does_not_open_modal() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        let key_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE);
        let action = screen.handle_key(key_f, &mut config);

        assert!(matches!(action, WelcomeAction::None));
        assert_eq!(screen.input.value(), "f");
        assert!(screen.fuzzy_modal.is_none());
    }

    #[test]
    fn test_ctrl_c_opens_config_modal() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        let key_ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let action = screen.handle_key(key_ctrl_c, &mut config);

        assert!(matches!(action, WelcomeAction::None));
        assert!(screen.config_modal.is_some());
    }

    #[test]
    fn test_ctrl_f_opens_fuzzy_modal() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        let key_ctrl_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL);
        let action = screen.handle_key(key_ctrl_f, &mut config);

        assert!(matches!(action, WelcomeAction::None));
        assert!(screen.fuzzy_modal.is_some());
    }

    #[test]
    fn test_enter_on_invalid_file_sets_error_message() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        screen.input = Input::new("non_existent_binary.elf".to_string());
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let action = screen.handle_key(key_enter, &mut config);

        assert!(matches!(action, WelcomeAction::None));
        assert!(screen.error_message.is_some());
        assert!(
            screen
                .error_message
                .as_ref()
                .unwrap()
                .contains("does not exist")
        );
    }

    #[test]
    fn test_enter_on_valid_file_starts_analysis() {
        let mut screen = WelcomeScreen::new();
        let mut config = AnalyzerSessionConfig::default();

        screen.input = Input::new("Cargo.toml".to_string());
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let action = screen.handle_key(key_enter, &mut config);

        match action {
            WelcomeAction::StartAnalysis(path) => {
                assert!(path.ends_with("Cargo.toml"));
            }
            _ => panic!("Expected StartAnalysis action"),
        }
    }
}
