//! # Welcome Screen
//!
//! Provides the entry screen for the interactive TUI:
//! - ASCII Shadow gradient banner with proper vertical padding
//! - Binary file path input field (relative, absolute, tilde, and quotes supported)
//! - Compact status indicator tags: Disassembler backend, capa rules (R), FLIRT signatures (F), severity overrides (O)
//! - Lazy Fuzzy File Finder modal popup (`Ctrl+F`) powered by `nucleo-matcher`
//! - Interactive Analyzer Configuration modal popup (`Ctrl+S`)

use crate::tui::{
    config::{AnalyzerConfigModal, AnalyzerSessionConfig, ConfigOutcome},
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        banner::get_banner_text,
        file_finder::{FinderOutcome, FuzzyFinderModal},
        text_input,
    },
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Widget},
};
use std::path::PathBuf;
use tui_input::Input;

#[derive(Default)]
pub struct WelcomeScreen {
    pub input: Input,
    pub input_valid: bool,
    pub config_modal: Option<AnalyzerConfigModal>,
    pub fuzzy_modal: Option<Box<FuzzyFinderModal>>,
    pub error_message: Option<String>,
}

impl WelcomeScreen {
    /// Resolves `self.input` (relative, absolute, quoted, or tilde-expanded)
    /// to an existing file `PathBuf`, updating `self.input_valid`.
    pub fn resolve_path(&mut self) -> Result<PathBuf, String> {
        self.input_valid = false;

        let cleaned = self.input.value().trim().trim_matches(['"', '\'']).trim();
        if cleaned.is_empty() {
            return Err("No path provided".to_string());
        }

        let path = match cleaned
            .strip_prefix("~/")
            .or_else(|| (cleaned == "~").then_some(""))
        {
            Some(rest) => std::env::var_os("HOME").map_or_else(
                || PathBuf::from(cleaned),
                |home| PathBuf::from(home).join(rest),
            ),
            None => PathBuf::from(cleaned),
        };

        if !path.exists() {
            return Err(format!("File does not exist: {cleaned}"));
        }
        if !path.is_file() {
            return Err(format!("Path is a directory, not a binary file: {cleaned}"));
        }

        self.input_valid = true;
        Ok(std::path::absolute(&path).unwrap_or(path))
    }

    /// Handles keyboard events on the Welcome screen.
    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        session_config: &mut AnalyzerSessionConfig,
    ) -> AppAction {
        match (&mut self.config_modal, &mut self.fuzzy_modal) {
            (Some(modal), _) => {
                match modal.handle_key(key) {
                    ConfigOutcome::Active => {}
                    ConfigOutcome::Cancelled => self.config_modal = None,
                    ConfigOutcome::Saved => {
                        modal.apply_to(session_config);
                        self.config_modal = None;
                    }
                }
                AppAction::None
            }
            (_, Some(modal)) => match modal.handle_key(key) {
                FinderOutcome::Active => AppAction::None,
                FinderOutcome::Cancelled => {
                    self.fuzzy_modal = None;
                    AppAction::None
                }
                FinderOutcome::Selected(selected_path) => {
                    self.input = Input::new(selected_path.to_string_lossy().into_owned());
                    let _ = self.resolve_path();
                    self.error_message = None;
                    self.fuzzy_modal = None;
                    AppAction::None
                }
            },
            (None, None) => match Keybindings::resolve(&key, KeyContext::TextInput) {
                AppAction::OpenConfig => {
                    self.config_modal = Some(AnalyzerConfigModal::from_config(session_config));
                    AppAction::None
                }
                AppAction::OpenFinder => {
                    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                    self.fuzzy_modal = Some(Box::new(FuzzyFinderModal::new(&cwd)));
                    AppAction::None
                }
                AppAction::Confirm => match self.resolve_path() {
                    Ok(resolved) => {
                        self.error_message = None;
                        AppAction::StartAnalysis(resolved)
                    }
                    Err(err) => {
                        self.error_message = Some(err);
                        AppAction::None
                    }
                },
                AppAction::CancelOrBack if !self.input.value().is_empty() => {
                    self.input.reset();
                    self.input_valid = false;
                    self.error_message = None;
                    AppAction::None
                }
                AppAction::CancelOrBack => AppAction::Quit,
                _ => {
                    if text_input::handle_text_input(&mut self.input, key) {
                        self.error_message = None;
                        let _ = self.resolve_path();
                    }
                    AppAction::None
                }
            },
        }
    }

    // =================== LAYOUT SETUP ====================================

    fn setup_layout(area: Rect) -> [Rect; 9] {
        Layout::vertical([
            Constraint::Length(2), // top padding
            Constraint::Length(7), // banner area
            Constraint::Length(1), // subtitle area
            Constraint::Length(3), // banner gap
            Constraint::Length(3), // input row
            Constraint::Length(1), // tags row
            Constraint::Length(2), // error row
            Constraint::Min(2),    // lower gap
            Constraint::Length(1), // footer area
        ])
        .areas(area)
    }

    // ================= RENDER METHODS ===========================

    /// Renders the Welcome screen components.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, session_config: &AnalyzerSessionConfig) {
        let [
            _,
            banner_area,
            subtitle_area,
            _,
            input_row,
            tags_row,
            error_row,
            _,
            footer_area,
        ] = Self::setup_layout(area);

        // ==================================================
        // ASCII Banner
        // ==================================================
        get_banner_text().render(banner_area, buf);

        // ===========================================
        // Subtitle
        // ==========================================
        Self::render_subtitle(subtitle_area, buf);

        // ==========================================
        // Input field
        // =========================================
        let input_area = Self::centered_input_rect(input_row);
        self.render_input(input_area, buf);

        // ==========================================
        // Status bar
        // =========================================
        Self::render_status_bar(
            Rect {
                x: input_area.x,
                y: tags_row.y,
                width: input_area.width,
                height: 1,
            },
            buf,
            session_config,
        );

        // ======================================
        // Error line
        // =====================================
        if let Some(ref err) = self.error_message {
            self.render_error_line(
                err,
                Rect {
                    x: input_area.x,
                    y: error_row.y,
                    width: input_area.width,
                    height: 2,
                },
                buf,
            );
        }

        // ==============================
        // Bottom footer hotkeys
        // ==============================
        Self::render_footer(footer_area, buf);

        // =================================
        // Modals
        // ================================
        if let Some(ref mut modal) = self.fuzzy_modal {
            modal.render(area, buf);
        }
        if let Some(ref modal) = self.config_modal {
            modal.render(area, buf);
        }
    }

    // ====================== HELPERS ===================================

    fn input_border_color(&self) -> Color {
        if self.error_message.is_some() {
            theme::DANGER
        } else if self.input.value().trim().is_empty() {
            theme::ACCENT
        } else if self.input_valid {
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

    /// Compute horizontally centered / clamped box for input and tags.
    fn centered_input_rect(row: Rect) -> Rect {
        let input_width = 96.min(row.width.saturating_sub(4));
        let x_offset = (row.width.saturating_sub(input_width)) / 2;
        Rect {
            x: row.x + x_offset,
            y: row.y,
            width: input_width,
            height: row.height,
        }
    }

    // ================= RENDER METHODS ===========================

    fn render_subtitle(area: Rect, buf: &mut Buffer) {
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
        .render(area, buf)
    }

    fn render_input(&self, area: Rect, buf: &mut Buffer) {
        Paragraph::new(text_input::input_line(
            Span::styled(" > ", Style::default().fg(theme::PINK)),
            &self.input,
            Style::default().fg(theme::TEXT),
            Style::default().fg(theme::BG).bg(theme::ACCENT),
        ))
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
        .render(area, buf);
    }

    fn render_status_bar(area: Rect, buf: &mut Buffer, session_config: &AnalyzerSessionConfig) {
        let [left_col, right_col] =
            Layout::horizontal([Constraint::Fill(1), Constraint::Fill(1)]).areas(area);

        let mut left_spans = vec![
            Span::styled("⚙ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{}  ", session_config.backend_name().to_uppercase()),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
        ];
        for (label, active) in [
            ("● R  ", session_config.custom_rules_dir.is_some()),
            ("● F  ", session_config.custom_signatures_dir.is_some()),
            ("● O", session_config.severity_overrides_file.is_some()),
        ] {
            left_spans.push(Span::styled(label, Self::tag_style(active)));
        }

        Paragraph::new(Line::from(left_spans))
            .alignment(Alignment::Left)
            .render(left_col, buf);

        Paragraph::new(Line::from(vec![
            Span::styled(
                "[^S] ",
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
        .render(right_col, buf);
    }

    fn render_error_line(&self, err: &str, area: Rect, buf: &mut Buffer) {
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
        .render(area, buf);
    }

    fn render_footer(area: Rect, buf: &mut Buffer) {
        Paragraph::new(Line::from(vec![
            Span::styled(
                "[Enter] ",
                Style::default()
                    .fg(theme::SUCCESS_LIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Analyze   "),
            Span::styled(
                "[^C] ",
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
        .render(area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::{fs::File, path::Path};

    #[test]
    fn test_resolve_path_relative_and_absolute() {
        let cwd = std::env::current_dir().unwrap();
        let temp = tempfile::tempdir_in(&cwd).unwrap();
        let file_path = temp.path().join("sample.bin");
        File::create(&file_path).unwrap();

        let mut screen = WelcomeScreen {
            input: Input::new(file_path.to_string_lossy().into_owned()),
            ..WelcomeScreen::default()
        };
        assert_eq!(screen.resolve_path().unwrap(), file_path);
        assert!(screen.input_valid);

        let rel_path = Path::new(temp.path().file_name().unwrap()).join("sample.bin");
        screen.input = Input::new(rel_path.to_string_lossy().into_owned());
        assert_eq!(screen.resolve_path().unwrap(), file_path);
        assert!(screen.input_valid);
    }

    #[test]
    fn test_resolve_path_quotes_and_trimming() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("quoted.bin");
        File::create(&file_path).unwrap();
        let raw_path = file_path.to_string_lossy();

        let mut screen = WelcomeScreen {
            input: Input::new(format!("  \"{raw_path}\"  ")),
            ..WelcomeScreen::default()
        };
        assert!(
            screen.resolve_path().is_ok(),
            "Failed to resolve double-quoted path"
        );
        assert!(screen.input_valid);

        screen.input = Input::new(format!(" '{raw_path}' "));
        assert!(
            screen.resolve_path().is_ok(),
            "Failed to resolve single-quoted path"
        );
        assert!(screen.input_valid);

        // Single quote character alone must not panic when trimming
        screen.input = Input::new("\"".to_string());
        assert!(screen.resolve_path().is_err());
        assert!(!screen.input_valid);
    }

    #[test]
    fn test_resolve_path_directory_and_nonexistent() {
        let temp = tempfile::tempdir().unwrap();
        let mut screen = WelcomeScreen {
            input: Input::new(temp.path().to_string_lossy().into_owned()),
            ..WelcomeScreen::default()
        };
        let dir_res = screen.resolve_path();
        assert!(dir_res.is_err());
        assert!(dir_res.unwrap_err().contains("directory"));
        assert!(!screen.input_valid);

        let missing = temp.path().join("does_not_exist_at_all.bin");
        screen.input = Input::new(missing.to_string_lossy().into_owned());
        let non_res = screen.resolve_path();
        assert!(non_res.is_err());
        assert!(non_res.unwrap_err().contains("does not exist"));
        assert!(!screen.input_valid);
    }

    #[test]
    fn test_typing_s_does_not_open_modal_and_alt_is_ignored() {
        let mut config = AnalyzerSessionConfig::default();
        let mut screen = WelcomeScreen::default();

        // Typing 's' should insert 's' into input, NOT open config modal
        let key_s = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE);
        let action = screen.handle_key(key_s, &mut config);

        assert!(matches!(action, AppAction::None));
        assert_eq!(screen.input.value(), "s");
        assert!(screen.config_modal.is_none());
        assert!(screen.fuzzy_modal.is_none());

        // Alt+char must not insert characters
        let alt_x = KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT);
        screen.handle_key(alt_x, &mut config);
        assert_eq!(screen.input.value(), "s");
    }

    #[test]
    fn test_typing_f_does_not_open_modal() {
        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        let key_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE);
        let action = screen.handle_key(key_f, &mut config);

        assert!(matches!(action, AppAction::None));
        assert_eq!(screen.input.value(), "f");
        assert!(screen.fuzzy_modal.is_none());
    }

    #[test]
    fn test_ctrl_s_opens_config_modal() {
        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        let key_ctrl_s = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        let action = screen.handle_key(key_ctrl_s, &mut config);

        assert!(matches!(action, AppAction::None));
        assert!(screen.config_modal.is_some());
    }

    #[test]
    fn test_ctrl_f_opens_fuzzy_modal() {
        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        let key_ctrl_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL);
        let action = screen.handle_key(key_ctrl_f, &mut config);

        assert!(matches!(action, AppAction::None));
        assert!(screen.fuzzy_modal.is_some());
    }

    #[test]
    fn test_enter_on_invalid_file_sets_error_message() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("non_existent_binary.elf");

        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        screen.input = Input::new(missing.to_string_lossy().into_owned());
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let action = screen.handle_key(key_enter, &mut config);

        assert!(matches!(action, AppAction::None));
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
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("sample.bin");
        File::create(&target).unwrap();

        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        screen.input = Input::new(target.to_string_lossy().into_owned());
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let action = screen.handle_key(key_enter, &mut config);

        match action {
            AppAction::StartAnalysis(path) => {
                assert_eq!(path, target);
            }
            _ => panic!("Expected StartAnalysis action"),
        }
    }

    #[test]
    fn test_mid_string_cursor_rendering_and_esc_behavior() {
        let mut screen = WelcomeScreen::default();
        let mut config = AnalyzerSessionConfig::default();

        screen.handle_key(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &mut config,
        );
        screen.handle_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
            &mut config,
        );
        screen.handle_key(
            KeyEvent::new(KeyCode::Left, KeyModifiers::NONE),
            &mut config,
        );
        screen.handle_key(
            KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE),
            &mut config,
        );
        assert_eq!(screen.input.value(), "abc");
        assert_eq!(screen.input.visual_cursor(), 2);

        let area = Rect::new(0, 0, 100, 30);
        let mut buf = Buffer::empty(area);
        screen.render(area, &mut buf, &config);

        // Esc clears non-empty input, second Esc quits
        assert_eq!(
            screen.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &mut config),
            AppAction::None
        );
        assert_eq!(screen.input.value(), "");
        assert_eq!(
            screen.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &mut config),
            AppAction::Quit
        );
    }
}
