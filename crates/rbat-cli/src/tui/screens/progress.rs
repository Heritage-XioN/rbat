//! # Analysis Progress Screen
//!
//! Renders real-time progress updates received from the background analysis thread,
//! displaying the event log of completed plugin stages and status/error messages.

use crate::tui::theme;
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Widget},
};
use std::path::PathBuf;

/// A log item recorded during the streaming analysis.
#[derive(Debug, Clone)]
pub struct ProgressLogEntry {
    pub message: String,
    pub is_completion: bool,
}

pub struct ProgressScreen {
    pub target_path: PathBuf,
    pub logs: Vec<ProgressLogEntry>,
    pub error: Option<String>,
    pub spinner_tick: usize,
}

impl ProgressScreen {
    pub fn new(target_path: PathBuf) -> Self {
        Self {
            target_path,
            logs: vec![ProgressLogEntry {
                message: "Initializing binary analysis pipeline...".to_string(),
                is_completion: false,
            }],
            error: None,
            spinner_tick: 0,
        }
    }

    /// Adds a progress event received from the background analysis worker.
    pub fn push_event(&mut self, message: String) {
        if let Some(first) = self.logs.first_mut() {
            first.is_completion = true;
        }
        self.logs.push(ProgressLogEntry {
            message,
            is_completion: true,
        });
    }

    /// Marks the analysis as failed with an error message.
    pub fn set_error(&mut self, err: String) {
        if let Some(first) = self.logs.first_mut() {
            first.is_completion = true;
        }
        self.error = Some(err);
    }

    /// Advances the spinner animation frame.
    pub const fn tick(&mut self) {
        self.spinner_tick = self.spinner_tick.wrapping_add(1);
    }

    // ====================== HELPERS ===================================

    const fn spinner_char(&self) -> &'static str {
        const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        SPINNER[self.spinner_tick % SPINNER.len()]
    }

    // =================== LAYOUT SETUP ====================================

    fn setup_layout(area: Rect) -> [Rect; 3] {
        Layout::vertical([
            Constraint::Length(3), // Header with target path
            Constraint::Min(6),    // Event log
            Constraint::Length(2), // Status / error footer
        ])
        .areas(area)
    }

    // ================= RENDER METHODS ===========================

    /// Renders the progress screen.
    pub fn render(&self, area: Rect, buf: &mut Buffer) {
        let [header_area, log_area, footer_area] = Self::setup_layout(area);

        // =========================================
        // Header block
        // ========================================
        Paragraph::new(Line::from(vec![
            Span::styled(" Target: ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                self.target_path.display().to_string(),
                Style::default()
                    .fg(theme::PINK)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::BORDER))
                .title(Span::styled(
                    " STATIC BINARY ANALYSIS PIPELINE ",
                    Style::default()
                        .fg(theme::ACCENT)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .render(header_area, buf);

        // =========================================
        // Event Log
        // =========================================
        List::new(self.logs.iter().map(|entry| {
            let symbol = if entry.is_completion {
                Span::styled("✓ ", Style::default().fg(theme::SUCCESS_LIGHT))
            } else {
                Span::styled(
                    format!("{} ", self.spinner_char()),
                    Style::default().fg(theme::ACCENT),
                )
            };
            ListItem::new(Line::from(vec![symbol, Span::raw(&entry.message)]))
        }))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::BORDER))
                .title(" Live Analysis Event Stream "),
        )
        .render(log_area, buf);

        // ============================================
        // Status / Error Footer
        // ===========================================
        Paragraph::new(self.error.as_deref().map_or_else(
            || {
                Line::from(vec![
                    Span::styled(
                        format!(" {} ", self.spinner_char()),
                        Style::default().fg(theme::PINK),
                    ),
                    Span::styled(
                        "Executing concurrent heuristic plugins and capa behavioral evaluation...",
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                ])
            },
            |err| {
                Line::from(vec![
                    Span::styled(
                        " ❌ Analysis Failed: ",
                        Style::default()
                            .fg(theme::DANGER)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(err),
                    Span::styled(
                        "  [Esc] Return to Welcome",
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                ])
            },
        ))
        .style(Style::default().bg(theme::SURFACE))
        .render(footer_area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_progress_push_event_and_error() {
        let mut screen = ProgressScreen::new(PathBuf::from("sample.exe"));
        assert!(!screen.logs[0].is_completion);
        assert!(screen.error.is_none());

        screen.tick();
        assert_eq!(screen.spinner_tick, 1);

        screen.push_event("Computed hashes".to_string());
        assert!(screen.logs[0].is_completion);
        assert_eq!(screen.logs.len(), 2);
        assert!(screen.logs[1].is_completion);

        screen.set_error("Failed to read".to_string());
        assert_eq!(screen.error.as_deref(), Some("Failed to read"));
    }

    #[test]
    fn test_progress_render_running_and_error() {
        let area = Rect::new(0, 0, 80, 20);
        let mut buf = Buffer::empty(area);

        let mut screen = ProgressScreen::new(PathBuf::from("sample.exe"));
        screen.render(area, &mut buf);

        screen.set_error("Read failure".to_string());
        screen.render(area, &mut buf);
    }
}
