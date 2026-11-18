//! # Analysis Progress Screen
//!
//! Renders real-time progress updates received from the background analysis thread.
//! Displays an animated gauge, event log of completed plugin stages, and status messages.

use crate::tui::theme;
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Widget},
};
use std::{path::PathBuf, rc::Rc};

/// Total known stages in the streaming static analysis pipeline.
const TOTAL_STAGES: usize = 11; // 10 plugins + 1 capa rule evaluation stage

/// A log item recorded during the streaming analysis.
#[derive(Debug, Clone)]
pub struct ProgressLogEntry {
    pub message: String,
    pub is_completion: bool,
}

pub struct ProgressScreen {
    pub target_path: PathBuf,
    pub logs: Vec<ProgressLogEntry>,
    pub completed_stages: usize,
    pub is_finished: bool,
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
            completed_stages: 0,
            is_finished: false,
            error: None,
            spinner_tick: 0,
        }
    }

    /// Adds a progress event received from the background analysis worker.
    pub fn push_event(&mut self, message: String) {
        if let Some(first) = self.logs.first_mut() {
            first.is_completion = true;
        }
        self.completed_stages = (self.completed_stages + 1).min(TOTAL_STAGES);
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
        self.is_finished = true;
    }

    /// Advances the spinner animation frame.
    pub fn tick(&mut self) {
        self.spinner_tick = self.spinner_tick.wrapping_add(1);
    }

    fn spinner_char(&self) -> &'static str {
        const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        SPINNER[self.spinner_tick % SPINNER.len()]
    }

    fn setup_layout(area: Rect) -> Rc<[Rect]> {
        Layout::vertical([
            Constraint::Length(3), // Header with target path
            Constraint::Min(6),    // Event log
            Constraint::Length(2), // Status / error footer
        ])
        .split(area)
    }

    /// Renders the progress screen.
    pub fn render(&self, area: Rect, buf: &mut Buffer) {
        let chunks = Self::setup_layout(area);
        // ===================================================
        // 1. Header block
        // ================================================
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
        .render(chunks[0], buf);

        // =================================================================
        // 3. Event Log
        // ==============================================================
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
        .render(chunks[1], buf);

        // =====================================================
        // 4. Status / Error Footer
        // =====================================================
        if let Some(ref err) = self.error {
            Paragraph::new(Line::from(vec![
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
            ]))
            .style(Style::default().bg(theme::SURFACE))
            .render(chunks[2], buf);
        } else {
            Paragraph::new(Line::from(vec![
                Span::styled(
                    format!(" {} ", self.spinner_char()),
                    Style::default().fg(theme::PINK),
                ),
                Span::styled(
                    "Executing concurrent heuristic plugins and capa behavioral evaluation...",
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
            ]))
            .style(Style::default().bg(theme::SURFACE))
            .render(chunks[2], buf);
        }
    }
}
