//! # TUI Application for RBAT
//!
//! Provides a full-featured terminal application featuring:
//! - Welcome screen with ANSI Shadow banner, fuzzy path finder, and analyzer builder config modal
//! - Real-time analysis progress streaming with animated status and event logs
//! - Results Dashboard with 5 tabs, 3-pane CFG browser with `/` search filter, and detail popups

pub mod app;
pub mod config;
pub mod screens;
pub mod theme;
pub mod widgets;

pub use app::TuiApp;

use color_eyre::Result;
use rbat::prelude::*;

/// Launches the interactive TUI application starting at the Welcome screen.
pub fn run_tui() -> Result<()> {
    ratatui::run(|terminal| TuiApp::new().run(terminal))?;
    Ok(())
}

/// Launches the interactive TUI dashboard directly with precomputed analysis results.
pub fn run_dashboard(
    analysis_result: AnalysisResult<'static>,
    assessment: RiskAssessment,
) -> Result<()> {
    ratatui::run(|terminal| {
        TuiApp::with_analysis(analysis_result.to_owned(), assessment).run(terminal)
    })?;
    Ok(())
}
