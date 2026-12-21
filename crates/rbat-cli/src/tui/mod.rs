//! # TUI Application for RBAT
//!
//! Provides a full-featured terminal application featuring:
//! - Welcome screen with ANSI Shadow banner, fuzzy path finder, and analyzer builder config modal
//! - Real-time analysis progress streaming with animated status and event logs
//! - Results Dashboard with 5 tabs, 3-pane CFG browser with `/` search filter, and detail popups

pub mod app;
pub mod config;
pub mod keybindings;
pub mod screens;
pub mod theme;
pub mod widgets;

pub use app::TuiApp;
use color_eyre::Result;
pub use keybindings::Keybindings;

/// Launches the interactive TUI application starting at the Welcome screen.
pub fn run_tui() -> Result<()> {
    ratatui::run(|terminal| TuiApp::new().run(terminal))?;
    Ok(())
}
