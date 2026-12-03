//! # ASCII Banner Widget
//!
//! Converts the shared ANSI shadow gradient RBAT banner into a centered
//! Ratatui `Text` widget via `ansi-to-tui`.

use ansi_to_tui::IntoText;
use ratatui::text::Text;
use std::sync::OnceLock;

static BANNER_TEXT: OnceLock<Text<'static>> = OnceLock::new();

fn fallback_banner_text() -> Text<'static> {
    Text::from(vec![
        " ██████╗ ██████╗   █████╗  ████████╗ ".into(),
        " ██╔══██╗██╔══██╗ ██╔══██╗ ╚══██╔══╝ ".into(),
        " ██████╔╝██████╔╝ ███████║    ██║    ".into(),
        " ██╔══██╗██╔══██╗ ██╔══██║    ██║    ".into(),
        " ██║  ██║██████╔╝ ██║  ██║    ██║    ".into(),
        " ╚═╝  ╚═╝╚═════╝  ╚═╝  ╚═╝    ╚═╝    ".into(),
    ])
}

/// Returns the cached pre-rendered RBAT banner as centered Ratatui `Text`.
pub fn get_banner_text() -> &'static Text<'static> {
    BANNER_TEXT.get_or_init(|| {
        crate::utils::render_rbat_banner()
            .ok()
            .and_then(|ansi| ansi.into_text().ok())
            .unwrap_or_else(fallback_banner_text)
            .centered()
    })
}
