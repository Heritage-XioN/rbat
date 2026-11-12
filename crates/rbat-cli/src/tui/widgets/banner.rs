//! # ASCII Banner Widget
//!
//! Renders the ANSI shadow gradient RBAT banner using `tui-banner` and converts it
//! into a Ratatui `Text` widget via `ansi-to-tui`.

#![allow(clippy::collapsible_if)]

use ansi_to_tui::IntoText;
use ratatui::text::Text;
use std::sync::OnceLock;
use tui_banner::Banner;

static BANNER_TEXT: OnceLock<Text<'static>> = OnceLock::new();

/// Returns the cached pre-rendered RBAT banner as Ratatui `Text`.
pub fn get_banner_text() -> &'static Text<'static> {
    BANNER_TEXT.get_or_init(|| {
        let font_data = include_str!("../../../assets/ansishadow.flf");
        if let Ok(font) = tui_banner::Font::from_figlet_str(font_data) {
            if let Ok(banner_builder) = Banner::new("RBAT") {
                let ansi_rendered = banner_builder
                    .font(font)
                    .gradient(tui_banner::Gradient::vertical(
                        tui_banner::Palette::from_hex(&[
                            "#e879a8", // Pink (gradient endpoint)
                            "#c084fc", // Purple-400 (--rbat-accent)
                            "#a855f7", // Purple-500 (chart-2)
                            "#7c3aed", // Violet-600 (chart-3)
                        ]),
                    ))
                    .fill(tui_banner::Fill::Keep)
                    .render();

                if let Ok(text) = ansi_rendered.into_text() {
                    return text;
                }
            }
        }

        // Fallback banner if figlet rendering fails
        Text::from(vec![
            " ██████╗ ██████╗   █████╗  ████████╗ ".into(),
            " ██╔══██╗██╔══██╗ ██╔══██╗ ╚══██╔══╝ ".into(),
            " ██████╔╝██████╔╝ ███████║    ██║    ".into(),
            " ██╔══██╗██╔══██╗ ██╔══██║    ██║    ".into(),
            " ██║  ██║██████╔╝ ██║  ██║    ██║    ".into(),
            " ╚═╝  ╚═╝╚═════╝  ╚═╝  ╚═╝    ╚═╝    ".into(),
        ])
    })
}
