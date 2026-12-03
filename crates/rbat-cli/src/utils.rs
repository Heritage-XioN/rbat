use crate::cli::AnalyzeArgs;
use color_eyre::Result;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;
use tui_banner::Banner;

/// Renders the ANSI-colored RBAT Figlet banner string shared across CLI and TUI.
pub fn render_rbat_banner() -> Result<String> {
    let font = tui_banner::Font::from_figlet_str(include_str!("../assets/ansishadow.flf"))
        .map_err(|e| color_eyre::eyre::eyre!("Failed to parse ANSI Shadow font: {e:?}"))?;
    Ok(Banner::new("RBAT")?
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
        .render())
}

pub fn ascii_banner_progress_setup(args: &AnalyzeArgs) -> Result<ProgressBar> {
    if !args.cfg {
        println!("\n {}", render_rbat_banner()?);
    }

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::with_template("{spinner:.magenta} [{elapsed_precise}] {msg}")?
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"]),
    );
    spinner.enable_steady_tick(Duration::from_millis(100));
    spinner.set_message("Initializing binary analysis pipeline...");
    Ok(spinner)
}
