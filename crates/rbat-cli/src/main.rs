//! # RBAT CLI Executable Entry Point
//!
//! This module provides the main entry point for the `rbat` command-line executable.
//! It handles subcommand dispatch (`analyze`, `rules`, `completions`), manages the streaming
//! static analysis pipeline, displays terminal progress bars and TrueColor reports, and invokes
//! the Ratatui interactive TUI dashboard.

mod cli;
mod report;
mod rules;
mod tui;
mod utils;

use clap::Parser;
use color_eyre::Result;

use crate::cli::{Cli, Commands};

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() -> Result<()> {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    color_eyre::install()?;
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Analyze(args)) => Cli::run_analyze(args),
        Some(Commands::Rules(args)) => Cli::run_rules(args),
        Some(Commands::Completions(args)) => Cli::run_completions(args),
        None => tui::run_tui(),
    }
}
