//! # Command Line Interface Definitions
//!
//! This module defines the subcommand hierarchy and options for the RBAT CLI
//! using `clap`, styled with custom ANSI colors matching the RBAT design system.

pub use clap::{Parser, Subcommand};
use rbat::prelude::*;
use std::path::PathBuf;

use color_eyre::Result;
use std::fs;
use std::sync::Mutex;

#[cfg(feature = "report-csv")]
use crate::report::generate_csv_report;
#[cfg(feature = "report-json")]
use crate::report::generate_json_report;
#[cfg(feature = "report-pdf")]
use crate::report::generate_pdf_report;

use crate::report::print_terminal_report;
use crate::rules::{print_rule_example, print_rule_schema, validate_rules_directory};
use crate::utils::ascii_banner_progress_setup;

/// Custom ANSI styles for clap CLI help menus
pub fn cli_styles() -> clap::builder::styling::Styles {
    use clap::builder::styling::{AnsiColor, Style, Styles};

    Styles::styled()
        .header(
            Style::new()
                .bold()
                .underline()
                .fg_color(Some(AnsiColor::Magenta.into())),
        )
        .usage(
            Style::new()
                .bold()
                .fg_color(Some(AnsiColor::Magenta.into())),
        )
        .literal(Style::new().bold().fg_color(Some(AnsiColor::Cyan.into())))
        .placeholder(Style::new().fg_color(Some(AnsiColor::BrightBlack.into())))
        .valid(Style::new().bold().fg_color(Some(AnsiColor::Green.into())))
        .invalid(Style::new().bold().fg_color(Some(AnsiColor::Red.into())))
}

/// The top-level command-line parser for the RBAT application.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "rbat",
    version,
    about = "A terminal-native static binary analysis tool for security researchers",
    long_about = "RBAT performs static analysis on ELF,
    PE, and Mach-O binaries to reconstruct Control Flow Graphs, scan YARA rules, calculate entropy,
    detect code caves, and compute threat risk scores.",
    styles = cli_styles()
)]
pub struct Cli {
    /// Subcommand to execute (`analyze`, `rules`, or `completions`). If omitted, launches the TUI.
    #[command(subcommand)]
    pub command: Option<Commands>,
}

impl Cli {
    pub fn run_completions(args: CompletionsArgs) -> Result<()> {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        clap_complete::generate(args.shell, &mut cmd, "rbat", &mut std::io::stdout());
        Ok(())
    }

    pub fn run_rules(args: RulesArgs) -> Result<()> {
        match args.action {
            RulesAction::Example => {
                print_rule_example();
                Ok(())
            }
            RulesAction::Schema => {
                print_rule_schema();
                Ok(())
            }
            RulesAction::Validate { dir } => validate_rules_directory(&dir),
        }
    }

    pub fn run_analyze(args: AnalyzeArgs) -> Result<()> {
        // ========================================================
        // Display ASCII banner and read buffer
        // ========================================================
        let spinner = ascii_banner_progress_setup(&args)?;
        let buffer = fs::read(&args.path)?;

        // =====================================================
        // Build the analyzer
        // =====================================================
        let mut builder = Analyzer::builder();
        if let Some(backend) = args.backend {
            builder = builder.with_backend(backend.into());
        }
        if let Some(ref path) = args.severity_overrides {
            builder = builder.with_classifier(path)?;
        }
        if let Some(ref path) = args.signatures {
            builder = builder.with_flirt(path)?;
        }
        if let Some(ref path) = args.rules {
            builder = builder.with_rules(path)?;
        }
        let analyzer = builder.build();

        // =====================================================
        // Begin analysis in streaming mode and emit progress events
        // =====================================================
        let start_time = std::time::Instant::now();
        let analysis_result = Mutex::new(AnalysisResult::default());
        let result = analyzer.streaming(buffer.as_ref(), |event| {
            let mut guard = analysis_result.lock().unwrap_or_else(|e| e.into_inner());
            match event {
                AnalysisProgress::Hashes(hashes) => {
                    guard.hashes = hashes;
                    spinner.set_message("Computed binary digests & fuzzy hashes");
                }
                AnalysisProgress::Disassembly(code_cave) => {
                    let len = code_cave.len();
                    guard.code_cave = code_cave;
                    spinner.set_message(format!("Disassembled section (code caves: {len})"));
                }
                AnalysisProgress::Strings(string_values) => {
                    let len = string_values.len();
                    guard.string_values = string_values;
                    spinner.set_message(format!("Extracted {len} suspicious string matches"));
                }
                AnalysisProgress::PackerSigs(packer_signatures) => {
                    let len = packer_signatures.len();
                    guard.packer_signatures = packer_signatures;
                    spinner.set_message(format!("Identified {len} packer signatures"));
                }
                AnalysisProgress::Entropy(section_entropy) => {
                    let len = section_entropy.len();
                    guard.section_entropy = section_entropy;
                    spinner.set_message(format!("Calculated Shannon entropy for {len} sections"));
                }
                AnalysisProgress::Imports(imports) => {
                    let len = imports.len();
                    guard.imports = imports;
                    spinner.set_message(format!("Extracted {len} imported symbols"));
                }
                AnalysisProgress::Exports(exports) => {
                    let len = exports.len();
                    guard.exports = exports;
                    spinner.set_message(format!("Extracted {len} exported symbols"));
                }
                AnalysisProgress::BinaryMetadata(metadata) => {
                    guard.metadata = metadata;
                    spinner.set_message("Parsed binary headers & section bounds");
                }
                AnalysisProgress::CFG(cfg) => {
                    guard.cfg = Some(cfg);
                    spinner.set_message("Reconstructed Control Flow Graph");
                }
                AnalysisProgress::LibraryFunctions(library_functions) => {
                    let len = library_functions.len();
                    guard.library_functions = library_functions;
                    spinner.set_message(format!("Matched {len} library functions via FLIRT"));
                }
            }
        });
        let mut analysis_result = analysis_result
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());

        // ========================================================
        // Post analysis result check
        // ========================================================
        match result {
            Ok(_) => {
                spinner.set_message("Plugin analysis complete!");
            }
            Err(e) => {
                spinner.finish_with_message("Analysis failed! ❌");
                return Err(color_eyre::eyre::eyre!(e));
            }
        }

        spinner.set_message(format!(
            "Evaluating binary against {} capa rules...",
            analyzer.rules().len()
        ));

        if let Some(ref mut cfg) = analysis_result.cfg {
            analyzer.needle().populate_cfg(cfg);
        }

        // ========================================================
        // Construct featureset and evaluate against loaded rules
        // ========================================================
        let features = FeatureSet::new(&analysis_result, &buffer);
        let matched_rules = Rule::evaluate(&features, analyzer.rules(), analyzer.needle());
        let risk_assessment = RiskAssessment::calculate_risk(&matched_rules, analyzer.classifier());

        let elapsed = start_time.elapsed();
        analysis_result.total_analysis_time_ms = elapsed.as_millis();
        spinner.finish_with_message(format!("Analysis completed in {:.2?}! ✅", elapsed));

        // ========================================================
        // Output method and renderers
        // ========================================================
        let base_dir = args.out_dir.unwrap_or_else(|| PathBuf::from("."));
        if base_dir.exists() && !base_dir.is_dir() {
            return Err(color_eyre::eyre::eyre!(
                "The specified output directory '{}' exists but is not a directory.",
                base_dir.display()
            ));
        } else {
            std::fs::create_dir_all(&base_dir)?;
        }

        #[allow(unused_mut)]
        let mut generated_reports: Vec<(&str, PathBuf)> = Vec::new();

        // PDF report generation
        #[cfg(feature = "report-pdf")]
        if args.pdf {
            let pdf_path = base_dir.join("report.pdf");
            generate_pdf_report(&args.path, &risk_assessment, &analysis_result, &pdf_path)?;
            generated_reports.push(("PDF", pdf_path));
        }

        // CSV report generation
        #[cfg(feature = "report-csv")]
        if args.csv {
            let csv_path = base_dir.join("report.csv");
            generate_csv_report(&args.path, &risk_assessment, &analysis_result, &csv_path)?;
            generated_reports.push(("CSV", csv_path));
        }

        // JSON report generation
        #[cfg(feature = "report-json")]
        if args.json {
            let json_path = base_dir.join("report.json");
            generate_json_report(&args.path, &risk_assessment, &analysis_result, &json_path)?;
            generated_reports.push(("JSON", json_path));
        }

        let report_refs: Vec<(&str, &std::path::Path)> = generated_reports
            .iter()
            .map(|(fmt, path)| (*fmt, path.as_path()))
            .collect();

        // Output routing
        if args.cfg {
            if let Some(cfg) = &analysis_result.cfg {
                println!("{}", cfg.to_dot());
            } else {
                return Err(color_eyre::eyre::eyre!(
                    "Control Flow Graph reconstruction failed or was unavailable."
                ));
            }
        }

        if args.dry_run {
            println!("[+] Dry run complete.");
        } else if !args.cfg {
            print_terminal_report(&args.path, &analysis_result, &risk_assessment, &report_refs);
        }

        Ok(())
    }
}

/// Subcommands supported by RBAT.
#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Analyze an executable binary file
    Analyze(AnalyzeArgs),
    /// Inspect, validate, or generate custom JSON security rules
    Rules(RulesArgs),
    /// Generate shell completion scripts for auto-completing RBAT commands
    Completions(CompletionsArgs),
}

/// Arguments for the `rbat completions` subcommand.
#[derive(Parser, Debug, Clone)]
#[command(styles = cli_styles())]
pub struct CompletionsArgs {
    /// Shell target (`bash`, `zsh`, `fish`, `powershell`, `elvish`)
    pub shell: clap_complete::Shell,
}

/// Arguments for the `rbat analyze` subcommand.
#[derive(Parser, Debug, Clone)]
#[command(styles = cli_styles())]
pub struct AnalyzeArgs {
    /// Path to the binary file to analyze.
    pub path: PathBuf,
    /// Generate a PDF report of the analysis findings.
    #[cfg(feature = "report-pdf")]
    #[arg(short, long)]
    pub pdf: bool,
    /// Generate a CSV summary of the analysis findings.
    #[cfg(feature = "report-csv")]
    #[arg(short, long)]
    pub csv: bool,
    /// Generate a JSON dump of the raw analysis findings.
    #[cfg(feature = "report-json")]
    #[arg(short, long)]
    pub json: bool,
    /// Output directory for report generation. Defaults to current directory.
    #[arg(short, long)]
    pub out_dir: Option<PathBuf>,
    /// Run analysis without UI or report output files.
    #[arg(short, long)]
    pub dry_run: bool,
    /// Optional directory containing custom JSON rules to load alongside embedded rules.
    #[arg(short, long)]
    pub rules: Option<PathBuf>,
    /// Optional directory containing custom FLIRT signatures (.sig or .pat files).
    #[arg(short, long)]
    pub signatures: Option<PathBuf>,
    /// Optional TOML file overriding severity classifications for rule names or
    /// namespace roots (merged on top of the embedded `capa-overrides.toml`).
    #[arg(long)]
    pub severity_overrides: Option<PathBuf>,
    /// Disassembler backend engine to use
    #[arg(
        short = 'b',
        long = "backend",
        visible_alias = "disassembler",
        value_enum
    )]
    pub backend: Option<DisassemblerBackendArg>,
    /// Output the Control Flow Graph (CFG) in Graphviz DOT format to stdout.
    #[arg(long)]
    pub cfg: bool,
}

/// Disassembly backend options selectable via command-line arguments.
///
/// Configured via the `--backend` (`-b`) CLI flag on the `analyze` subcommand to select
/// between the multi-architecture [`Capstone`](DisassemblerBackendArg::Capstone) engine
/// and the high-performance pure-Rust [`Iced`](DisassemblerBackendArg::Iced) engine.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisassemblerBackendArg {
    /// Multi-architecture Capstone disassembly engine.
    #[cfg(feature = "backend-capstone")]
    Capstone,
    /// High-throughput pure-Rust x86/x64 disassembly engine.
    #[cfg(feature = "backend-iced")]
    Iced,
}

impl From<DisassemblerBackendArg> for DisassemblerBackend {
    fn from(arg: DisassemblerBackendArg) -> Self {
        match arg {
            #[cfg(feature = "backend-capstone")]
            DisassemblerBackendArg::Capstone => DisassemblerBackend::Capstone,
            #[cfg(feature = "backend-iced")]
            DisassemblerBackendArg::Iced => DisassemblerBackend::Iced,
        }
    }
}

/// Arguments for the `rbat rules` subcommand.
#[derive(Parser, Debug, Clone)]
#[command(styles = cli_styles())]
pub struct RulesArgs {
    /// Rule action subcommand (`example`, `schema`, or `validate`).
    #[command(subcommand)]
    pub action: RulesAction,
}

/// Subcommands under `rbat rules`.
#[derive(Subcommand, Debug, Clone)]
pub enum RulesAction {
    /// Print an annotated example JSON rule template to stdout
    Example,
    /// Output the formal JSON schema definition for RBAT rules to stdout
    Schema,
    /// Validate custom JSON rule files in a directory
    Validate {
        /// Directory containing JSON rule files to validate
        #[arg(short, long)]
        dir: PathBuf,
    },
}
