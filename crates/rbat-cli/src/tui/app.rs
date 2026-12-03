//! # TUI Application State Machine
//!
//! Drives the complete interactive lifecycle of RBAT:
//! 1. Welcome Screen (Banner + Path Input + Suggestions + Settings)
//! 2. Streaming Progress Screen (Real-time events from background thread)
//! 3. Results Dashboard (5-tab interactive browser with CFG search & popups)

use crate::tui::{
    Keybindings,
    config::AnalyzerSessionConfig,
    keybindings::{AppAction, KeyContext},
    screens::{dashboard::DashboardScreen, progress::ProgressScreen, welcome::WelcomeScreen},
};
use crossterm::event::{self, Event, KeyEventKind};
use ratatui::{DefaultTerminal, Frame};
use rbat::prelude::*;
use std::{
    fs, io,
    path::PathBuf,
    sync::{
        Mutex,
        mpsc::{self, Receiver},
    },
    time::Duration,
};

/// Events passed from the background analysis thread to the UI thread.
pub enum AppEvent {
    /// Incremental progress event description.
    Progress(String),
    /// Analysis finished successfully with fully owned results.
    Done(Box<AnalysisResultOwned>, RiskAssessment),
    /// Analysis failed with an error message.
    Error(String),
}

/// Active screen phase of the application.
pub enum AppPhase {
    Welcome(WelcomeScreen),
    Progress(ProgressScreen, Receiver<AppEvent>),
    Dashboard(Box<DashboardScreen>),
}

pub struct TuiApp {
    pub phase: AppPhase,
    pub session_config: AnalyzerSessionConfig,
}

impl Default for TuiApp {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiApp {
    /// Creates a new TUI application starting on the Welcome screen.
    pub fn new() -> Self {
        Self {
            phase: AppPhase::Welcome(WelcomeScreen::new()),
            session_config: AnalyzerSessionConfig::default(),
        }
    }

    /// Creates a TUI application initialized directly into the Dashboard with precomputed results.
    #[allow(dead_code)]
    pub fn with_analysis(analysis_result: AnalysisResultOwned, assessment: RiskAssessment) -> Self {
        Self {
            phase: AppPhase::Dashboard(Box::new(DashboardScreen::new(analysis_result, assessment))),
            session_config: AnalyzerSessionConfig::default(),
        }
    }

    /// Spawns a background thread to run the single-pass analysis pipeline on `target_path`.
    pub fn spawn_analysis(&mut self, target_path: PathBuf) {
        let (tx, rx) = mpsc::channel::<AppEvent>();
        let path_clone = target_path.clone();
        let config_clone = self.session_config.clone();

        std::thread::spawn(move || {
            let buffer = match fs::read(&path_clone) {
                Ok(b) => b,
                Err(e) => {
                    tx.send(AppEvent::Error(format!("Failed to read target file: {e}")))
                        .ok();
                    return;
                }
            };

            let analyzer = match config_clone.build_analyzer() {
                Ok(a) => a,
                Err(e) => {
                    tx.send(AppEvent::Error(format!(
                        "Failed to configure analyzer: {e}"
                    )))
                    .ok();
                    return;
                }
            };

            let start_time = std::time::Instant::now();
            let analysis_result = Mutex::new(AnalysisResult::default());
            let tx_progress = tx.clone();

            // Run single streaming pass: emits progress and accumulates result
            let stream_res = analyzer.streaming(&buffer, |event| {
                let mut guard = analysis_result.lock().unwrap_or_else(|e| e.into_inner());
                match event {
                    AnalysisProgress::Hashes(h) => {
                        guard.hashes = h;
                        tx_progress
                            .send(AppEvent::Progress(
                                "Computed binary digests & fuzzy hashes".to_string(),
                            ))
                            .ok();
                    }
                    AnalysisProgress::Disassembly(c) => {
                        let len = c.len();
                        guard.code_cave = c;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Disassembled section (code caves: {})",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::Strings(s) => {
                        let len = s.len();
                        guard.string_values = s;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Extracted {} suspicious string matches",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::PackerSigs(p) => {
                        let len = p.len();
                        guard.packer_signatures = p;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Identified {} packer signatures",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::Entropy(e) => {
                        let len = e.len();
                        guard.section_entropy = e;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Calculated Shannon entropy for {} sections",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::Imports(i) => {
                        let len = i.len();
                        guard.imports = i;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Extracted {} imported symbols",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::Exports(e) => {
                        let len = e.len();
                        guard.exports = e;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Extracted {} exported symbols",
                                len
                            )))
                            .ok();
                    }
                    AnalysisProgress::BinaryMetadata(m) => {
                        guard.metadata = m;
                        tx_progress
                            .send(AppEvent::Progress(
                                "Parsed binary headers & section bounds".to_string(),
                            ))
                            .ok();
                    }
                    AnalysisProgress::CFG(c) => {
                        guard.cfg = Some(c);
                        tx_progress
                            .send(AppEvent::Progress(
                                "Reconstructed Control Flow Graph".to_string(),
                            ))
                            .ok();
                    }
                    AnalysisProgress::LibraryFunctions(l) => {
                        let len = l.len();
                        guard.library_functions = l;
                        tx_progress
                            .send(AppEvent::Progress(format!(
                                "Matched {} library functions via FLIRT",
                                len
                            )))
                            .ok();
                    }
                };
            });

            if let Err(e) = stream_res {
                tx.send(AppEvent::Error(format!("Analysis pipeline failed: {e}")))
                    .ok();
                return;
            }

            let mut analysis_result = analysis_result
                .into_inner()
                .unwrap_or_else(|e| e.into_inner());

            tx.send(AppEvent::Progress(format!(
                "Evaluating binary against {} capa behavioral rules...",
                analyzer.rules().len()
            )))
            .ok();

            if let Some(ref mut cfg) = analysis_result.cfg {
                analyzer.needle().populate_cfg(cfg);
            }

            let features = FeatureSet::new(&analysis_result, &buffer);
            let matched_rules = Rule::evaluate(&features, analyzer.rules(), analyzer.needle());
            let risk_assessment =
                RiskAssessment::calculate_risk(&matched_rules, analyzer.classifier());

            analysis_result.total_analysis_time_ms = start_time.elapsed().as_millis();

            // Convert to owned: all &'buf str → String so result outlives `buffer`
            let owned_result = analysis_result.to_owned();

            tx.send(AppEvent::Done(Box::new(owned_result), risk_assessment))
                .ok();
        });

        self.phase = AppPhase::Progress(ProgressScreen::new(target_path), rx);
    }

    /// Runs the application's main interactive event loop until the user quits.
    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;

            // Poll for terminal events with a 50ms timeout to keep UI animated
            if event::poll(Duration::from_millis(50))? {
                let evt = event::read()?;
                if let Event::Key(key) = evt {
                    // Only process key press events (ignores release/repeat from Kitty/Windows)
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }

                    // Universal global quit on Ctrl+C
                    if Keybindings::resolve(&key, KeyContext::Normal) == AppAction::Quit {
                        break Ok(());
                    }

                    match &mut self.phase {
                        AppPhase::Welcome(screen) => {
                            match screen.handle_key(key, &mut self.session_config) {
                                AppAction::None => {}
                                AppAction::StartAnalysis(path) => {
                                    self.spawn_analysis(path);
                                }
                                AppAction::Quit => break Ok(()),
                                _ => {}
                            }
                        }
                        AppPhase::Progress(screen, _) => {
                            if Keybindings::resolve(&key, KeyContext::Normal)
                                == AppAction::CancelOrBack
                                && screen.error.is_some()
                            {
                                self.phase = AppPhase::Welcome(WelcomeScreen::new());
                            }
                        }
                        AppPhase::Dashboard(screen) => {
                            if screen.handle_key(key) == AppAction::CancelOrBack {
                                self.phase = AppPhase::Welcome(WelcomeScreen::new());
                            }
                        }
                    }
                }
            }

            // Check background channel when in Progress phase
            if let AppPhase::Progress(screen, rx) = &mut self.phase {
                screen.tick();
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        AppEvent::Progress(desc) => {
                            screen.push_event(desc);
                        }
                        AppEvent::Done(analysis_result, risk_assessment) => {
                            self.phase = AppPhase::Dashboard(Box::new(DashboardScreen::new(
                                *analysis_result,
                                risk_assessment,
                            )));
                            break;
                        }
                        AppEvent::Error(err) => {
                            screen.set_error(err);
                        }
                    }
                }
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let buf = frame.buffer_mut();

        match &mut self.phase {
            AppPhase::Welcome(screen) => {
                screen.render(area, buf, &self.session_config);
            }
            AppPhase::Progress(screen, _) => {
                screen.render(area, buf);
            }
            AppPhase::Dashboard(screen) => {
                screen.render(area, buf);
            }
        }
    }
}
