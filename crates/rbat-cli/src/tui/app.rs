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
        mpsc::{self, Receiver, TryRecvError},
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

    /// Spawns a background thread to run the single-pass analysis pipeline on `target_path`.
    pub fn spawn_analysis(&mut self, target_path: PathBuf) {
        let (tx, rx) = mpsc::channel::<AppEvent>();
        let path_clone = target_path.clone();
        let config_clone = self.session_config.clone();

        std::thread::spawn(move || {
            Self::run_analysis_worker(&path_clone, &config_clone, &tx);
        });

        self.phase = AppPhase::Progress(ProgressScreen::new(target_path), rx);
    }

    /// Runs the application's main interactive event loop until the user quits.
    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;

            // Poll for terminal events with a 50ms timeout to keep UI animated
            if event::poll(Duration::from_millis(50))?
                && let Event::Key(key) = event::read()?
            {
                // Only process key press events (ignores release/repeat from Kitty/Windows)
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                // Universal global quit on Ctrl+C
                let global_action = Keybindings::resolve(&key, KeyContext::Normal);
                if global_action == AppAction::Quit {
                    break Ok(());
                }

                match &mut self.phase {
                    AppPhase::Welcome(screen) => {
                        match screen.handle_key(key, &mut self.session_config) {
                            AppAction::StartAnalysis(path) => self.spawn_analysis(path),
                            AppAction::Quit => break Ok(()),
                            _ => {}
                        }
                    }
                    AppPhase::Progress(screen, _) => {
                        if global_action == AppAction::CancelOrBack && screen.error.is_some() {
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

            // Check background channel when in Progress phase
            if let AppPhase::Progress(screen, rx) = &mut self.phase {
                screen.tick();
                if let Some((analysis_result, risk_assessment)) =
                    Self::poll_progress_events(screen, rx)
                {
                    self.phase = AppPhase::Dashboard(Box::new(DashboardScreen::new(
                        *analysis_result,
                        risk_assessment,
                    )));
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

    fn run_analysis_worker(
        target_path: &PathBuf,
        config: &AnalyzerSessionConfig,
        tx: &mpsc::Sender<AppEvent>,
    ) {
        let buffer = match fs::read(target_path) {
            Ok(b) => b,
            Err(e) => {
                let _ = tx.send(AppEvent::Error(format!("Failed to read target file: {e}")));
                return;
            }
        };

        let analyzer = match config.build_analyzer() {
            Ok(a) => a,
            Err(e) => {
                let _ = tx.send(AppEvent::Error(format!(
                    "Failed to configure analyzer: {e}"
                )));
                return;
            }
        };

        let start_time = std::time::Instant::now();
        let analysis_result = Mutex::new(AnalysisResult::default());

        let stream_res = analyzer.streaming(&buffer, |event| {
            let msg = {
                let mut guard = analysis_result
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Self::apply_progress(&mut guard, event)
            };
            let _ = tx.send(AppEvent::Progress(msg));
        });

        if let Err(e) = stream_res {
            let _ = tx.send(AppEvent::Error(format!("Analysis pipeline failed: {e}")));
            return;
        }

        let mut analysis_result = analysis_result
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let _ = tx.send(AppEvent::Progress(format!(
            "Evaluating binary against {} capa behavioral rules...",
            analyzer.rules().len()
        )));

        if let Some(ref mut cfg) = analysis_result.cfg {
            analyzer.needle().populate_cfg(cfg);
        }

        let features = FeatureSet::new(&analysis_result, &buffer);
        let matched_rules = Rule::evaluate(&features, analyzer.rules(), analyzer.needle());
        let risk_assessment = RiskAssessment::calculate_risk(&matched_rules, analyzer.classifier());

        analysis_result.total_analysis_time_ms = start_time.elapsed().as_millis();

        let _ = tx.send(AppEvent::Done(
            Box::new(analysis_result.to_owned()),
            risk_assessment,
        ));
    }

    fn apply_progress<'buf>(
        result: &mut AnalysisResult<'buf>,
        event: AnalysisProgress<'buf>,
    ) -> String {
        match event {
            AnalysisProgress::Hashes(h) => {
                result.hashes = h;
                "Computed binary digests & fuzzy hashes".to_string()
            }
            AnalysisProgress::Disassembly(c) => {
                result.code_cave = c;
                format!(
                    "Disassembled section (code caves: {})",
                    result.code_cave.len()
                )
            }
            AnalysisProgress::Strings(s) => {
                result.string_values = s;
                format!(
                    "Extracted {} suspicious string matches",
                    result.string_values.len()
                )
            }
            AnalysisProgress::PackerSigs(p) => {
                result.packer_signatures = p;
                format!(
                    "Identified {} packer signatures",
                    result.packer_signatures.len()
                )
            }
            AnalysisProgress::Entropy(e) => {
                result.section_entropy = e;
                format!(
                    "Calculated Shannon entropy for {} sections",
                    result.section_entropy.len()
                )
            }
            AnalysisProgress::Imports(i) => {
                result.imports = i;
                format!("Extracted {} imported symbols", result.imports.len())
            }
            AnalysisProgress::Exports(e) => {
                result.exports = e;
                format!("Extracted {} exported symbols", result.exports.len())
            }
            AnalysisProgress::BinaryMetadata(m) => {
                result.metadata = m;
                "Parsed binary headers & section bounds".to_string()
            }
            AnalysisProgress::CFG(c) => {
                result.cfg = Some(c);
                "Reconstructed Control Flow Graph".to_string()
            }
            AnalysisProgress::LibraryFunctions(l) => {
                result.library_functions = l;
                format!(
                    "Matched {} library functions via FLIRT",
                    result.library_functions.len()
                )
            }
        }
    }

    fn poll_progress_events(
        screen: &mut ProgressScreen,
        rx: &Receiver<AppEvent>,
    ) -> Option<(Box<AnalysisResultOwned>, RiskAssessment)> {
        loop {
            match rx.try_recv() {
                Ok(AppEvent::Progress(desc)) => screen.push_event(desc),
                Ok(AppEvent::Done(analysis_result, risk_assessment)) => {
                    return Some((analysis_result, risk_assessment));
                }
                Ok(AppEvent::Error(err)) => screen.set_error(err),
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    if screen.error.is_none() {
                        screen.set_error("Analysis worker terminated unexpectedly".to_string());
                    }
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poll_progress_events_handles_disconnected_worker() {
        let (tx, rx) = mpsc::channel();
        drop(tx);

        let mut screen = ProgressScreen::new(PathBuf::from("sample.bin"));
        assert!(TuiApp::poll_progress_events(&mut screen, &rx).is_none());
        assert!(screen.error.is_some());
    }
}
