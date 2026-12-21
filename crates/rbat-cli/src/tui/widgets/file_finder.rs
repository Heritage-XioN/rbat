//! # Fuzzy Matcher Utilities & Finder Modal
//!
//! Provides fast fuzzy ranking using `nucleo-matcher` for both
//! binary path completion on the Welcome screen and function name filtering in the CFG tab.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        nav,
        popup::{centered_rect, clear_area},
        text_input,
    },
};
use crossterm::event::KeyEvent;
use nucleo_matcher::{
    Config, Matcher,
    pattern::{CaseMatching, Normalization, Pattern},
};
use object::{
    File as ObjFile, Object, ObjectKind, ReadCache, ReadRef,
    read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
};
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, StatefulWidget, Widget},
};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, TryRecvError},
};
use tui_input::Input;
use walkdir::WalkDir;

/// Outcome of handling a key event inside [`FuzzyFinderModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinderOutcome {
    /// Modal remains open for further interaction.
    Active,
    /// User dismissed or cancelled the finder.
    Cancelled,
    /// User confirmed selection of a candidate path.
    Selected(PathBuf),
}

/// Interactive modal dialog for searching and selecting binary files using fuzzy matching.
pub struct FuzzyFinderModal {
    input: Input,
    candidates: Vec<PathBuf>,
    candidate_labels: Vec<String>,
    filtered_indices: Vec<usize>,
    state: ListState,
    matcher: Matcher,
    scan_rx: Option<Receiver<Vec<PathBuf>>>,
}

impl FuzzyFinderModal {
    const MAX_SCAN_CANDIDATES: usize = 1000;
    const PAGE_STEP: usize = 5;
    const MAX_DEPTH: usize = 10;

    /// Creates a new fuzzy finder scanning asynchronously from `root`.
    pub fn new(root: &Path) -> Self {
        let (tx, rx) = mpsc::channel();
        let root_owned = root.to_path_buf();
        std::thread::spawn(move || {
            let candidates = Self::scan_candidates(&root_owned);
            let _ = tx.send(candidates);
        });

        Self::with_scan_rx(Some(rx))
    }

    fn with_scan_rx(scan_rx: Option<Receiver<Vec<PathBuf>>>) -> Self {
        Self {
            input: Input::default(),
            candidates: Vec::new(),
            candidate_labels: Vec::new(),
            filtered_indices: Vec::new(),
            state: ListState::default(),
            matcher: Matcher::new(Config::DEFAULT.match_paths()),
            scan_rx,
        }
    }

    /// Drains any completed background scan results into the candidate list.
    pub fn poll_scan(&mut self) {
        let Some(rx) = &self.scan_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(candidates) => {
                self.scan_rx = None;
                self.set_candidates(candidates);
            }
            Err(TryRecvError::Disconnected) => {
                self.scan_rx = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    fn set_candidates(&mut self, candidates: Vec<PathBuf>) {
        self.candidate_labels = candidates
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        self.candidates = candidates;
        self.update_filter();
    }

    /// Re-evaluates matches against the current query, projecting indices without path loss.
    pub fn update_filter(&mut self) {
        self.filtered_indices = Self::fuzzy_match_indices_with(
            &mut self.matcher,
            self.input.value(),
            &self.candidate_labels,
        );

        if self.filtered_indices.is_empty() {
            self.state.select(None);
        } else {
            // Reset to the highest-scoring match whenever the candidate ranking updates.
            self.state.select(Some(0));
        }
    }

    /// Currently selected candidate path.
    pub fn selected(&self) -> Option<&PathBuf> {
        let list_idx = self.state.selected()?;
        let candidate_idx = *self.filtered_indices.get(list_idx)?;
        self.candidates.get(candidate_idx)
    }

    fn move_selection(&mut self, action: &AppAction) {
        self.state.select(nav::step_selection(
            self.state.selected(),
            self.filtered_indices.len(),
            action,
            Self::PAGE_STEP,
        ));
    }

    /// Handles keyboard events inside the modal.
    pub fn handle_key(&mut self, key: KeyEvent) -> FinderOutcome {
        self.poll_scan();

        match Keybindings::resolve(&key, KeyContext::TextInput) {
            AppAction::CancelOrBack | AppAction::OpenFinder => FinderOutcome::Cancelled,
            AppAction::Confirm => self.selected().map_or(FinderOutcome::Active, |path| {
                FinderOutcome::Selected(path.clone())
            }),
            action @ (AppAction::NavigateUp
            | AppAction::NavigateDown
            | AppAction::PageUp
            | AppAction::PageDown) => {
                self.move_selection(&action);
                FinderOutcome::Active
            }
            _ => {
                if text_input::handle_text_input(&mut self.input, key) {
                    self.update_filter();
                }
                FinderOutcome::Active
            }
        }
    }

    // =================== LAYOUT SETUP ====================================

    fn setup_layout(area: Rect, buf: &mut Buffer) -> [Rect; 3] {
        let modal_area = centered_rect(75, 70, area);
        clear_area(modal_area, buf);
        Block::default()
            .style(Style::default().bg(theme::BG))
            .render(modal_area, buf);
        Layout::vertical([
            Constraint::Length(3), // Query input box
            Constraint::Min(4),    // Matched candidates list
            Constraint::Length(1), // Footer hotkeys
        ])
        .areas(modal_area)
    }

    // ================= RENDER METHODS ===========================

    /// Renders the centered fuzzy finder popup.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer) {
        self.poll_scan();
        let [search_area, list_area, footer_area] = Self::setup_layout(area, buf);

        // ===================================
        // Search input box
        // ===================================
        Paragraph::new(text_input::input_line(
            Span::styled(" Search: > ", Style::default().fg(theme::PINK)),
            &self.input,
            Style::default().fg(theme::TEXT),
            Style::default().fg(theme::BG).bg(theme::ACCENT),
        ))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::ACCENT))
                .title(Span::styled(
                    " FUZZY BINARY FINDER ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .render(search_area, buf);

        // ==========================================
        // Candidate items
        // ==========================================
        StatefulWidget::render(
            List::new(if self.filtered_indices.is_empty() {
                let empty_msg = if self.scan_rx.is_some() {
                    "  Scanning for binary files..."
                } else {
                    "  No matching binary files found"
                };
                vec![ListItem::new(Span::styled(
                    empty_msg,
                    Style::default().fg(theme::MUTED),
                ))]
            } else {
                self.filtered_indices
                    .iter()
                    .map(|&idx| {
                        ListItem::new(Line::from(vec![
                            Span::raw("  "),
                            Span::styled(
                                self.candidate_labels[idx].as_str(),
                                Style::default().fg(theme::TEXT),
                            ),
                        ]))
                    })
                    .collect()
            })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme::BORDER))
                    .title(Span::styled(
                        format!(" CANDIDATES ({}) ", self.filtered_indices.len()),
                        Style::default().fg(theme::TEXT_SECONDARY),
                    )),
            )
            .highlight_style(
                Style::default()
                    .bg(theme::SURFACE)
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol(">> "),
            list_area,
            buf,
            &mut self.state,
        );

        // =====================================
        // Footer
        // ======================================
        Paragraph::new(Line::from(vec![
            Span::styled(
                "[Enter] ",
                Style::default()
                    .fg(theme::SUCCESS_LIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Select   "),
            Span::styled(
                "[↑/↓/PgUp/PgDn] ",
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Navigate   "),
            Span::styled(
                "[Esc / ^F] ",
                Style::default()
                    .fg(theme::DANGER_LIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Cancel"),
        ]))
        .alignment(Alignment::Center)
        .style(
            Style::default()
                .bg(theme::SURFACE)
                .fg(theme::TEXT_SECONDARY),
        )
        .render(footer_area, buf);
    }

    // ====================== HELPERS ===================================

    /// Scans the directory tree starting from `root` to find supported executable candidates.
    fn scan_candidates(root: &Path) -> Vec<PathBuf> {
        let mut candidates = Vec::new();
        let walker = WalkDir::new(root)
            .max_depth(Self::MAX_DEPTH)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true; // always descend into root
                }
                let name = e.file_name().to_string_lossy();
                !name.starts_with('.') && !matches!(name.as_ref(), "node_modules" | "target")
            });

        for entry in walker.filter_map(Result::ok) {
            if entry.file_type().is_file() && Self::is_executable_file(entry.path()) {
                candidates.push(entry.into_path());
                if candidates.len() >= Self::MAX_SCAN_CANDIDATES {
                    break;
                }
            }
        }

        candidates
    }

    fn is_executable_file(path: &Path) -> bool {
        let Ok(file) = File::open(path) else {
            return false;
        };
        let cache = ReadCache::new(file);
        Self::is_executable_any(&cache)
    }

    fn is_executable_any<'data, R: ReadRef<'data>>(data: R) -> bool {
        // Check standard single-arch ELF, PE, or Mach-O
        if let Ok(file) = ObjFile::parse(data) {
            return matches!(file.kind(), ObjectKind::Executable);
        }

        // Check 32-bit macOS Universal (Fat) binaries
        if let Ok(fat) = MachOFatFile32::parse(data) {
            return fat
                .arches()
                .iter()
                .any(|arch| Self::is_arch_executable(arch, data));
        }

        // Check 64-bit macOS Universal (Fat) binaries
        if let Ok(fat) = MachOFatFile64::parse(data) {
            return fat
                .arches()
                .iter()
                .any(|arch| Self::is_arch_executable(arch, data));
        }

        false
    }

    fn is_arch_executable<'data, A: FatArch, R: ReadRef<'data>>(arch: &A, data: R) -> bool {
        arch.data(data)
            .ok()
            .and_then(|slice| ObjFile::parse(slice).ok())
            .is_some_and(|f| matches!(f.kind(), ObjectKind::Executable))
    }

    /// Fuzzy matches a query against `items` using a caller-supplied [`Matcher`] and returns
    /// item indices sorted by descending score (case-insensitive with Unicode normalization).
    pub fn fuzzy_match_indices_with<T: AsRef<str>>(
        matcher: &mut Matcher,
        query: &str,
        items: &[T],
    ) -> Vec<usize> {
        let query = query.trim();
        if query.is_empty() {
            return (0..items.len()).collect();
        }

        let pattern = Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart);
        pattern
            .match_list(
                items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| IndexedStr(item.as_ref(), idx)),
                matcher,
            )
            .into_iter()
            .map(|(entry, _)| entry.1)
            .collect()
    }
}

struct IndexedStr<'a>(&'a str, usize);

impl AsRef<str> for IndexedStr<'_> {
    fn as_ref(&self) -> &str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::io::Write;

    fn modal_with_candidates(candidates: Vec<PathBuf>) -> FuzzyFinderModal {
        let mut modal = FuzzyFinderModal::with_scan_rx(None);
        modal.set_candidates(candidates);
        modal
    }

    #[test]
    fn test_fuzzy_match_indices_ranking_and_case_folding() {
        let mut matcher = Matcher::new(Config::DEFAULT);
        let items = vec![
            "target/debug/rbat".to_string(),
            "crates/rbat-cli/src/main.rs".to_string(),
            "crates/rbat/src/lib.rs".to_string(),
        ];
        assert_eq!(
            FuzzyFinderModal::fuzzy_match_indices_with(&mut matcher, "   ", &items),
            vec![0, 1, 2]
        );
        assert_eq!(
            FuzzyFinderModal::fuzzy_match_indices_with(&mut matcher, "main", &items),
            vec![1]
        );
        assert_eq!(
            FuzzyFinderModal::fuzzy_match_indices_with(&mut matcher, "MAIN", &items),
            vec![1]
        );
        assert_eq!(
            FuzzyFinderModal::fuzzy_match_indices_with(&mut matcher, "debug rbat", &items),
            vec![0]
        );
    }

    #[test]
    fn test_fuzzy_modal_navigation_and_paging() {
        let candidates: Vec<PathBuf> = (0..8).map(|i| PathBuf::from(format!("bin_{i}"))).collect();
        let mut modal = modal_with_candidates(candidates);

        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_0")));

        // Up from index 0 wraps to last item
        let up = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(up), FinderOutcome::Active);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_7")));

        // Down from last item wraps back to 0
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(down), FinderOutcome::Active);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_0")));

        // PageDown advances by PAGE_STEP (5) and clamps to last
        let pgdn = KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE);
        modal.handle_key(pgdn);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_5")));
        modal.handle_key(pgdn);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_7")));

        // PageUp steps back by PAGE_STEP (5) and clamps to 0
        let pgup = KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE);
        modal.handle_key(pgup);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_2")));
        modal.handle_key(pgup);
        assert_eq!(modal.selected(), Some(&PathBuf::from("bin_0")));
    }

    #[test]
    fn test_fuzzy_modal_confirm_and_dismiss() {
        let mut modal = modal_with_candidates(vec![PathBuf::from("alpha"), PathBuf::from("beta")]);

        // Confirm returns Selected(path)
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(
            modal.handle_key(enter),
            FinderOutcome::Selected(PathBuf::from("alpha"))
        );

        // Esc and Ctrl+F cancel modal
        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(modal.handle_key(esc), FinderOutcome::Cancelled);

        let ctrl_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL);
        assert_eq!(modal.handle_key(ctrl_f), FinderOutcome::Cancelled);

        // Confirm on empty filtered list stays Active rather than dismissing
        for c in ['z', 'z', 'z'] {
            modal.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        assert_eq!(modal.filtered_indices.len(), 0);
        assert_eq!(modal.selected(), None);
        assert_eq!(modal.handle_key(enter), FinderOutcome::Active);
    }

    #[test]
    fn test_fuzzy_modal_filtering_and_mid_string_cursor() {
        let mut modal = modal_with_candidates(vec![
            PathBuf::from("foo_one"),
            PathBuf::from("bar_two"),
            PathBuf::from("baz_two"),
        ]);

        // Move selection down to index 2 before filtering
        modal.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        modal.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(modal.selected(), Some(&PathBuf::from("baz_two")));

        // Alt+char is ignored rather than inserting stray characters
        modal.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT));
        assert_eq!(modal.input.value(), "");

        // Typing resets selection to top match (index 0)
        modal.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        modal.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE));
        assert_eq!(modal.input.value(), "to");
        assert_eq!(modal.state.selected(), Some(0));

        // Move cursor left and insert 'w' -> "two"
        modal.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert_eq!(modal.input.visual_cursor(), 1);
        modal.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
        assert_eq!(modal.input.value(), "two");
        assert_eq!(modal.filtered_indices.len(), 2);

        // Render exercises UTF-8 cursor slicing without panicking
        let mut buf = Buffer::empty(Rect::new(0, 0, 80, 24));
        modal.render(Rect::new(0, 0, 80, 24), &mut buf);
    }

    #[test]
    fn test_poll_scan_clears_disconnected_receiver() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut modal = FuzzyFinderModal::with_scan_rx(Some(rx));
        assert!(modal.scan_rx.is_some());
        modal.poll_scan();
        assert!(modal.scan_rx.is_none());
    }

    fn minimal_elf64(e_type: u16) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf
    }

    fn minimal_macho64(filetype: u32) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
        buf[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
        buf[12..16].copy_from_slice(&filetype.to_le_bytes());
        buf
    }

    fn minimal_pe32_plus(characteristics: u16) -> [u8; 200] {
        let mut buf = [0u8; 200];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
        buf[0x54..0x56].copy_from_slice(&112u16.to_le_bytes()); // SizeOfOptionalHeader
        buf[0x56..0x58].copy_from_slice(&characteristics.to_le_bytes());
        buf[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+ magic
        buf
    }

    #[test]
    fn test_scan_candidates_filters_unsupported_and_lists_executables() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let elf_exec = minimal_elf64(2); // ET_EXEC
        let elf_dyn = minimal_elf64(3); // ET_DYN
        let pe_exec = minimal_pe32_plus(0x0002); // IMAGE_FILE_EXECUTABLE_IMAGE
        let pe_dll = minimal_pe32_plus(0x2002); // + IMAGE_FILE_DLL
        let macho_exec = minimal_macho64(2); // MH_EXECUTE

        // Unsupported text/script and non-executable binaries should be ignored
        File::create(dir.join("README"))
            .unwrap()
            .write_all(b"Documentation")
            .unwrap();
        File::create(dir.join("build.sh"))
            .unwrap()
            .write_all(b"#!/bin/sh\necho hi\n")
            .unwrap();
        File::create(dir.join("lib.dll"))
            .unwrap()
            .write_all(&pe_dll)
            .unwrap();
        File::create(dir.join("lib.so"))
            .unwrap()
            .write_all(&elf_dyn)
            .unwrap();
        File::create(dir.join("blob.bin"))
            .unwrap()
            .write_all(b"\x00\x01")
            .unwrap();

        // Valid PE, ELF, and Mach-O executables should be included regardless of extension
        let exe_path = dir.join("sample.exe");
        File::create(&exe_path)
            .unwrap()
            .write_all(&pe_exec)
            .unwrap();
        let defanged_exe = dir.join("sample.exe_");
        File::create(&defanged_exe)
            .unwrap()
            .write_all(&pe_exec)
            .unwrap();
        let elf_ext_path = dir.join("sample.elf");
        File::create(&elf_ext_path)
            .unwrap()
            .write_all(&elf_exec)
            .unwrap();
        let elf_path = dir.join("sample_elf");
        File::create(&elf_path)
            .unwrap()
            .write_all(&elf_exec)
            .unwrap();
        let macho_path = dir.join("sample_macho");
        File::create(&macho_path)
            .unwrap()
            .write_all(&macho_exec)
            .unwrap();

        let found = FuzzyFinderModal::scan_candidates(dir);
        assert!(found.contains(&exe_path));
        assert!(found.contains(&defanged_exe));
        assert!(found.contains(&elf_ext_path));
        assert!(found.contains(&elf_path));
        assert!(found.contains(&macho_path));
        assert!(!found.iter().any(|p| p.ends_with("README")));
        assert!(!found.iter().any(|p| p.ends_with("build.sh")));
        assert!(!found.iter().any(|p| p.ends_with("lib.dll")));
        assert!(!found.iter().any(|p| p.ends_with("lib.so")));
        assert!(!found.iter().any(|p| p.ends_with("blob.bin")));
    }
}
