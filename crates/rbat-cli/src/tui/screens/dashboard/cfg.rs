//! # Enhanced Control Flow Graph (CFG) Browser
//!
//! Provides an interactive 3-pane Control Flow Graph browser:
//! 1. Recovered Functions list with real-time `/` fuzzy search filter
//! 2. Basic Blocks belonging to the selected function
//! 3. Disassembled Machine Instructions belonging to the selected block
//!
//! Pressing `Enter` on a function opens a detailed Function Information modal popup.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        file_finder::FuzzyFinderModal,
        nav::{self, NavDirection},
        popup, text_input,
    },
};
use crossterm::event::KeyEvent;
use nucleo_matcher::Matcher;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Cell, List, ListItem, ListState, Paragraph, Row, StatefulWidget, Table, TableState,
        Widget,
    },
};
use rbat::prelude::*;
use tui_input::Input;

/// Focused pane in the 3-pane CFG view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CfgPane {
    #[default]
    Functions,
    Blocks,
    Instructions,
}

impl CfgPane {
    pub const fn next(self) -> Self {
        match self {
            Self::Functions => Self::Blocks,
            Self::Blocks => Self::Instructions,
            Self::Instructions => Self::Functions,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Functions => Self::Instructions,
            Self::Blocks => Self::Functions,
            Self::Instructions => Self::Blocks,
        }
    }
}

/// Normalized entry for a recovered function.
#[derive(Debug, Clone)]
pub struct FunctionEntry {
    pub start_address: u64,
    pub end_address: u64,
    pub name: String,
    pub block_addresses: Vec<u64>,
    pub total_instructions: usize,
}

#[derive(Default)]
pub struct CfgTab {
    pub active_pane: CfgPane,
    pub functions: Vec<FunctionEntry>,
    function_labels: Vec<String>,
    pub filtered_function_indices: Vec<usize>,
    pub function_state: ListState,
    pub block_state: ListState,
    pub instr_state: TableState,
    pub search_active: bool,
    pub search_query: Input,
    pub show_function_popup: bool,
    matcher: Matcher,
}

impl CfgTab {
    pub const fn is_overlay_active(&self) -> bool {
        self.show_function_popup || self.search_active
    }

    /// Builds a CFG tab initialized from `analysis_result`.
    pub fn new(analysis_result: &AnalysisResultOwned) -> Self {
        let Some(ref cfg) = analysis_result.cfg else {
            return Self::default();
        };

        let mut functions: Vec<FunctionEntry> = cfg
            .functions
            .iter()
            .map(|(addr, func)| {
                let name = analysis_result
                    .library_functions
                    .get(addr)
                    .cloned()
                    .unwrap_or_else(|| {
                        if *addr == analysis_result.metadata.entry_point {
                            "entry_point (main)".to_string()
                        } else {
                            format!("sub_{addr:08X}")
                        }
                    });

                FunctionEntry {
                    start_address: *addr,
                    end_address: func.end_address,
                    name,
                    block_addresses: func.basic_blocks.clone(),
                    total_instructions: func.instr_count(cfg),
                }
            })
            .collect();
        functions.sort_by_key(|f| f.start_address);

        let mut tab = Self {
            function_labels: functions
                .iter()
                .map(|f| format!("{} 0x{:X}", f.name, f.start_address))
                .collect(),
            filtered_function_indices: (0..functions.len()).collect(),
            functions,
            ..Self::default()
        };
        tab.reset_pane_selections(Some(cfg));
        tab
    }

    fn reset_pane_selections(&mut self, cfg: Option<&ControlFlowGraph>) {
        if self.filtered_function_indices.is_empty() {
            self.function_state.select(None);
            self.block_state.select(None);
            self.instr_state.select(None);
        } else {
            self.function_state.select(Some(0));
            let has_blocks = self.get_blocks_count() > 0;
            self.block_state.select(has_blocks.then_some(0));
            let has_instrs = cfg.map_or(has_blocks, |c| self.get_instructions_count(Some(c)) > 0);
            self.instr_state.select(has_instrs.then_some(0));
        }
    }

    /// Filters functions matching the search query using cached labels and matcher buffers.
    pub fn filter_functions(&mut self) {
        self.filtered_function_indices = FuzzyFinderModal::fuzzy_match_indices_with(
            &mut self.matcher,
            self.search_query.value(),
            &self.function_labels,
        );
        self.reset_pane_selections(None);
    }

    /// Currently selected function entry.
    pub fn selected_function(&self) -> Option<&FunctionEntry> {
        let sel = self.function_state.selected()?;
        let idx = *self.filtered_function_indices.get(sel)?;
        self.functions.get(idx)
    }

    fn selected_block<'a>(&self, cfg: Option<&'a ControlFlowGraph>) -> Option<&'a BasicBlock> {
        let cfg = cfg?;
        let func = self.selected_function()?;
        let block_idx = self.block_state.selected()?;
        let block_addr = func.block_addresses.get(block_idx)?;
        cfg.blocks.get(block_addr)
    }

    /// Handles keyboard events on the CFG tab.
    pub fn handle_key(&mut self, key: KeyEvent, cfg: Option<&ControlFlowGraph>) -> bool {
        match (self.show_function_popup, self.search_active) {
            (true, _) => match Keybindings::resolve(&key, KeyContext::Modal) {
                AppAction::ClosePopup => {
                    self.show_function_popup = false;
                    true
                }
                _ => false,
            },
            (false, true) => match Keybindings::resolve(&key, KeyContext::TextInput) {
                AppAction::CancelOrBack => {
                    self.search_active = false;
                    self.search_query.reset();
                    self.filter_functions();
                    true
                }
                AppAction::Confirm => {
                    self.search_active = false;
                    true
                }
                _ => {
                    if text_input::handle_text_input(&mut self.search_query, key) {
                        self.filter_functions();
                    }
                    true
                }
            },
            (false, false) => match Keybindings::resolve(&key, KeyContext::Normal) {
                AppAction::TriggerSearch => {
                    self.search_active = true;
                    true
                }
                AppAction::Confirm if self.selected_function().is_some() => {
                    self.show_function_popup = true;
                    true
                }
                AppAction::NavigateRight => {
                    self.active_pane = self.active_pane.next();
                    true
                }
                AppAction::NavigateLeft => {
                    self.active_pane = self.active_pane.prev();
                    true
                }
                AppAction::NavigateDown => {
                    self.scroll(cfg, NavDirection::Next);
                    true
                }
                AppAction::NavigateUp => {
                    self.scroll(cfg, NavDirection::Prev);
                    true
                }
                _ => false,
            },
        }
    }

    fn scroll(&mut self, cfg: Option<&ControlFlowGraph>, dir: NavDirection) {
        match self.active_pane {
            CfgPane::Functions => {
                nav::step_list(
                    &mut self.function_state,
                    self.filtered_function_indices.len(),
                    dir,
                );
                self.block_state
                    .select((self.get_blocks_count() > 0).then_some(0));
                self.instr_state
                    .select((self.get_instructions_count(cfg) > 0).then_some(0));
            }
            CfgPane::Blocks => {
                let count = self.get_blocks_count();
                nav::step_list(&mut self.block_state, count, dir);
                self.instr_state
                    .select((self.get_instructions_count(cfg) > 0).then_some(0));
            }
            CfgPane::Instructions => {
                let count = self.get_instructions_count(cfg);
                nav::step_table(&mut self.instr_state, count, dir);
            }
        }
    }

    // ====================== HELPERS ===================================

    fn get_blocks_count(&self) -> usize {
        self.selected_function()
            .map_or(0, |f| f.block_addresses.len())
    }

    fn get_instructions_count(&self, cfg: Option<&ControlFlowGraph>) -> usize {
        self.selected_block(cfg).map_or(0, BasicBlock::instr_count)
    }

    fn pane_border(&self, pane: CfgPane) -> Style {
        Style::default().fg(if self.active_pane == pane {
            theme::ACCENT
        } else {
            theme::BORDER
        })
    }

    // ================= RENDER METHODS ===========================

    fn render_empty_pane(block: Block<'_>, message: &'static str, area: Rect, buf: &mut Buffer) {
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height == 0 {
            return;
        }
        let [_, mid, _] = Layout::vertical([
            Constraint::Length(inner.height / 2),
            Constraint::Length(1),
            Constraint::Min(0),
        ])
        .areas(inner);
        Paragraph::new(Line::from(Span::styled(
            message,
            Style::default()
                .fg(theme::MUTED)
                .add_modifier(Modifier::ITALIC),
        )))
        .alignment(Alignment::Center)
        .render(mid, buf);
    }

    /// Renders the 3-pane CFG view.
    pub fn render(&mut self, analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let cfg = analysis_result.cfg.as_ref();
        let [functions_area, blocks_area, instrs_area] = Layout::horizontal([
            Constraint::Percentage(32), // Functions
            Constraint::Percentage(33), // Basic blocks
            Constraint::Percentage(35), // Instructions
        ])
        .areas(area);

        // =================================================
        // Empty state: No recovered CFG data
        // =================================================
        if cfg.is_none() || self.functions.is_empty() {
            Self::render_empty_pane(
                Block::bordered()
                    .title(" FUNCTIONS (0/0) ")
                    .border_style(self.pane_border(CfgPane::Functions)),
                "No function data recovered",
                functions_area,
                buf,
            );
            Self::render_empty_pane(
                Block::bordered()
                    .title(" BASIC BLOCKS (0) ")
                    .border_style(self.pane_border(CfgPane::Blocks)),
                "No block data recovered",
                blocks_area,
                buf,
            );
            Self::render_empty_pane(
                Block::bordered()
                    .title(" INSTRUCTIONS ")
                    .border_style(self.pane_border(CfgPane::Instructions)),
                "No instruction data recovered",
                instrs_area,
                buf,
            );
            return;
        }

        // ============================================
        // Left pane: Functions List + Search Bar
        // ============================================
        self.render_functions_pane(functions_area, buf);

        // =================================================
        // Middle pane: Basic Blocks of Selected Function
        // =================================================
        self.render_blocks_pane(blocks_area, buf, cfg);

        // ==================================================
        // Right pane: Disassembled Instructions
        // ==================================================
        self.render_instructions_pane(instrs_area, buf, cfg);

        // ============================================
        // Modal Popup on Enter
        // ============================================
        if self.show_function_popup {
            self.render_function_popup(area, buf, cfg);
        }
    }

    fn render_functions_pane(&mut self, area: Rect, buf: &mut Buffer) {
        let [search_area, list_area] = Layout::vertical([
            Constraint::Length(3), // Search bar
            Constraint::Min(0),    // Functions list
        ])
        .areas(area);

        // ======================================================
        // Search bar
        // ======================================================
        Paragraph::new(if self.search_active {
            text_input::input_line(
                Span::styled(" Filter: ", Style::default().fg(theme::PINK)),
                &self.search_query,
                Style::default().fg(theme::TEXT),
                Style::default().fg(theme::BG).bg(theme::ACCENT),
            )
        } else if self.search_query.value().is_empty() {
            Line::from(Span::styled(
                " [/] Press '/' to search functions",
                Style::default().fg(theme::MUTED),
            ))
        } else {
            Line::from(vec![
                Span::styled(" Filter: ", Style::default().fg(theme::ACCENT)),
                Span::styled(self.search_query.value(), Style::default().fg(theme::TEXT)),
            ])
        })
        .block(
            Block::bordered()
                .title(" FUNCTION SEARCH ")
                .border_style(Style::default().fg(if self.search_active {
                    theme::PINK
                } else {
                    theme::BORDER
                })),
        )
        .render(search_area, buf);

        // =====================================================
        // Functions List
        // ======================================================
        let list_block = Block::bordered()
            .title(format!(
                " FUNCTIONS ({}/{}) ",
                self.filtered_function_indices.len(),
                self.functions.len()
            ))
            .border_style(self.pane_border(CfgPane::Functions));

        if self.filtered_function_indices.is_empty() {
            Self::render_empty_pane(list_block, "No matching functions", list_area, buf);
            return;
        }

        StatefulWidget::render(
            List::new(
                self.filtered_function_indices
                    .iter()
                    .filter_map(|&idx| self.functions.get(idx))
                    .map(|f| {
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!("0x{:08X} ", f.start_address),
                                Style::default().fg(theme::MUTED),
                            ),
                            Span::styled(
                                &f.name,
                                Style::default()
                                    .fg(theme::TEXT)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                format!(" ({} bb)", f.block_addresses.len()),
                                Style::default().fg(theme::ACCENT_DIM),
                            ),
                        ]))
                    }),
            )
            .block(list_block)
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol(">> "),
            list_area,
            buf,
            &mut self.function_state,
        );
    }

    fn render_blocks_pane(&mut self, area: Rect, buf: &mut Buffer, cfg: Option<&ControlFlowGraph>) {
        let block = Block::bordered()
            .title(format!(" BASIC BLOCKS ({}) ", self.get_blocks_count()))
            .border_style(self.pane_border(CfgPane::Blocks));

        let Some(func) = self
            .selected_function()
            .filter(|f| !f.block_addresses.is_empty())
        else {
            Self::render_empty_pane(block, "No block data recovered", area, buf);
            return;
        };

        StatefulWidget::render(
            List::new(func.block_addresses.iter().map(|addr| {
                if let Some(cfg) = cfg
                    && let Some(bb) = cfg.blocks.get(addr)
                {
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            "BLOCK: ",
                            Style::default()
                                .fg(theme::ACCENT)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(format!(
                            "0x{:X}-0x{:X} ({} ins)",
                            bb.start_address,
                            bb.end_address,
                            bb.instr_count()
                        )),
                    ]))
                } else {
                    ListItem::new(format!("BLOCK: 0x{addr:X}"))
                }
            }))
            .block(block)
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol(">> "),
            area,
            buf,
            &mut self.block_state,
        );
    }

    fn render_instructions_pane(
        &mut self,
        area: Rect,
        buf: &mut Buffer,
        cfg: Option<&ControlFlowGraph>,
    ) {
        let blocks = Block::bordered()
            .title(" INSTRUCTIONS ")
            .border_style(self.pane_border(CfgPane::Instructions));

        let insns = cfg
            .zip(self.selected_block(cfg))
            .map_or(&[][..], |(c, b)| c.as_block_instr(b));

        if insns.is_empty() {
            Self::render_empty_pane(blocks, "No instruction data recovered", area, buf);
            return;
        }

        StatefulWidget::render(
            Table::new(
                insns.iter().map(|inst| {
                    let mnemonic = inst.mnemonic.as_str();
                    let mnemonic_color = match mnemonic {
                        "call" | "ret" => theme::ACCENT,
                        "jmp" | "je" | "jne" | "jz" | "jnz" | "jg" | "jl" => theme::PINK,
                        "int3" | "nop" => theme::MUTED,
                        _ => theme::TEXT,
                    };
                    Row::new(vec![
                        Cell::from(format!("0x{:08X}", inst.address()))
                            .style(Style::default().fg(theme::MUTED)),
                        Cell::from(mnemonic).style(Style::default().fg(mnemonic_color)),
                        Cell::from(inst.op_str.as_str()).style(Style::default().fg(theme::TEXT)),
                    ])
                }),
                [
                    Constraint::Percentage(32),
                    Constraint::Percentage(22),
                    Constraint::Percentage(46),
                ],
            )
            .block(blocks)
            .header(
                Row::new(vec!["Address", "Mnemonic", "Operands"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol(">> "),
            area,
            buf,
            &mut self.instr_state,
        );
    }

    fn labeled_line(
        label: &'static str,
        value: impl Into<String>,
        value_style: Style,
    ) -> Line<'static> {
        Line::from(vec![
            Span::styled(
                label,
                Style::default()
                    .fg(theme::PINK)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(value.into(), value_style),
        ])
    }

    fn render_function_popup(&self, area: Rect, buf: &mut Buffer, cfg: Option<&ControlFlowGraph>) {
        let Some(func) = self.selected_function() else {
            return;
        };

        let inner = popup::render_popup_frame(
            72,
            18,
            area,
            buf,
            Block::bordered()
                .title(Span::styled(
                    " RECOVERED FUNCTION TOPOLOGY ",
                    Style::default()
                        .fg(theme::ACCENT)
                        .add_modifier(Modifier::BOLD),
                ))
                .style(Style::default().bg(theme::CARD)),
        );

        let mut content = vec![
            Self::labeled_line(
                "Function:    ",
                func.name.as_str(),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
            Self::labeled_line(
                "Entry Point: ",
                format!("0x{:08X}", func.start_address),
                Style::default().fg(theme::ACCENT),
            ),
            Self::labeled_line(
                "End Address: ",
                format!("0x{:08X}", func.end_address),
                Style::default().fg(theme::ACCENT),
            ),
            Self::labeled_line(
                "Complexity:  ",
                format!(
                    "{} Basic Block(s), {} Machine Instruction(s)",
                    func.block_addresses.len(),
                    func.total_instructions
                ),
                Style::default(),
            ),
            Line::from(""),
            Line::from(Span::styled(
                "Constituent Basic Blocks:",
                Style::default().fg(theme::TEXT_SECONDARY),
            )),
        ];

        for (i, addr) in func.block_addresses.iter().take(6).enumerate() {
            if let Some(cfg) = cfg
                && let Some(b) = cfg.blocks.get(addr)
            {
                content.push(Line::from(vec![
                    Span::styled(format!("  [{}] ", i + 1), Style::default().fg(theme::MUTED)),
                    Span::raw(format!(
                        "0x{:X} - 0x{:X} ({} instructions)",
                        b.start_address,
                        b.end_address,
                        b.instr_count()
                    )),
                ]));
            }
        }

        if func.block_addresses.len() > 6 {
            content.push(Line::from(Span::styled(
                format!(
                    "  ... and {} more basic block(s)",
                    func.block_addresses.len() - 6
                ),
                Style::default().fg(theme::MUTED),
            )));
        }

        content.push(Line::from(""));
        content.push(Line::from(Span::styled(
            " [Esc/Enter] Close Function Details ",
            Style::default().fg(theme::TEXT_SECONDARY),
        )));

        Paragraph::new(content).render(inner, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_cfg_popup_close_with_esc() {
        let mut tab = CfgTab {
            show_function_popup: true,
            ..CfgTab::default()
        };

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(tab.handle_key(key_esc, None));
        assert!(!tab.show_function_popup);
    }

    #[test]
    fn test_cfg_search_typing_q_does_not_close_and_modifiers_ignored() {
        let mut tab = CfgTab {
            search_active: true,
            ..CfgTab::default()
        };

        let key_q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_q, None));
        assert!(tab.search_active);
        assert_eq!(tab.search_query.value(), "q");

        // Modified shortcuts and Alt+char must not pollute search_query
        for (code, mods) in [
            (KeyCode::Char('f'), KeyModifiers::CONTROL),
            (KeyCode::Char('s'), KeyModifiers::CONTROL),
            (KeyCode::Char('u'), KeyModifiers::CONTROL),
            (KeyCode::Char('x'), KeyModifiers::ALT),
        ] {
            assert!(tab.handle_key(KeyEvent::new(code, mods), None));
        }
        assert_eq!(tab.search_query.value(), "q");
    }

    #[test]
    fn test_cfg_search_triggers_and_cached_filter() {
        let mut cfg = ControlFlowGraph::new(
            std::sync::Arc::from([]),
            &rbat::core::parser::BinaryArch::X64,
        );
        cfg.functions.insert(
            0x1000,
            Function {
                start_address: 0x1000,
                end_address: 0x1020,
                basic_blocks: vec![],
            },
        );
        cfg.functions.insert(
            0x2000,
            Function {
                start_address: 0x2000,
                end_address: 0x2040,
                basic_blocks: vec![],
            },
        );
        let mut analysis = AnalysisResult::default().to_owned();
        analysis
            .library_functions
            .insert(0x1000, "alpha_init".into());
        analysis
            .library_functions
            .insert(0x2000, "beta_send".into());
        analysis.cfg = Some(cfg);

        let mut tab = CfgTab::new(&analysis);

        let key_slash = KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE);
        assert!(tab.handle_key(key_slash, None));
        assert!(tab.search_active);

        tab.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE), None);
        assert_eq!(tab.filtered_function_indices, vec![1]);

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(tab.handle_key(key_esc, None));
        assert!(!tab.search_active);
        assert_eq!(tab.filtered_function_indices, vec![0, 1]);
    }

    #[test]
    fn test_new_without_functions_creates_no_dummy_data() {
        let mut cfg = ControlFlowGraph::new(
            std::sync::Arc::from([]),
            &rbat::core::parser::BinaryArch::X64,
        );
        cfg.blocks.insert(
            0x1000,
            BasicBlock {
                start_address: 0x1000,
                end_address: 0x1008,
                start_idx: 0,
                end_idx: 0,
            },
        );
        let mut analysis = AnalysisResult::default().to_owned();
        analysis.cfg = Some(cfg);

        let tab = CfgTab::new(&analysis);
        assert!(tab.functions.is_empty());
        assert!(tab.filtered_function_indices.is_empty());
        assert_eq!(tab.function_state.selected(), None);
        assert_eq!(tab.block_state.selected(), None);
        assert_eq!(tab.instr_state.selected(), None);
    }

    #[test]
    fn test_render_unrecovered_cfg_shows_empty_pane_messages() {
        let analysis = AnalysisResult::default().to_owned();
        let mut tab = CfgTab::new(&analysis);
        let area = Rect::new(0, 0, 120, 20);
        let mut buf = Buffer::empty(area);

        tab.render(&analysis, area, &mut buf);

        let rendered: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(rendered.contains("No function data recovered"));
        assert!(rendered.contains("No block data recovered"));
        assert!(rendered.contains("No instruction data recovered"));
    }
}
