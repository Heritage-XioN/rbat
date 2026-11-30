//! # Enhanced Control Flow Graph (CFG) Browser
//!
//! Provides an interactive 3-pane Control Flow Graph browser:
//! 1. Recovered Functions list with real-time `/` fuzzy search filter
//! 2. Basic Blocks belonging to the selected function
//! 3. Disassembled Machine Instructions belonging to the selected block
//!
//! Pressing `Enter` on a function opens a detailed Function Information modal popup.

#![allow(clippy::collapsible_if)]

use std::rc::Rc;

use crate::tui::widgets::file_finder::fuzzy_match_indices;
use crate::tui::widgets::popup;
use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Cell, List, ListItem, ListState, Paragraph, Row, StatefulWidget, Table, TableState,
        Widget,
    },
};
use rbat::prelude::*;

/// Focused pane in the 3-pane CFG view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgPane {
    Functions,
    Blocks,
    Instructions,
}

impl CfgPane {
    pub fn next(self) -> Self {
        match self {
            CfgPane::Functions => CfgPane::Blocks,
            CfgPane::Blocks => CfgPane::Instructions,
            CfgPane::Instructions => CfgPane::Functions,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            CfgPane::Functions => CfgPane::Instructions,
            CfgPane::Blocks => CfgPane::Functions,
            CfgPane::Instructions => CfgPane::Blocks,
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

pub struct CfgTab {
    pub active_pane: CfgPane,
    pub functions: Vec<FunctionEntry>,
    pub filtered_function_indices: Vec<usize>,
    pub function_state: ListState,
    pub block_state: ListState,
    pub instr_state: TableState,
    pub search_active: bool,
    pub search_query: String,
    pub show_function_popup: bool,
    pub initialized: bool,
}

impl Default for CfgTab {
    fn default() -> Self {
        Self::new()
    }
}

impl CfgTab {
    pub fn new() -> Self {
        let mut function_state = ListState::default();
        function_state.select(Some(0));
        let mut block_state = ListState::default();
        block_state.select(Some(0));
        let mut instr_state = TableState::default();
        instr_state.select(Some(0));

        Self {
            active_pane: CfgPane::Functions,
            functions: Vec::new(),
            filtered_function_indices: Vec::new(),
            function_state,
            block_state,
            instr_state,
            search_active: false,
            search_query: String::new(),
            show_function_popup: false,
            initialized: false,
        }
    }

    /// Initializes cached functions from the CFG and library function mappings.
    pub fn init_if_needed(&mut self, analysis_result: &AnalysisResultOwned) {
        if self.initialized {
            return;
        }

        if let Some(ref cfg) = analysis_result.cfg {
            let mut funcs = Vec::new();
            for (addr, func) in &cfg.functions {
                let name = if let Some(sym) = analysis_result.library_functions.get(addr) {
                    sym.clone()
                } else if *addr == analysis_result.metadata.entry_point {
                    "entry_point (main)".to_string()
                } else {
                    format!("sub_{:08X}", addr)
                };

                let total_instructions = func.instr_count(cfg);
                funcs.push(FunctionEntry {
                    start_address: *addr,
                    end_address: func.end_address,
                    name,
                    block_addresses: func.basic_blocks.clone(),
                    total_instructions,
                });
            }

            funcs.sort_by_key(|f| f.start_address);

            // Fallback: If no functions recovered, create a synthetic function spanning all blocks
            if funcs.is_empty() && !cfg.blocks.is_empty() {
                let mut block_addrs: Vec<u64> = cfg.blocks.keys().copied().collect();
                block_addrs.sort_unstable();
                let start = block_addrs.first().copied().unwrap_or(0);
                let end = block_addrs.last().copied().unwrap_or(0);
                let total_instructions = cfg.blocks.values().map(|b| b.instr_count()).sum();
                funcs.push(FunctionEntry {
                    start_address: start,
                    end_address: end,
                    name: "entry_stream".to_string(),
                    block_addresses: block_addrs,
                    total_instructions,
                });
            }

            self.filtered_function_indices = (0..funcs.len()).collect();
            self.functions = funcs;
        }

        self.initialized = true;
    }

    /// Filters functions matching the search query using nucleo-matcher.
    pub fn filter_functions(&mut self) {
        if self.search_query.trim().is_empty() {
            self.filtered_function_indices = (0..self.functions.len()).collect();
        } else {
            let names: Vec<String> = self
                .functions
                .iter()
                .map(|f| format!("{} 0x{:X}", f.name, f.start_address))
                .collect();
            self.filtered_function_indices = fuzzy_match_indices(&self.search_query, &names);
        }

        if self.filtered_function_indices.is_empty() {
            self.function_state.select(None);
            self.block_state.select(None);
            self.instr_state.select(None);
        } else {
            self.function_state.select(Some(0));
            self.block_state.select(Some(0));
            self.instr_state.select(Some(0));
        }
    }

    /// Currently selected function entry.
    pub fn selected_function(&self) -> Option<&FunctionEntry> {
        let sel = self.function_state.selected()?;
        let idx = *self.filtered_function_indices.get(sel)?;
        self.functions.get(idx)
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
                    self.search_query.clear();
                    self.filter_functions();
                    true
                }
                AppAction::Confirm => {
                    self.search_active = false;
                    true
                }
                _ => match key.code {
                    KeyCode::Backspace => {
                        self.search_query.pop();
                        self.filter_functions();
                        true
                    }
                    KeyCode::Char(c) => {
                        self.search_query.push(c);
                        self.filter_functions();
                        true
                    }
                    _ => false,
                },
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
                    self.scroll_down(cfg);
                    true
                }
                AppAction::NavigateUp => {
                    self.scroll_up(cfg);
                    true
                }
                _ => false,
            },
        }
    }

    fn scroll_down(&mut self, cfg: Option<&ControlFlowGraph>) {
        match self.active_pane {
            CfgPane::Functions => {
                let total = self.filtered_function_indices.len();
                if total > 0 {
                    let cur = self.function_state.selected().unwrap_or(0);
                    let next = if cur >= total.saturating_sub(1) {
                        0
                    } else {
                        cur + 1
                    };
                    self.function_state.select(Some(next));
                    self.block_state.select(Some(0));
                    self.instr_state.select(Some(0));
                }
            }
            CfgPane::Blocks => {
                let total = self.get_blocks_count();
                if total > 0 {
                    let cur = self.block_state.selected().unwrap_or(0);
                    let next = if cur >= total.saturating_sub(1) {
                        0
                    } else {
                        cur + 1
                    };
                    self.block_state.select(Some(next));
                    self.instr_state.select(Some(0));
                }
            }
            CfgPane::Instructions => {
                let total = self.get_instructions_count(cfg);
                if total > 0 {
                    let cur = self.instr_state.selected().unwrap_or(0);
                    let next = if cur >= total.saturating_sub(1) {
                        0
                    } else {
                        cur + 1
                    };
                    self.instr_state.select(Some(next));
                }
            }
        }
    }

    fn scroll_up(&mut self, cfg: Option<&ControlFlowGraph>) {
        match self.active_pane {
            CfgPane::Functions => {
                let total = self.filtered_function_indices.len();
                if total > 0 {
                    let cur = self.function_state.selected().unwrap_or(0);
                    let prev = if cur == 0 {
                        total.saturating_sub(1)
                    } else {
                        cur - 1
                    };
                    self.function_state.select(Some(prev));
                    self.block_state.select(Some(0));
                    self.instr_state.select(Some(0));
                }
            }
            CfgPane::Blocks => {
                let total = self.get_blocks_count();
                if total > 0 {
                    let cur = self.block_state.selected().unwrap_or(0);
                    let prev = if cur == 0 {
                        total.saturating_sub(1)
                    } else {
                        cur - 1
                    };
                    self.block_state.select(Some(prev));
                    self.instr_state.select(Some(0));
                }
            }
            CfgPane::Instructions => {
                let total = self.get_instructions_count(cfg);
                if total > 0 {
                    let cur = self.instr_state.selected().unwrap_or(0);
                    let prev = if cur == 0 {
                        total.saturating_sub(1)
                    } else {
                        cur - 1
                    };
                    self.instr_state.select(Some(prev));
                }
            }
        }
    }

    fn get_blocks_count(&self) -> usize {
        self.selected_function()
            .map(|f| f.block_addresses.len())
            .unwrap_or(0)
    }

    fn get_instructions_count(&self, cfg: Option<&ControlFlowGraph>) -> usize {
        let Some(cfg) = cfg else { return 0 };
        let Some(func) = self.selected_function() else {
            return 0;
        };
        let Some(block_idx) = self.block_state.selected() else {
            return 0;
        };
        let Some(block_addr) = func.block_addresses.get(block_idx) else {
            return 0;
        };
        let Some(block) = cfg.blocks.get(block_addr) else {
            return 0;
        };
        block.instr_count()
    }

    // =================== LAYOUT SETUP ====================================

    fn setup_layout(area: Rect) -> Rc<[Rect]> {
        Layout::horizontal([
            Constraint::Percentage(32), // Functions
            Constraint::Percentage(33), // Basic blocks
            Constraint::Percentage(35), // Instructions
        ])
        .split(area)
    }

    fn function_pane_layout(area: Rect) -> Rc<[Rect]> {
        Layout::vertical([
            Constraint::Length(3), // Search bar
            Constraint::Min(0),    // Functions list
        ])
        .split(area)
    }

    /// Renders the 3-pane CFG view.
    pub fn render(&mut self, analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        self.init_if_needed(analysis_result);

        let cfg = analysis_result.cfg.as_ref();
        let chunks = Self::setup_layout(area);

        // ============================================
        // Left pane: Functions List + Search Bar
        // ============================================
        self.render_functions_pane(chunks[0], buf);

        // =================================================
        // Middle pane: Basic Blocks of Selected Function
        // =================================================
        self.render_blocks_pane(chunks[1], buf, cfg);

        // ==================================================
        // Right pane: Disassembled Instructions
        // ==================================================
        self.render_instructions_pane(chunks[2], buf, cfg);

        // ============================================
        //  Modal Popup on Enter
        // =========================================
        if self.show_function_popup {
            self.render_function_popup(area, buf, cfg);
        }
    }

    // ================= RENDER METHODS ===========================

    fn render_functions_pane(&mut self, area: Rect, buf: &mut Buffer) {
        let chunks = Self::function_pane_layout(area);

        // ======================================================
        // search bar
        // ======================================================
        Paragraph::new(if self.search_active {
            Line::from(vec![
                Span::styled(" Filter: ", Style::default().fg(theme::PINK)),
                Span::styled(&self.search_query, Style::default().fg(theme::TEXT)),
                Span::styled("█", Style::default().fg(theme::ACCENT)),
            ])
        } else if self.search_query.is_empty() {
            Line::from(vec![Span::styled(
                " [/] Press '/' to search functions",
                Style::default().fg(theme::MUTED),
            )])
        } else {
            Line::from(vec![
                Span::styled(" Filter: ", Style::default().fg(theme::ACCENT)),
                Span::styled(&self.search_query, Style::default().fg(theme::TEXT)),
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
        .render(chunks[0], buf);

        // =====================================================
        // Functions List
        // ======================================================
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
            .block(
                Block::bordered()
                    .title(format!(
                        " FUNCTIONS ({}/{}) ",
                        self.filtered_function_indices.len(),
                        self.functions.len()
                    ))
                    .border_style(
                        Style::default().fg(if self.active_pane == CfgPane::Functions {
                            theme::ACCENT
                        } else {
                            theme::BORDER
                        }),
                    ),
            )
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol(">> "),
            chunks[1],
            buf,
            &mut self.function_state,
        );
    }

    fn render_blocks_pane(&mut self, area: Rect, buf: &mut Buffer, cfg: Option<&ControlFlowGraph>) {
        let list_items = if let Some(func) = self.selected_function() {
            func.block_addresses
                .iter()
                .map(|addr| {
                    if let Some(cfg) = cfg
                        && let Some(block) = cfg.blocks.get(addr)
                    {
                        return ListItem::new(Line::from(vec![
                            Span::styled(
                                "BLOCK: ",
                                Style::default()
                                    .fg(theme::ACCENT)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(format!(
                                "0x{:X}-0x{:X} ({} ins)",
                                block.start_address,
                                block.end_address,
                                block.instr_count()
                            )),
                        ]));
                    }

                    ListItem::new(format!("BLOCK: 0x{:X}", addr))
                })
                .collect()
        } else {
            vec![ListItem::new("No function selected")]
        };

        StatefulWidget::render(
            List::new(list_items)
                .block(
                    Block::bordered()
                        .title(format!(" BASIC BLOCKS ({}) ", self.get_blocks_count()))
                        .border_style(Style::default().fg(
                            if self.active_pane == CfgPane::Blocks {
                                theme::ACCENT
                            } else {
                                theme::BORDER
                            },
                        )),
                )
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
        let mut rows: Vec<Row> = Vec::new();
        if let Some(cfg) = cfg
            && let Some(func) = self.selected_function()
            && let Some(block_idx) = self.block_state.selected()
            && let Some(block_addr) = func.block_addresses.get(block_idx)
            && let Some(block) = cfg.blocks.get(block_addr)
        {
            for inst in cfg.as_block_instr(block) {
                rows.push(Row::new(vec![
                    Cell::from(format!("0x{:08X}", inst.address()))
                        .style(Style::default().fg(theme::MUTED)),
                    Cell::from(inst.format_mnemonic()).style(Style::default().fg(
                        match inst.format_mnemonic().as_str() {
                            "call" | "ret" => theme::ACCENT,
                            "jmp" | "je" | "jne" | "jz" | "jnz" | "jg" | "jl" => theme::PINK,
                            "int3" | "nop" => theme::MUTED,
                            _ => theme::TEXT,
                        },
                    )),
                    Cell::from(inst.format_operands()).style(Style::default().fg(theme::TEXT)),
                ]));
            }
        }

        StatefulWidget::render(
            Table::new(
                rows,
                [
                    Constraint::Percentage(32),
                    Constraint::Percentage(22),
                    Constraint::Percentage(46),
                ],
            )
            .block(
                Block::bordered()
                    .title(" INSTRUCTIONS ")
                    .border_style(Style::default().fg(
                        if self.active_pane == CfgPane::Instructions {
                            theme::ACCENT
                        } else {
                            theme::BORDER
                        },
                    )),
            )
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

    fn render_function_popup(&self, area: Rect, buf: &mut Buffer, cfg: Option<&ControlFlowGraph>) {
        let Some(func) = self.selected_function() else {
            return;
        };
        let popup_area = popup::centered_rect_fixed(72, 18, area);
        popup::clear_area(popup_area, buf);
        let mut content = vec![
            Line::from(vec![
                Span::styled(
                    "Function:    ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    &func.name,
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "Entry Point: ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("0x{:08X}", func.start_address),
                    Style::default().fg(theme::ACCENT),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "End Address: ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("0x{:08X}", func.end_address),
                    Style::default().fg(theme::ACCENT),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "Complexity:  ",
                    Style::default()
                        .fg(theme::PINK)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "{} Basic Block(s), {} Machine Instruction(s)",
                    func.block_addresses.len(),
                    func.total_instructions
                )),
            ]),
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

        Paragraph::new(content)
            .block(
                Block::bordered()
                    .title(Span::styled(
                        " RECOVERED FUNCTION TOPOLOGY ",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    ))
                    .style(Style::default().bg(theme::CARD)),
            )
            .render(popup_area, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    #[test]
    fn test_cfg_popup_close_with_esc() {
        let mut tab = CfgTab::new();
        tab.show_function_popup = true;

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let handled = tab.handle_key(key_esc, None);

        assert!(handled);
        assert!(!tab.show_function_popup);
    }

    #[test]
    fn test_cfg_search_typing_q_does_not_close() {
        let mut tab = CfgTab::new();
        tab.search_active = true;

        let key_q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        let handled = tab.handle_key(key_q, None);

        assert!(handled);
        assert!(tab.search_active);
        assert_eq!(tab.search_query, "q");
    }

    #[test]
    fn test_cfg_search_triggers() {
        let mut tab = CfgTab::new();
        assert!(!tab.search_active);

        let key_slash = KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE);
        let handled = tab.handle_key(key_slash, None);
        assert!(handled);
        assert!(tab.search_active);

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let handled_esc = tab.handle_key(key_esc, None);
        assert!(handled_esc);
        assert!(!tab.search_active);
    }
}
