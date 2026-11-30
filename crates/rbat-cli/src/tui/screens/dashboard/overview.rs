//! # Overview Dashboard Tab
//!
//! Displays target binary metadata, risk score gauge with category breakdown,
//! finding severity summary, and scrollable top capability findings.

use std::rc::Rc;

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::popup,
};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Borders, Gauge, List, ListItem, ListState, Paragraph, StatefulWidget, Widget,
    },
};
use rbat::prelude::*;
use std::iter::once;

/// State for the Overview dashboard tab.
///
/// Tracks the selected index in the top-findings list and controls the
/// cryptographic-hashes popup overlay.
#[derive(Debug, Default)]
pub struct OverviewTab {
    pub list_state: ListState,
    pub show_hash_popup: bool,
}

impl OverviewTab {
    pub fn new() -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Self {
            list_state,
            show_hash_popup: false,
        }
    }

    pub fn next(&mut self, total_findings: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i >= total_findings.saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn previous(&mut self, total_findings: usize) {
        let i = match self.list_state.selected() {
            Some(i) => {
                if i == 0 {
                    total_findings.saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn handle_key(&mut self, key: KeyEvent, total_findings: usize) -> bool {
        match self.show_hash_popup {
            true => match Keybindings::resolve(&key, KeyContext::Modal) {
                AppAction::ClosePopup => {
                    self.show_hash_popup = false;
                    true
                }
                _ => false,
            },
            false => match Keybindings::resolve(&key, KeyContext::Normal) {
                AppAction::NavigateDown => {
                    self.next(total_findings);
                    true
                }
                AppAction::NavigateUp => {
                    self.previous(total_findings);
                    true
                }
                AppAction::Confirm => {
                    self.show_hash_popup = true;
                    true
                }
                _ => match key.code {
                    KeyCode::Char('h' | 'H') => {
                        self.show_hash_popup = true;
                        true
                    }
                    _ => false,
                },
            },
        }
    }

    pub fn render(
        &mut self,
        analysis_result: &AnalysisResultOwned,
        assessment: &RiskAssessment,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let (t_cols, b_row) = Self::setup_layout(area);
        // =========================================================
        // render top cols
        // =========================================================
        self.render_target_info(analysis_result, t_cols[0], buf);
        self.render_risk_assessment(assessment, t_cols[1], buf);
        Self::render_finding_summary(&assessment.finding_counts, t_cols[2], buf);

        // =============================================================
        //  Bottom row
        // =============================================================
        self.render_top_findings(assessment, b_row, buf);

        // ==============================================================
        // Hash popup overlay
        // ============================================================
        if self.show_hash_popup {
            self.render_hash_popup(analysis_result, area, buf);
        }
    }

    // ============  LAYOUT SETUP ===========================

    fn setup_layout(area: Rect) -> (Rc<[Rect]>, Rect) {
        // ── Two-row layout: 60% top, 40% bottom ───
        let rows =
            Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).split(area);

        // ── Top row: 3 columns ──
        let top_cols = Layout::horizontal([
            Constraint::Percentage(30),
            Constraint::Percentage(35),
            Constraint::Percentage(35),
        ])
        .split(rows[0]);

        (top_cols, rows[1])
    }

    fn risk_assess_layout(area: Rect, buf: &mut Buffer) -> Rc<[Rect]> {
        let block = Block::new()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::BORDER))
            .title(Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                Span::styled(
                    "RISK ASSESSMENT ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));

        let inner = block.inner(area);
        block.render(area, buf);

        // Split inner: gauge (3 rows) + spacing + category breakdown
        Layout::vertical([
            Constraint::Length(3), // gauge
            Constraint::Min(0),    // category breakdown
        ])
        .split(inner)
    }

    fn finding_summary_layout(area: Rect, buf: &mut Buffer) -> Rc<[Rect]> {
        let block = Block::new()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::BORDER))
            .title(Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                Span::styled(
                    "FINDING SUMMARY ",
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));

        let inner = block.inner(area);
        block.render(area, buf);

        Layout::vertical([
            Constraint::Min(0),    // main list
            Constraint::Length(1), // separator
            Constraint::Length(2), // total
        ])
        .split(inner)
    }

    // ============ RENDER METHODS =============================

    fn render_target_info(
        &self,
        analysis_result: &AnalysisResultOwned,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let metadata = &analysis_result.metadata;
        let sep = Line::from(Span::styled(
            " ─────────────────────────",
            Style::default().fg(theme::BORDER),
        ));

        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("  ◈ ", Style::default().fg(theme::ACCENT)),
                Span::styled("Type     ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(&metadata.binary_type, Style::default().fg(theme::TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  ◈ ", Style::default().fg(theme::ACCENT)),
                Span::styled("Arch     ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    metadata.architecture_name(),
                    Style::default().fg(theme::TEXT),
                ),
            ]),
            Line::from(vec![
                Span::styled("  ◈ ", Style::default().fg(theme::ACCENT)),
                Span::styled("Entry    ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("0x{:X}", metadata.entry_point),
                    Style::default().fg(theme::PINK),
                ),
            ]),
            sep.clone(),
            Line::from(vec![
                Span::styled("  🔒 ", Style::default().fg(theme::ACCENT_DIM)),
                Span::styled("SHA256   ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    Self::truncate_sha256(&analysis_result.hashes.sha256),
                    Style::default().fg(theme::ACCENT),
                ),
            ]),
            sep,
            Line::from(vec![
                Span::styled("  ▸ ", Style::default().fg(theme::SUCCESS)),
                Span::styled("Imports  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("{}", analysis_result.imports.len()),
                    Style::default().fg(theme::TEXT),
                ),
            ]),
            Line::from(vec![
                Span::styled("  ▸ ", Style::default().fg(theme::SUCCESS)),
                Span::styled("Exports  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("{}", analysis_result.exports.len()),
                    Style::default().fg(theme::TEXT),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "  ⏎ [Enter] View Full Hashes",
                Style::default()
                    .fg(theme::MUTED)
                    .add_modifier(Modifier::ITALIC),
            )),
        ])
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::BORDER))
                .title(Line::from(vec![
                    Span::styled(" ◆ ", Style::default().fg(theme::ACCENT)),
                    Span::styled(
                        "TARGET INFO ",
                        Style::default()
                            .fg(theme::TEXT)
                            .add_modifier(Modifier::BOLD),
                    ),
                ])),
        )
        .render(area, buf);
    }

    fn render_risk_assessment(&self, assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        let chunks = Self::risk_assess_layout(area, buf);
        // =======================================================
        // Gauge
        // =======================================================
        Gauge::default()
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Self::gauge_color(&assessment.severity))),
            )
            .gauge_style(
                Style::default()
                    .fg(Self::gauge_color(&assessment.severity))
                    .bg(theme::SURFACE),
            )
            .label(Span::styled(
                format!(
                    "{} {}/100  {}",
                    Self::severity_icon(&assessment.severity),
                    assessment.score.min(100),
                    assessment.severity
                ),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ))
            .ratio(assessment.score.min(100) as f64 / 100.0)
            .render(chunks[0], buf);

        // ======================================================
        //  Category breakdown header
        // ======================================================
        if assessment.category_breakdown.is_empty() {
            let empty = Line::from(Span::styled(
                "  No category data",
                Style::default().fg(theme::MUTED),
            ));
            empty.render(chunks[1], buf);
            return;
        }

        Widget::render(
            List::new(assessment.category_breakdown.iter().map(|cat| {
                let mut spans: Vec<Span<'_>> = Vec::with_capacity(4);

                // label
                spans.push(Span::styled(
                    // Pad label to 16 chars for alignment
                    format!("  {:<16}", Self::prettify_category(&cat.category)),
                    Style::default().fg(theme::TEXT_SECONDARY),
                ));

                // gauge
                spans.push(Span::styled(
                    Self::bar_string(
                        cat.score,
                        100,
                        // label takes ~18 chars, score ~5 chars, padding ~4 → bar gets the rest
                        (chunks[1].width as usize).saturating_sub(28).clamp(8, 20),
                    ),
                    Style::default().fg(if cat.score >= 70 {
                        theme::DANGER
                    } else if cat.score >= 40 {
                        theme::WARNING
                    } else if cat.score >= 15 {
                        theme::ACCENT
                    } else {
                        theme::SUCCESS
                    }),
                ));

                // score
                spans.push(Span::styled(
                    format!(" {:>3}", cat.score),
                    Style::default().fg(theme::TEXT),
                ));

                ListItem::new(Line::from(spans))
            }))
            .block(
                Block::new()
                    .borders(Borders::NONE)
                    .title(Line::from(Span::styled(
                        " Category Breakdown",
                        Style::default()
                            .fg(theme::TEXT_SECONDARY)
                            .add_modifier(Modifier::BOLD),
                    )))
                    .title_alignment(Alignment::Left),
            ),
            chunks[1],
            buf,
        );
    }

    fn render_finding_summary(counts: &FindingCounts, area: Rect, buf: &mut Buffer) {
        let chunks = Self::finding_summary_layout(area, buf);

        let severity_rows: Vec<(SeverityClass, u32)> = vec![
            (SeverityClass::Critical, counts.critical),
            (SeverityClass::High, counts.high),
            (SeverityClass::Medium, counts.medium),
            (SeverityClass::Low, counts.low),
            (SeverityClass::Capability, counts.capability),
            (SeverityClass::Informational, counts.informational),
        ];

        // ==================================================================
        // findings summary
        // ==================================================================
        Widget::render(
            List::new(severity_rows.iter().map(|(class, count)| {
                let mut spans = Vec::with_capacity(4);
                // icon
                spans.push(Span::styled(
                    format!("  {} ", if *count > 0 { "●" } else { "○" }),
                    Style::default().fg(Self::severity_color(*class)),
                ));

                // label
                spans.push(Span::styled(
                    format!("{:<14}", class.label()),
                    Style::default()
                        .fg(Self::severity_color(*class))
                        .add_modifier(Modifier::BOLD),
                ));

                // count
                spans.push(Span::styled(
                    format!("{:>4}", count),
                    Style::default().fg(if *count > 0 {
                        theme::TEXT
                    } else {
                        theme::MUTED
                    }),
                ));

                ListItem::new(Line::from(spans))
            })),
            chunks[0],
            buf,
        );

        // =====================================================
        // Separator
        // ======================================================
        Line::from(Span::styled(
            "  ────────────────────",
            Style::default().fg(theme::BORDER),
        ))
        .render(chunks[1], buf);

        // ======================================================
        // Total
        // ======================================================
        let total = counts.critical
            + counts.high
            + counts.medium
            + counts.low
            + counts.capability
            + counts.informational;

        Line::from(vec![
            Span::styled("  Σ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{:<14}", "TOTAL"),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:>4}", total),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
        .render(chunks[2], buf);
    }

    fn render_top_findings(&mut self, assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        StatefulWidget::render(
            List::new(assessment.findings.iter().map(|f| {
                let mut spans: Vec<Span<'_>> = Vec::with_capacity(5);
                // Severity badge
                spans.push(Span::styled(
                    format!(" [{}]", Self::short_severity_tag(f.severity_class)),
                    Style::default()
                        .fg(Self::severity_color(f.severity_class))
                        .add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::raw(" "));

                // ATT&CK IDs
                if let Some(attack_id) = f.attack_ids.first() {
                    spans.push(Span::styled(
                        format!("{attack_id} "),
                        Style::default()
                            .fg(theme::ACCENT_DIM)
                            .add_modifier(Modifier::ITALIC),
                    ));
                }

                // Indicator text
                spans.push(Span::styled(&f.indicator, Style::default().fg(theme::TEXT)));

                ListItem::new(Line::from(spans))
            }))
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme::BORDER))
                    .title(Line::from(vec![
                        Span::styled(
                            format!(" ◆ TOP FINDINGS  ({} total) ", assessment.findings.len()),
                            Style::default()
                                .fg(theme::TEXT)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            " ↑↓ scroll ",
                            Style::default()
                                .fg(theme::MUTED)
                                .add_modifier(Modifier::ITALIC),
                        ),
                    ]))
                    .title_alignment(Alignment::Left),
            )
            .highlight_style(
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            )
            .highlight_symbol("▸ "),
            area,
            buf,
            &mut self.list_state,
        );
    }

    fn render_hash_popup(
        &self,
        analysis_result: &AnalysisResultOwned,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let popup_area = popup::centered_rect_fixed(68, 14, area);
        popup::clear_area(popup_area, buf);

        let hashes = &analysis_result.hashes;
        let hash_rows = [
            ("MD5", "    ", &hashes.md5),
            ("SHA1", "   ", &hashes.sha1),
            ("SHA256", " ", &hashes.sha256),
            ("SSDEEP", " ", &hashes.ssdeep),
            ("TLSH", "   ", &hashes.tlsh),
        ];

        Paragraph::new(
            once(Line::from(""))
                .chain(hash_rows.iter().map(|(label, pad, value)| {
                    Line::from(vec![
                        Span::styled(
                            format!("  {label}:{pad}"),
                            Style::default()
                                .fg(theme::PINK)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            if value.is_empty() {
                                "<too small to compute>"
                            } else {
                                value.as_str()
                            },
                            Style::default().fg(if *label == "SHA256" {
                                theme::ACCENT
                            } else {
                                theme::TEXT
                            }),
                        ),
                    ])
                }))
                .chain([
                    Line::from(""),
                    Line::from(vec![
                        Span::styled("  ⏎ ", Style::default().fg(theme::MUTED)),
                        Span::styled(
                            "[Esc/Enter] Close",
                            Style::default()
                                .fg(theme::TEXT_SECONDARY)
                                .add_modifier(Modifier::ITALIC),
                        ),
                    ]),
                ])
                .collect::<Vec<_>>(),
        )
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::ACCENT_DIM))
                .title(Line::from(vec![
                    Span::styled(" 🔐 ", Style::default().fg(theme::ACCENT)),
                    Span::styled(
                        "CRYPTOGRAPHIC DIGESTS & FUZZY HASHES ",
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]))
                .style(Style::default().bg(theme::CARD)),
        )
        .render(popup_area, buf);
    }

    // ====================== HELPERS ===================================

    fn truncate_sha256(digest: &str) -> String {
        const PREFIX_LEN: usize = 18;
        if digest.len() <= PREFIX_LEN {
            return digest.to_string();
        }
        let mut short = digest[..PREFIX_LEN].to_string();
        short.push('…');
        short
    }

    fn severity_color(class: SeverityClass) -> ratatui::style::Color {
        match class {
            SeverityClass::Critical => theme::DANGER,
            SeverityClass::High => theme::ORANGE,
            SeverityClass::Medium => theme::WARNING,
            SeverityClass::Low => theme::SUCCESS_LIGHT,
            SeverityClass::Capability => theme::ACCENT_DIM,
            SeverityClass::Informational => theme::MUTED,
        }
    }

    fn short_severity_tag(class: SeverityClass) -> &'static str {
        match class {
            SeverityClass::Critical => "CRIT",
            SeverityClass::High => "HIGH",
            SeverityClass::Medium => " MED",
            SeverityClass::Low => " LOW",
            SeverityClass::Capability => " CAP",
            SeverityClass::Informational => "INFO",
        }
    }

    fn gauge_color(severity: &str) -> ratatui::style::Color {
        match severity {
            "Safe" => theme::SUCCESS,
            "Suspicious" => theme::WARNING,
            _ => theme::DANGER,
        }
    }

    fn severity_icon(severity: &str) -> &'static str {
        match severity {
            "Safe" => "✓",
            "Suspicious" => "⚠",
            _ => "✗",
        }
    }

    /// Build the horizontal bar `█░` string for a category score.
    fn bar_string(score: u8, max_score: u8, bar_width: usize) -> String {
        let filled = if max_score == 0 {
            0
        } else {
            ((score as usize) * bar_width / (max_score as usize)).min(bar_width)
        };
        let empty = bar_width - filled;
        let mut s = String::with_capacity(bar_width * 3);
        for _ in 0..filled {
            s.push('█');
        }
        for _ in 0..empty {
            s.push('░');
        }
        s
    }

    fn prettify_category(slug: &str) -> String {
        slug.split('_')
            .map(|w| {
                let mut chars = w.chars();
                match chars.next() {
                    Some(c) => {
                        let mut s = c.to_uppercase().to_string();
                        s.extend(chars);
                        s
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    #[test]
    fn test_overview_popup_close_with_esc() {
        let mut tab = OverviewTab::new();
        tab.show_hash_popup = true;

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let handled = tab.handle_key(key_esc, 5);

        assert!(handled);
        assert!(!tab.show_hash_popup);
    }
}
