//! # Overview Dashboard Tab
//!
//! Displays target binary metadata, risk score gauge with category breakdown,
//! finding severity summary, and scrollable top capability findings.

use crate::tui::{
    keybindings::{AppAction, KeyContext, Keybindings},
    theme,
    widgets::{
        bar_string, card_block,
        nav::{self, NavDirection},
        popup,
    },
};
use crossterm::event::KeyEvent;
use ratatui::{
    buffer::Buffer,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Borders, Gauge, List, ListItem, ListState, Paragraph, StatefulWidget, Widget,
    },
};
use rbat::prelude::*;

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
    pub fn sync_selection(&mut self, total_findings: usize) {
        self.list_state.select((total_findings > 0).then_some(0));
    }

    pub const fn is_modal_active(&self) -> bool {
        self.show_hash_popup
    }

    pub fn next(&mut self, total_findings: usize) {
        nav::step_list(&mut self.list_state, total_findings, NavDirection::Next);
    }

    pub fn previous(&mut self, total_findings: usize) {
        nav::step_list(&mut self.list_state, total_findings, NavDirection::Prev);
    }

    pub fn handle_key(&mut self, key: KeyEvent, total_findings: usize) -> bool {
        if self.show_hash_popup {
            match Keybindings::resolve(&key, KeyContext::Modal) {
                AppAction::ClosePopup => {
                    self.show_hash_popup = false;
                    true
                }
                _ => false,
            }
        } else {
            match Keybindings::resolve(&key, KeyContext::Normal) {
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
                _ => false,
            }
        }
    }

    pub fn render(
        &mut self,
        analysis_result: &AnalysisResultOwned,
        assessment: &RiskAssessment,
        area: Rect,
        buf: &mut Buffer,
    ) {
        let ([target_area, risk_area, summary_area], findings_area) = Self::setup_layout(area);

        // =====================================================
        // Target info pane
        // =====================================================
        Self::render_target_info(analysis_result, target_area, buf);

        // =====================================================
        // Risk assessment pane
        // =====================================================
        Self::render_risk_assessment(assessment, risk_area, buf);

        // ======================================================
        // Findings summary pane
        // ======================================================
        Self::render_finding_summary(&assessment.finding_counts, summary_area, buf);

        // ======================================================
        // Top findings pane
        // ======================================================
        self.render_top_findings(assessment, findings_area, buf);

        // ======================================================
        // Hash popup overlay
        // ======================================================
        if self.show_hash_popup {
            Self::render_hash_popup(analysis_result, area, buf);
        }
    }

    // ============ LAYOUT SETUP ===========================

    fn setup_layout(area: Rect) -> ([Rect; 3], Rect) {
        let [top_row, bottom_row] =
            Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);

        let top_cols = Layout::horizontal([
            Constraint::Percentage(30),
            Constraint::Percentage(35),
            Constraint::Percentage(35),
        ])
        .areas(top_row);

        (top_cols, bottom_row)
    }

    // ============ RENDER METHODS =============================

    fn render_target_info(analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let metadata = &analysis_result.metadata;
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
            Line::from(Span::styled(
                " ─────────────────────────",
                Style::default().fg(theme::BORDER),
            )),
            Line::from(vec![
                Span::styled("  🔒 ", Style::default().fg(theme::ACCENT_DIM)),
                Span::styled("SHA256   ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    Self::truncate_sha256(&analysis_result.hashes.sha256),
                    Style::default().fg(theme::ACCENT),
                ),
            ]),
            Line::from(Span::styled(
                " ─────────────────────────",
                Style::default().fg(theme::BORDER),
            )),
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
        .block(card_block("TARGET INFO", theme::TEXT))
        .render(area, buf);
    }

    fn render_risk_assessment(assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        let block = card_block("RISK ASSESSMENT", theme::TEXT);
        let inner = block.inner(area);
        block.render(area, buf);

        let [gauge_area, breakdown_area] =
            Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(inner);

        let (gauge_color, icon) = Self::verdict_style(&assessment.severity);
        let score = assessment.score.min(100);

        // =======================================================
        // Gauge
        // =======================================================
        Gauge::default()
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(gauge_color)),
            )
            .gauge_style(Style::default().fg(gauge_color).bg(theme::SURFACE))
            .label(Span::styled(
                format!("{icon} {score}/100  {}", assessment.severity),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ))
            .ratio(f64::from(score) / 100.0)
            .render(gauge_area, buf);

        // ======================================================
        // Category breakdown
        // ======================================================
        if assessment.category_breakdown.is_empty() {
            Line::from(Span::styled(
                "  No category data",
                Style::default().fg(theme::MUTED),
            ))
            .render(breakdown_area, buf);
            return;
        }

        Widget::render(
            List::new(assessment.category_breakdown.iter().map(|cat| {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("  {:<16}", Self::prettify_category(&cat.category)),
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                    Span::styled(
                        bar_string(
                            f64::from(cat.score) / 100.0,
                            usize::from(breakdown_area.width)
                                .saturating_sub(28)
                                .clamp(8, 20),
                        ),
                        Style::default().fg(Self::category_score_color(cat.score)),
                    ),
                    Span::styled(
                        format!(" {:>3}", cat.score),
                        Style::default().fg(theme::TEXT),
                    ),
                ]))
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
            breakdown_area,
            buf,
        );
    }

    fn render_finding_summary(counts: &FindingCounts, area: Rect, buf: &mut Buffer) {
        let block = card_block("FINDING SUMMARY", theme::TEXT);
        let inner = block.inner(area);
        block.render(area, buf);

        let [list_area, sep_area, total_area] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(2),
        ])
        .areas(inner);

        let severity_rows = [
            (SeverityClass::Critical, counts.critical),
            (SeverityClass::High, counts.high),
            (SeverityClass::Medium, counts.medium),
            (SeverityClass::Low, counts.low),
            (SeverityClass::Capability, counts.capability),
            (SeverityClass::Informational, counts.informational),
        ];

        // ==================================================================
        // Findings summary
        // ==================================================================
        Widget::render(
            List::new(severity_rows.iter().map(|&(class, count)| {
                let color = Self::severity_color(class);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("  {} ", if count > 0 { "●" } else { "○" }),
                        Style::default().fg(color),
                    ),
                    Span::styled(
                        format!("{:<14}", class.label()),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{count:>4}"),
                        Style::default().fg(if count > 0 { theme::TEXT } else { theme::MUTED }),
                    ),
                ]))
            })),
            list_area,
            buf,
        );

        // =====================================================
        // Separator
        // ======================================================
        Line::from(Span::styled(
            "  ────────────────────",
            Style::default().fg(theme::BORDER),
        ))
        .render(sep_area, buf);

        // ======================================================
        // Total
        // ======================================================
        let total: u32 = severity_rows.iter().map(|(_, count)| *count).sum();
        Line::from(vec![
            Span::styled("  Σ ", Style::default().fg(theme::ACCENT)),
            Span::styled(
                format!("{:<14}", "TOTAL"),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{total:>4}"),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
        .render(total_area, buf);
    }

    fn render_top_findings(&mut self, assessment: &RiskAssessment, area: Rect, buf: &mut Buffer) {
        StatefulWidget::render(
            List::new(assessment.findings.iter().map(|f| {
                let mut spans = vec![
                    Span::styled(
                        format!(" [{}]", Self::short_severity_tag(f.severity_class)),
                        Style::default()
                            .fg(Self::severity_color(f.severity_class))
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                ];

                if let Some(attack_id) = f.attack_ids.first() {
                    spans.push(Span::styled(
                        format!("{attack_id} "),
                        Style::default()
                            .fg(theme::ACCENT_DIM)
                            .add_modifier(Modifier::ITALIC),
                    ));
                }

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

    fn render_hash_popup(analysis_result: &AnalysisResultOwned, area: Rect, buf: &mut Buffer) {
        let inner = popup::render_popup_frame(
            68,
            14,
            area,
            buf,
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
        );

        let hashes = &analysis_result.hashes;
        let mut lines = Vec::with_capacity(8);
        lines.push(Line::from(""));
        for (label, value) in [
            ("MD5:", &hashes.md5),
            ("SHA1:", &hashes.sha1),
            ("SHA256:", &hashes.sha256),
            ("SSDEEP:", &hashes.ssdeep),
            ("TLSH:", &hashes.tlsh),
        ] {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {label:<8}"),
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
                    Style::default().fg(if label == "SHA256:" {
                        theme::ACCENT
                    } else {
                        theme::TEXT
                    }),
                ),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  ⏎ ", Style::default().fg(theme::MUTED)),
            Span::styled(
                "[Esc/Enter] Close",
                Style::default()
                    .fg(theme::TEXT_SECONDARY)
                    .add_modifier(Modifier::ITALIC),
            ),
        ]));

        Paragraph::new(lines).render(inner, buf);
    }

    // ====================== HELPERS ===================================

    fn truncate_sha256(digest: &str) -> String {
        const PREFIX_LEN: usize = 18;
        if digest.chars().count() <= PREFIX_LEN {
            return digest.to_string();
        }
        let mut short: String = digest.chars().take(PREFIX_LEN).collect();
        short.push('…');
        short
    }

    const fn severity_color(class: SeverityClass) -> Color {
        match class {
            SeverityClass::Critical => theme::DANGER,
            SeverityClass::High => theme::ORANGE,
            SeverityClass::Medium => theme::WARNING,
            SeverityClass::Low => theme::SUCCESS_LIGHT,
            SeverityClass::Capability => theme::ACCENT_DIM,
            SeverityClass::Informational => theme::MUTED,
        }
    }

    const fn short_severity_tag(class: SeverityClass) -> &'static str {
        match class {
            SeverityClass::Critical => "CRIT",
            SeverityClass::High => "HIGH",
            SeverityClass::Medium => " MED",
            SeverityClass::Low => " LOW",
            SeverityClass::Capability => " CAP",
            SeverityClass::Informational => "INFO",
        }
    }

    const fn category_score_color(score: u8) -> Color {
        if score >= 70 {
            theme::DANGER
        } else if score >= 40 {
            theme::WARNING
        } else if score >= 15 {
            theme::ACCENT
        } else {
            theme::SUCCESS
        }
    }

    fn verdict_style(severity: &str) -> (Color, &'static str) {
        match severity {
            "Safe" => (theme::SUCCESS, "✓"),
            "Suspicious" => (theme::WARNING, "⚠"),
            _ => (theme::DANGER, "✗"),
        }
    }

    fn prettify_category(slug: &str) -> String {
        let mut out = String::with_capacity(slug.len());
        for (idx, word) in slug.split('_').enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.extend(first.to_uppercase());
                out.push_str(chars.as_str());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};

    #[test]
    fn test_overview_popup_open_close_and_h_not_shadowed() {
        let mut tab = OverviewTab::default();
        assert!(!tab.show_hash_popup);

        // Plain 'h' resolves to NavigateLeft in Normal mode and must NOT open hash popup
        let key_h = KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE);
        assert!(!tab.handle_key(key_h, 5));
        assert!(!tab.show_hash_popup);

        // Enter opens hash popup, Esc closes it
        let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert!(tab.handle_key(key_enter, 5));
        assert!(tab.show_hash_popup);

        let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(tab.handle_key(key_esc, 5));
        assert!(!tab.show_hash_popup);
    }
}
