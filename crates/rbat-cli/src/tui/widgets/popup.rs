//! # Reusable Modal Popup Widget
//!
//! Provides centered modal overlays that clear underlying content
//! and render bordered popup frames consistently.

use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Flex, Layout, Rect},
    widgets::{Block, Clear, Widget},
};

fn centered_constraints(x: Constraint, y: Constraint, area: Rect) -> Rect {
    let [vertical] = Layout::vertical([y]).flex(Flex::Center).areas(area);
    let [horizontal] = Layout::horizontal([x]).flex(Flex::Center).areas(vertical);
    horizontal
}

/// Computes a centered rectangle within `r` of given percentage dimensions (clamped to `100`).
pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    centered_constraints(
        Constraint::Percentage(percent_x.min(100)),
        Constraint::Percentage(percent_y.min(100)),
        r,
    )
}

/// Computes a centered rectangle with fixed width and height, clamped to available area.
pub fn centered_rect_fixed(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width.saturating_sub(4));
    let h = height.min(r.height.saturating_sub(2));
    centered_constraints(Constraint::Length(w), Constraint::Length(h), r)
}

/// Clears the area behind the popup to prevent text bleed.
pub fn clear_area(area: Rect, buf: &mut Buffer) {
    Clear.render(area, buf);
}

/// Computes a centered fixed popup rect, clears it, renders `block`, and returns its inner `Rect`.
pub fn render_popup_frame(
    width: u16,
    height: u16,
    area: Rect,
    buf: &mut Buffer,
    block: Block<'_>,
) -> Rect {
    let popup_area = centered_rect_fixed(width, height, area);
    clear_area(popup_area, buf);
    let inner = block.inner(popup_area);
    block.render(popup_area, buf);
    inner
}
