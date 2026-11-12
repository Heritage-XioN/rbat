//! # Reusable Modal Popup Widget
//!
//! Provides a centered modal overlay that clears underlying content
//! and displays structured content with RBAT styling.

use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Flex, Layout, Rect},
    widgets::{Clear, Widget},
};

/// Helper to compute a centered rectangle within `r` of given percentage dimensions.
pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical_layout = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .flex(Flex::Center)
    .split(r);

    let horizontal_layout = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .flex(Flex::Center)
    .split(vertical_layout[1]);

    horizontal_layout[1]
}

/// Helper to compute a centered rectangle with fixed width and height (or clamped to available area).
pub fn centered_rect_fixed(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width.saturating_sub(4));
    let h = height.min(r.height.saturating_sub(2));

    let vertical_layout = Layout::vertical([
        Constraint::Length((r.height.saturating_sub(h)) / 2),
        Constraint::Length(h),
        Constraint::Min(0),
    ])
    .split(r);

    let horizontal_layout = Layout::horizontal([
        Constraint::Length((r.width.saturating_sub(w)) / 2),
        Constraint::Length(w),
        Constraint::Min(0),
    ])
    .split(vertical_layout[1]);

    horizontal_layout[1]
}

/// Clears the area behind the popup to prevent text bleed.
pub fn clear_area(area: Rect, buf: &mut Buffer) {
    Clear.render(area, buf);
}
