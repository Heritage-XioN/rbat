//! # Shared Navigation & Selection Helpers
//!
//! Provides uniform cyclic and paged index arithmetic for list and table widgets,
//! returning `None` whenever a collection is empty.

use crate::tui::keybindings::AppAction;
use ratatui::widgets::{ListState, TableState};

/// Cyclic traversal direction within a list or table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavDirection {
    Next,
    Prev,
}

/// Computes the next wrapped index, or `None` when `len == 0`.
pub const fn cycle_index(current: Option<usize>, len: usize, dir: NavDirection) -> Option<usize> {
    if len == 0 {
        return None;
    }

    Some(match (current, dir) {
        (Some(cur), NavDirection::Next) => {
            let clamped = if cur >= len { len - 1 } else { cur };
            if clamped + 1 >= len { 0 } else { clamped + 1 }
        }
        (Some(cur), NavDirection::Prev) => {
            let clamped = if cur >= len { len - 1 } else { cur };
            if clamped == 0 { len - 1 } else { clamped - 1 }
        }
        (None, NavDirection::Next) => 0,
        (None, NavDirection::Prev) => len - 1,
    })
}

/// Advances or rewinds a [`ListState`] selection cyclically, clearing it when empty.
pub const fn step_list(state: &mut ListState, len: usize, dir: NavDirection) {
    state.select(cycle_index(state.selected(), len, dir));
}

/// Advances or rewinds a [`TableState`] selection cyclically, clearing it when empty.
pub const fn step_table(state: &mut TableState, len: usize, dir: NavDirection) {
    state.select(cycle_index(state.selected(), len, dir));
}

/// Applies cyclic (`Up`/`Down`) or clamped (`PageUp`/`PageDown`) movement for an [`AppAction`].
pub fn step_selection(
    current: Option<usize>,
    len: usize,
    action: &AppAction,
    page_step: usize,
) -> Option<usize> {
    if len == 0 {
        return None;
    }

    let cur = current.unwrap_or(0).min(len - 1);
    match action {
        AppAction::NavigateUp => cycle_index(Some(cur), len, NavDirection::Prev),
        AppAction::NavigateDown => cycle_index(Some(cur), len, NavDirection::Next),
        AppAction::PageUp => Some(cur.saturating_sub(page_step)),
        AppAction::PageDown => Some(cur.saturating_add(page_step).min(len - 1)),
        _ => Some(cur),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cycle_index_empty_returns_none() {
        assert_eq!(cycle_index(None, 0, NavDirection::Next), None);
        assert_eq!(cycle_index(Some(0), 0, NavDirection::Next), None);
        assert_eq!(cycle_index(Some(0), 0, NavDirection::Prev), None);
    }

    #[test]
    fn test_cycle_index_wraps_and_clamps() {
        assert_eq!(cycle_index(None, 3, NavDirection::Next), Some(0));
        assert_eq!(cycle_index(None, 3, NavDirection::Prev), Some(2));
        assert_eq!(cycle_index(Some(2), 3, NavDirection::Next), Some(0));
        assert_eq!(cycle_index(Some(0), 3, NavDirection::Prev), Some(2));
        assert_eq!(cycle_index(Some(99), 3, NavDirection::Next), Some(0));
        assert_eq!(cycle_index(Some(99), 3, NavDirection::Prev), Some(1));
    }

    #[test]
    fn test_step_selection_paging_and_empty() {
        assert_eq!(step_selection(Some(0), 0, &AppAction::PageDown, 5), None);
        assert_eq!(step_selection(Some(0), 8, &AppAction::PageDown, 5), Some(5));
        assert_eq!(step_selection(Some(5), 8, &AppAction::PageDown, 5), Some(7));
        assert_eq!(step_selection(Some(7), 8, &AppAction::PageUp, 5), Some(2));
        assert_eq!(step_selection(Some(2), 8, &AppAction::PageUp, 5), Some(0));
    }
}
