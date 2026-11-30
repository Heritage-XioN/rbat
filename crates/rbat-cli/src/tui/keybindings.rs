//! # Centralized TUI Keybinding Resolution & Action Mapping
//!
//! Provides a uniform, zero-allocation keyboard handler across all screens,
//! modals, and dashboard tabs. Enforces consistent interaction patterns:
//! - Universal abort/quit via `Ctrl+C` (case-insensitive) across all contexts.
//! - Settings configuration via `Ctrl+S`.
//! - Fuzzy file finder via `Ctrl+F`.
//! - Consistent vim (`h`/`j`/`k`/`l`) and arrow navigation.
//! - Context-aware action resolution (`Normal`, `TextInput`, `Modal`).

#![allow(dead_code)]

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Context in which a key event is being evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyContext {
    /// Standard navigation mode (Dashboard tabs, Progress screen).
    /// Single-key shortcuts (e.g. `j`/`k`, `1`–`5`) are active.
    Normal,
    /// Active text editing mode (Welcome path input, CFG search query, Config modal text inputs).
    /// Alphanumeric keys are treated as literal text input.
    TextInput,
    /// Overlay modal or popup active (Hashes popup, Finding detail, CFG topology, Config modal).
    Modal,
}

/// Normalized high-level user action resolved from a key event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    /// Terminate or exit the application.
    Quit,
    /// Starts the analysis of specified path.
    StartAnalysis(PathBuf),
    /// Dismiss the active overlay or return to the previous screen.
    CancelOrBack,
    /// Confirm selection, submit input, or open focused detail.
    Confirm,
    /// Navigate upward (Up arrow, `k`, or `Ctrl+P`).
    NavigateUp,
    /// Navigate downward (Down arrow, `j`, or `Ctrl+N`).
    NavigateDown,
    /// Navigate leftward or to the previous pane (Left arrow, `h`).
    NavigateLeft,
    /// Navigate rightward or to the next pane (Right arrow, `l`).
    NavigateRight,
    /// Page scroll up.
    PageUp,
    /// Page scroll down.
    PageDown,
    /// Advance to the next tab or focus field (Tab).
    NextTab,
    /// Return to the previous tab or focus field (BackTab / Shift+Tab).
    PrevTab,
    /// Directly switch to a 0-indexed dashboard tab (`1`..=`5`).
    SelectTab(usize),
    /// Open the analyzer builder session settings modal (`Ctrl+S`).
    OpenConfig,
    /// Open the fuzzy file finder modal (`Ctrl+F`).
    OpenFinder,
    /// Activate inline search mode (`/` or `Ctrl+F`).
    TriggerSearch,
    /// Close an active modal or detail popup (`Esc`).
    ClosePopup,
    /// Unhandled key event; delegate to default or text editor handler.
    None,
}

/// Unit struct providing zero-allocation key event resolution.
pub struct Keybindings;

impl Keybindings {
    /// Maps a raw `KeyEvent` to a high-level `AppAction` based on the active `KeyContext`.
    /// Outer match over `KeyContext` is exhaustive without a wildcard arm.
    pub fn resolve(key: &KeyEvent, ctx: KeyContext) -> AppAction {
        Self::common(key).unwrap_or_else(|| match ctx {
            KeyContext::Modal => Self::modal(key),
            KeyContext::TextInput => Self::text_input(key),
            KeyContext::Normal => Self::normal(key),
        })
    }

    /// Global shortcuts evaluated across all contexts (Ctrl+C).
    fn common(key: &KeyEvent) -> Option<AppAction> {
        match (key.code, key.modifiers) {
            (KeyCode::Char('c' | 'C'), m) if m.contains(KeyModifiers::CONTROL) => {
                Some(AppAction::Quit)
            }
            _ => None,
        }
    }

    /// Key resolution for overlay modals and popups.
    fn modal(key: &KeyEvent) -> AppAction {
        match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => AppAction::ClosePopup,
            (KeyCode::Enter, _) => AppAction::Confirm,
            _ => AppAction::None,
        }
    }

    /// Key resolution for active text editing contexts.
    fn text_input(key: &KeyEvent) -> AppAction {
        match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => AppAction::CancelOrBack,
            (KeyCode::Enter, _) => AppAction::Confirm,
            (KeyCode::Char('s' | 'S'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::OpenConfig
            }
            (KeyCode::Char('f' | 'F'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::OpenFinder
            }
            (KeyCode::Up, _) => AppAction::NavigateUp,
            (KeyCode::Char('p' | 'P'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::NavigateUp
            }
            (KeyCode::Down, _) => AppAction::NavigateDown,
            (KeyCode::Char('n' | 'N'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::NavigateDown
            }
            (KeyCode::PageUp, _) => AppAction::PageUp,
            (KeyCode::Char('u' | 'U' | 'b' | 'B'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::PageUp
            }
            (KeyCode::PageDown, _) => AppAction::PageDown,
            (KeyCode::Char('d' | 'D'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::PageDown
            }
            _ => AppAction::None,
        }
    }

    /// Key resolution for standard navigation mode.
    fn normal(key: &KeyEvent) -> AppAction {
        match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => AppAction::CancelOrBack,
            (KeyCode::Enter, _) => AppAction::Confirm,
            (KeyCode::Char('s' | 'S'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::OpenConfig
            }
            (KeyCode::Char('f' | 'F'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::OpenFinder
            }
            (KeyCode::Char('/'), _) => AppAction::TriggerSearch,
            (KeyCode::Char(c @ '1'..='5'), m)
                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                AppAction::SelectTab((c as usize) - ('1' as usize))
            }
            (KeyCode::Tab, _) => AppAction::NextTab,
            (KeyCode::BackTab, _) => AppAction::PrevTab,
            (KeyCode::Up, _) => AppAction::NavigateUp,
            (KeyCode::Char('k' | 'K'), m)
                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                AppAction::NavigateUp
            }
            (KeyCode::Char('p' | 'P'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::NavigateUp
            }
            (KeyCode::Down, _) => AppAction::NavigateDown,
            (KeyCode::Char('j' | 'J'), m)
                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                AppAction::NavigateDown
            }
            (KeyCode::Char('n' | 'N'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::NavigateDown
            }
            (KeyCode::Left, _) => AppAction::NavigateLeft,
            (KeyCode::Char('h' | 'H'), m)
                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                AppAction::NavigateLeft
            }
            (KeyCode::Right, _) => AppAction::NavigateRight,
            (KeyCode::Char('l' | 'L'), m)
                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                AppAction::NavigateRight
            }
            (KeyCode::PageUp, _) => AppAction::PageUp,
            (KeyCode::Char('u' | 'U' | 'b' | 'B'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::PageUp
            }
            (KeyCode::PageDown, _) => AppAction::PageDown,
            (KeyCode::Char('d' | 'D'), m) if m.contains(KeyModifiers::CONTROL) => {
                AppAction::PageDown
            }
            _ => AppAction::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_global_quit_ctrl_c() {
        let ctrl_c_lower = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let ctrl_c_upper = KeyEvent::new(KeyCode::Char('C'), KeyModifiers::CONTROL);
        let c_plain = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE);
        let ctrl_q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL);

        assert_eq!(
            Keybindings::resolve(&ctrl_c_lower, KeyContext::Normal),
            AppAction::Quit
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_c_upper, KeyContext::Normal),
            AppAction::Quit
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_c_lower, KeyContext::TextInput),
            AppAction::Quit
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_c_lower, KeyContext::Modal),
            AppAction::Quit
        );

        assert_eq!(
            Keybindings::resolve(&c_plain, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_q, KeyContext::Normal),
            AppAction::None
        );
    }

    #[test]
    fn test_config_trigger_ctrl_s() {
        let ctrl_s_lower = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        let ctrl_s_upper = KeyEvent::new(KeyCode::Char('S'), KeyModifiers::CONTROL);
        let s_plain = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE);

        assert_eq!(
            Keybindings::resolve(&ctrl_s_lower, KeyContext::Normal),
            AppAction::OpenConfig
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_s_upper, KeyContext::Normal),
            AppAction::OpenConfig
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_s_lower, KeyContext::TextInput),
            AppAction::OpenConfig
        );
        assert_eq!(
            Keybindings::resolve(&s_plain, KeyContext::Normal),
            AppAction::None
        );
    }

    #[test]
    fn test_navigation_keys() {
        let up = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        let k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        let j = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
        let left = KeyEvent::new(KeyCode::Left, KeyModifiers::NONE);
        let h = KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE);
        let right = KeyEvent::new(KeyCode::Right, KeyModifiers::NONE);
        let l = KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE);

        assert_eq!(
            Keybindings::resolve(&up, KeyContext::Normal),
            AppAction::NavigateUp
        );
        assert_eq!(
            Keybindings::resolve(&k, KeyContext::Normal),
            AppAction::NavigateUp
        );
        assert_eq!(
            Keybindings::resolve(&down, KeyContext::Normal),
            AppAction::NavigateDown
        );
        assert_eq!(
            Keybindings::resolve(&j, KeyContext::Normal),
            AppAction::NavigateDown
        );
        assert_eq!(
            Keybindings::resolve(&left, KeyContext::Normal),
            AppAction::NavigateLeft
        );
        assert_eq!(
            Keybindings::resolve(&h, KeyContext::Normal),
            AppAction::NavigateLeft
        );
        assert_eq!(
            Keybindings::resolve(&right, KeyContext::Normal),
            AppAction::NavigateRight
        );
        assert_eq!(
            Keybindings::resolve(&l, KeyContext::Normal),
            AppAction::NavigateRight
        );
    }

    #[test]
    fn test_tab_indexing() {
        let key_1 = KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE);
        let key_5 = KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE);
        let key_6 = KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE);
        let key_a = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        let ctrl_1 = KeyEvent::new(KeyCode::Char('1'), KeyModifiers::CONTROL);

        assert_eq!(
            Keybindings::resolve(&key_1, KeyContext::Normal),
            AppAction::SelectTab(0)
        );
        assert_eq!(
            Keybindings::resolve(&key_5, KeyContext::Normal),
            AppAction::SelectTab(4)
        );
        assert_eq!(
            Keybindings::resolve(&key_6, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&key_a, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_1, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&key_1, KeyContext::TextInput),
            AppAction::None
        );
    }

    #[test]
    fn test_modal_close_and_confirm() {
        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);

        assert_eq!(
            Keybindings::resolve(&esc, KeyContext::Modal),
            AppAction::ClosePopup
        );
        assert_eq!(
            Keybindings::resolve(&enter, KeyContext::Modal),
            AppAction::Confirm
        );
        // q is deprecated in favor of Esc, must return None
        assert_eq!(Keybindings::resolve(&q, KeyContext::Modal), AppAction::None);
    }

    #[test]
    fn test_finder_and_search_triggers() {
        let ctrl_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL);
        let slash = KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE);

        assert_eq!(
            Keybindings::resolve(&ctrl_f, KeyContext::Normal),
            AppAction::OpenFinder
        );
        assert_eq!(
            Keybindings::resolve(&slash, KeyContext::Normal),
            AppAction::TriggerSearch
        );
    }

    #[test]
    fn test_input_navigation() {
        let up = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        let ctrl_p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL);
        let ctrl_n = KeyEvent::new(KeyCode::Char('n'), KeyModifiers::CONTROL);
        let k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
        let j = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);

        assert_eq!(
            Keybindings::resolve(&up, KeyContext::TextInput),
            AppAction::NavigateUp
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_p, KeyContext::TextInput),
            AppAction::NavigateUp
        );
        assert_eq!(
            Keybindings::resolve(&down, KeyContext::TextInput),
            AppAction::NavigateDown
        );
        assert_eq!(
            Keybindings::resolve(&ctrl_n, KeyContext::TextInput),
            AppAction::NavigateDown
        );

        // Literal k and j in TextInput must return None
        assert_eq!(
            Keybindings::resolve(&k, KeyContext::TextInput),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&j, KeyContext::TextInput),
            AppAction::None
        );
    }

    #[test]
    fn test_unbound_keys_return_none() {
        let f1 = KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE);
        let alt_z = KeyEvent::new(KeyCode::Char('z'), KeyModifiers::ALT);

        assert_eq!(
            Keybindings::resolve(&f1, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&f1, KeyContext::TextInput),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&f1, KeyContext::Modal),
            AppAction::None
        );

        assert_eq!(
            Keybindings::resolve(&alt_z, KeyContext::Normal),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&alt_z, KeyContext::TextInput),
            AppAction::None
        );
        assert_eq!(
            Keybindings::resolve(&alt_z, KeyContext::Modal),
            AppAction::None
        );
    }
}
