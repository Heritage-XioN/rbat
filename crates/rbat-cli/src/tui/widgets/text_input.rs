//! # Shared Text Input Handling & Cursor Rendering
//!
//! Unifies `tui_input::Input` key translation and UTF-8-safe inline cursor rendering
//! across screens, modals, and inline search bars.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    style::Style,
    text::{Line, Span},
};
use tui_input::{Input, InputRequest};

/// Translates Crossterm editing keys into [`InputRequest`] operations on `input`.
///
/// Ignores modified `CONTROL` / `ALT` character combinations so unbound global shortcuts
/// cannot inject stray characters into text fields. Returns `true` when text changed.
pub fn handle_text_input(input: &mut Input, key: KeyEvent) -> bool {
    let request = match (key.code, key.modifiers) {
        (KeyCode::Char(c), m) if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
            Some((InputRequest::InsertChar(c), true))
        }
        (KeyCode::Backspace, _) => Some((InputRequest::DeletePrevChar, true)),
        (KeyCode::Delete, _) => Some((InputRequest::DeleteNextChar, true)),
        (KeyCode::Left, _) => Some((InputRequest::GoToPrevChar, false)),
        (KeyCode::Right, _) => Some((InputRequest::GoToNextChar, false)),
        (KeyCode::Home, _) => Some((InputRequest::GoToStart, false)),
        (KeyCode::End, _) => Some((InputRequest::GoToEnd, false)),
        _ => None,
    };

    if let Some((req, text_changed)) = request {
        input.handle(req);
        text_changed
    } else {
        false
    }
}

/// Builds a [`Line`] containing `prefix`, `input.value()`, and an inline cursor glyph
/// positioned accurately at `input.visual_cursor()`.
pub fn input_line<'a>(
    prefix: Span<'a>,
    input: &'a Input,
    text_style: Style,
    cursor_style: Style,
) -> Line<'a> {
    let value = input.value();
    let byte_idx = value
        .char_indices()
        .nth(input.visual_cursor())
        .map_or(value.len(), |(idx, _)| idx);
    let (before, rest) = value.split_at(byte_idx);
    let (cursor_glyph, after) = rest
        .chars()
        .next()
        .map_or((" ", ""), |ch| rest.split_at(ch.len_utf8()));

    let mut spans = vec![
        prefix,
        Span::styled(before, text_style),
        Span::styled(cursor_glyph, cursor_style),
    ];
    if !after.is_empty() {
        spans.push(Span::styled(after, text_style));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handle_text_input_ignores_control_and_alt() {
        let mut input = Input::default();
        assert!(!handle_text_input(
            &mut input,
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL),
        ));
        assert!(!handle_text_input(
            &mut input,
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT),
        ));
        assert_eq!(input.value(), "");

        assert!(handle_text_input(
            &mut input,
            KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT),
        ));
        assert_eq!(input.value(), "A");
    }

    #[test]
    fn test_input_line_utf8_mid_string_cursor() {
        let mut input = Input::new("héllo".to_string());
        assert!(!handle_text_input(
            &mut input,
            KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
        ));
        assert!(!handle_text_input(
            &mut input,
            KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
        ));
        let line = input_line(Span::raw("> "), &input, Style::default(), Style::default());
        let rendered: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(rendered, "> héllo");
        assert_eq!(line.spans[1].content.as_ref(), "h");
        assert_eq!(line.spans[2].content.as_ref(), "é");
        assert_eq!(line.spans[3].content.as_ref(), "llo");
    }
}
