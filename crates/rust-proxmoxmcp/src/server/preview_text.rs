//! How an approval preview reaches the person who approves.
//!
//! Secret masking blanks the rest of a line, or a whole text, once it meets a
//! word such as `token`. In a preview that would hide part of the change being
//! approved. Here each line is masked on its own and the result says where
//! something was hidden.

use super::change_set::ChangeSetResponse;
use mecmcp_server::{OutputRedaction, ResultFormat, tool_result};
use rmcp::model::CallToolResult;
use serde_json::Value;

/// Return a change set, its preview masked by [`mask`].
pub(super) fn change_set_result(
    tool: &'static str,
    mut response: ChangeSetResponse,
) -> CallToolResult {
    let preview = mask(&std::mem::take(&mut response.preview));
    let result = serde_json::to_value(response).map(|mut value| {
        mecmcp_redact::redact_json_value(&mut value);
        value["preview"] = Value::String(preview);
        value
    });
    tool_result(
        result,
        ResultFormat::PrettyJson,
        super::RESULT_LIMITS,
        OutputRedaction::AlreadyRedacted {
            tool,
            redacted_by: "server::preview_text::change_set_result",
        },
    )
}

/// Mask secrets line by line, and mark each line that lost something.
fn mask(preview: &str) -> String {
    // Previews stored by v1.2.0 and earlier can hold a key across several lines.
    if preview.contains("-----BEGIN ") {
        let masked = masked(preview);
        return match masked == preview {
            true => masked,
            false => format!("NOT FULLY SHOWN: plan this change again to review it.\n{masked}"),
        };
    }
    let mut hidden = 0;
    let lines: Vec<String> = preview
        .lines()
        .map(|line| {
            let masked = masked(line);
            if masked == line {
                return masked;
            }
            hidden += 1;
            format!("{masked}   <-- PART OF THIS LINE IS HIDDEN")
        })
        .collect();
    let lines = lines.join("\n");
    if hidden == 0 {
        return lines;
    }
    format!(
        "NOT FULLY SHOWN: {hidden} line(s) below hide text that looks like a secret. Ask the \
         planner what they hold before you approve.\n{lines}"
    )
}

/// The masking every other tool result gets for a string.
fn masked(text: &str) -> String {
    let mut value = Value::String(text.to_owned());
    mecmcp_redact::redact_json_value(&mut value);
    match value {
        Value::String(masked) => masked,
        other => other.to_string(),
    }
}

/// A caller's text for one preview line: it cannot start a line of its own,
/// reorder the text, or open a key block.
pub(super) fn one_line(value: &str) -> String {
    if value.contains("-----BEGIN") {
        return format!("[NOT SHOWN: PEM data, {} bytes]", value.len());
    }
    let mut shown = String::with_capacity(value.len());
    for c in value.chars() {
        // Backslash too, so that an escape cannot be mistaken for typed text.
        if c == '\\' || c.is_control() || is_invisible(c) {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    shown
}

/// Line separators and characters that are invisible or change text direction.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::{mask, one_line};

    #[test]
    fn a_clean_preview_is_returned_as_it_is() {
        let preview = "DESTROY  pve3 / 700 web  (qemu, running)\n  waiver     none";
        assert_eq!(mask(preview), preview);
    }

    /// Stored before the upgrade, with a caller's line breaks still in it.
    #[test]
    fn a_key_stored_across_several_lines_is_masked_whole() {
        let masked = mask(
            "UPDATE\n  Sets: description=-----BEGIN PRIVATE KEY-----\nMIIFAKE\n-----END PRIVATE KEY-----",
        );
        assert!(masked.starts_with("NOT FULLY SHOWN"), "{masked}");
        assert!(!masked.contains("MIIFAKE"), "{masked}");
    }

    #[test]
    fn escapes_cannot_be_mistaken_for_typed_text() {
        assert_eq!(one_line("a\nb"), r"a\nb");
        assert_eq!(one_line(r"a\nb"), r"a\\nb");
        assert_eq!(one_line("plain é, bridge=vmbr0"), "plain é, bridge=vmbr0");
    }
}
