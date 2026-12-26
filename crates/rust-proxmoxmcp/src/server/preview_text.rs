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

const PLACEHOLDER: &str = "[REDACTED]";
const PEM_BEGIN: &str = "-----BEGIN ";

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
    // A value can span lines only in a preview stored by v1.2.0 or earlier. This
    // pass follows a secret across them; it keeps the number of lines, except
    // for a key block.
    let across = mecmcp_redact::redact_text(preview);
    if preview.contains(PEM_BEGIN) || across.lines().count() != preview.lines().count() {
        let masked = masked(preview);
        if masked == preview {
            return masked;
        }
        return format!("NOT FULLY SHOWN: plan this change again to review it.\n{masked}");
    }
    let mut hidden = 0;
    let lines: Vec<String> = across
        .lines()
        .zip(preview.lines())
        .map(|(line, original)| {
            let masked = masked(line);
            // Some values are masked before they reach the preview.
            let is_hidden = masked != original || masked.contains(PLACEHOLDER);
            let shown = escape(&masked, is_invisible);
            if !is_hidden {
                return shown;
            }
            hidden += 1;
            format!("{shown}   <-- PART OF THIS LINE IS HIDDEN")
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

/// A caller's text for one preview line: masked, and unable to start a line of
/// its own or to reorder the text.
///
/// Masked first, because a hash or a key is recognised by the white space around
/// it, which escaping removes.
pub(super) fn one_line(value: &str) -> String {
    // The backslash too, so that an escape cannot be mistaken for typed text.
    escape(&masked(value), |c| c == '\\' || is_invisible(c))
}

/// Whether an approver would not see all of `value`.
pub(super) fn is_hidden(value: &str) -> bool {
    masked(value).contains(PLACEHOLDER)
}

/// An existing object, one field per line and each string masked on its own, so
/// that hiding one field does not hide the next.
pub(super) fn definition(object: &Value) -> String {
    fn mask_strings(value: &mut Value) {
        match value {
            Value::String(text) => *text = masked(text),
            Value::Array(items) => items.iter_mut().for_each(mask_strings),
            Value::Object(fields) => fields.values_mut().for_each(mask_strings),
            _ => {}
        }
    }
    let mut object = object.clone();
    mask_strings(&mut object);
    format!("{object:#}")
}

fn escape(text: &str, needs_escape: impl Fn(char) -> bool) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        if needs_escape(c) {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    shown
}

/// Control characters, line separators, and characters that are invisible or
/// change text direction.
fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::{definition, mask, one_line};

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

    /// The same, where only the lines before the value say that it is a secret.
    #[test]
    fn a_secret_stored_on_a_line_of_its_own_is_masked() {
        let masked = mask("UPDATE\n  Sets: description=x\npassword:\n  FAKEPW9\n  waiver     none");
        assert!(!masked.contains("FAKEPW9"), "{masked}");
        assert!(masked.starts_with("NOT FULLY SHOWN"), "{masked}");
    }

    /// The HA and firewall previews mask free text while they are built.
    #[test]
    fn text_masked_earlier_is_marked_too() {
        let masked = mask("CREATE\n  comment: token [REDACTED]\n  nodes: a\u{202e}b");
        assert!(masked.starts_with("NOT FULLY SHOWN: 1 line"), "{masked}");
        assert!(masked.contains("[REDACTED]   <-- PART"), "{masked}");
        assert!(masked.contains(r"nodes: a\u{202e}b"), "{masked}");
    }

    #[test]
    fn one_field_of_a_definition_cannot_hide_the_next() {
        let shown = mask(&format!(
            "DELETE\n  current {}",
            definition(&serde_json::json!({
                "comment": "-----BEGIN x token ",
                "nested": [{"dport": "22"}],
                "source": "10.0.0.0/8",
            }))
        ));
        assert!(shown.contains(r#""source": "10.0.0.0/8""#), "{shown}");
        assert!(shown.contains(r#""dport": "22""#), "{shown}");
        assert!(shown.contains(r#""comment": "[REDACTED]"#), "{shown}");
        assert!(shown.starts_with("NOT FULLY SHOWN: 1 line"), "{shown}");
    }

    #[test]
    fn escapes_cannot_be_mistaken_for_typed_text() {
        assert_eq!(one_line("a\nb"), r"a\nb");
        assert_eq!(one_line(r"a\nb"), r"a\\nb");
        assert_eq!(one_line("plain é, bridge=vmbr0"), "plain é, bridge=vmbr0");
    }
}
