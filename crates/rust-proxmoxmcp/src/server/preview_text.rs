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
pub(super) fn mask(preview: &str) -> String {
    keep_public_keys(preview, mask_lines)
}

fn mask_lines(preview: &str) -> String {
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
    keep_public_keys(text, |text| {
        let mut value = Value::String(text.to_owned());
        mecmcp_redact::redact_json_value(&mut value);
        match value {
            Value::String(masked) => masked,
            other => other.to_string(),
        }
    })
}

/// How the data of an SSH public key starts, by type: its first field repeats
/// the type.
const PUBLIC_KEYS: [(&str, &str); 7] = [
    ("ssh-rsa", "AAAAB3NzaC1yc2E"),
    ("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5"),
    ("ecdsa-sha2-nistp256", "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY"),
    ("ecdsa-sha2-nistp384", "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ"),
    ("ecdsa-sha2-nistp521", "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjE"),
    (
        "sk-ssh-ed25519@openssh.com",
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t",
    ),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb2",
    ),
];

/// Run `mask` on `text` with the data of SSH public keys set aside.
///
/// It is not secret, but random data now and then contains a word such as `pwd`.
fn keep_public_keys(text: &str, mask: impl FnOnce(&str) -> String) -> String {
    // Around the number that stands for a key's data. Private-use characters,
    // so nobody types them.
    const OPEN: char = '\u{e000}';
    const CLOSE: char = '\u{e001}';
    if text.contains([OPEN, CLOSE]) {
        return mask(text);
    }
    let mut kept = Vec::new();
    let mut without = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("AAAA") {
        let (before, data) = rest.split_at(start);
        // Proxmox takes the keys percent-encoded.
        let typed = before
            .strip_suffix("%20")
            .unwrap_or(before.trim_end_matches([' ', '\t']));
        let is_typed = typed.len() < before.len()
            && PUBLIC_KEYS
                .iter()
                .any(|(name, prefix)| typed.ends_with(name) && data.starts_with(prefix));
        let length = if is_typed { key_data_length(data) } else { 0 };
        without.push_str(before);
        if length == 0 {
            without.push_str("AAAA");
            rest = &data[4..];
            continue;
        }
        without.push_str(&format!("{OPEN}{}{CLOSE}", kept.len()));
        kept.push(&data[..length]);
        rest = &data[length..];
    }
    without.push_str(rest);
    let masked = mask(&without);
    let mut parts = masked.split(OPEN);
    let mut restored = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let data = part
            .split_once(CLOSE)
            .and_then(|(index, after)| Some((kept.get(index.parse::<usize>().ok()?)?, after)));
        if let Some((data, after)) = data {
            restored.push_str(data);
            restored.push_str(after);
        } else {
            restored.push_str(part);
        }
    }
    restored
}

/// Length of the base64 data at the start of `data`, percent-encoded or not. It
/// is 0 unless the data ends there, at white space or the end of the text.
fn key_data_length(data: &str) -> usize {
    let mut length = 0;
    let mut is_padded = false;
    loop {
        let rest = &data[length..];
        let code = rest.get(..3).unwrap_or_default().to_ascii_uppercase();
        length += match rest.bytes().next() {
            None => return length,
            Some(b'=') => {
                is_padded = true;
                1
            }
            Some(b'%') if code == "%3D" => {
                is_padded = true;
                3
            }
            Some(b'%') if !is_padded && ["%2B", "%2F"].contains(&code.as_str()) => 3,
            // The preview shows a line break as an escape.
            Some(b' ' | b'\t' | b'\r' | b'\n' | b'\\') => return length,
            Some(b'%') if ["%20", "%0A", "%0D", "%09"].contains(&code.as_str()) => return length,
            Some(b) if !is_padded && (b.is_ascii_alphanumeric() || b == b'+' || b == b'/') => 1,
            Some(_) => return 0,
        };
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

    /// The data holds `pwd=`-like text, as a few percent of real RSA keys do.
    #[test]
    fn a_public_key_is_shown_whole() {
        let data = "AAAAB3NzaC1yc2EAAAADAQABAAABgQpassword/pwd+psk/secret/token=";
        for line in [
            format!("  sshkeys=ssh-rsa {data} user@host"),
            format!("  sshkeys=ssh-rsa {data} a\\nssh-rsa {data} b"),
            format!(
                "  sshkeys=ssh-rsa%20{}%20user%40host",
                data.replace('/', "%2F")
            ),
        ] {
            assert_eq!(mask(&line), line);
        }
        // Everything around the data is masked as before.
        let masked = mask(&format!("  description=ssh-rsa {data} password FAKEPW9"));
        assert!(
            masked.contains(data) && !masked.contains("FAKEPW9"),
            "{masked}"
        );
        let masked = mask(&format!("  description=password ssh-rsa {data}"));
        assert!(!masked.contains(data), "{masked}");
        // Nor does the start of a key vouch for what is glued to it.
        for glue in ["/", "=", "%3D"] {
            let masked = mask(&format!(
                "  description=ssh-rsa AAAAB3NzaC1yc2E{glue}password=FAKEPW9"
            ));
            assert!(!masked.contains("FAKEPW9"), "{masked}");
        }
        // Without its type in front it may be anything.
        let masked = mask(&format!("  description=password={data}"));
        assert!(!masked.contains(data), "{masked}");
    }

    /// Putting the keys back used to scan the whole text once per key.
    #[test]
    fn many_public_keys_stay_fast() {
        let line = format!("  sshkeys={}", "ssh-rsa AAAAB3NzaC1yc2E ".repeat(80_000));
        let started = std::time::Instant::now();
        assert!(mask(&line).contains("AAAAB3NzaC1yc2E"));
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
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
