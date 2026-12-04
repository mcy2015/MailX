//! POP3 response parsing (RFC 1939 section 3, RFC 2449 section 8) and
//! sanitizing of server text.

use std::time::Duration;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::time::timeout;

/// Longest status line, and longest `CAPA` / `LIST` / `UIDL` entry line.
pub(super) const MAX_LINE_BYTES: u64 = 2048;
/// Longest `CAPA` / `LIST` / `UIDL` response.
pub(super) const MAX_LISTING_BYTES: u64 = 64 * 1024 * 1024;
/// Longest sanitized server text kept in a failure.
pub(super) const MAX_TEXT_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IoFail {
    /// End of stream before a complete line.
    Eof,
    Io,
    /// A line over its limit, or an unparsable status line.
    Malformed,
    Timeout,
}

/// The indicator that starts every response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Indicator {
    Ok,
    Err,
    /// SASL continuation (RFC 5034 section 4), accepted only during
    /// authentication.
    Continue,
}

/// One status line: the indicator and the text after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Status {
    pub indicator: Indicator,
    /// Text after the indicator, without the separating space.
    pub text: String,
}

/// Reads one line, including its `\n`, within `budget`. The budget restarts
/// whenever the stream yields bytes, so a slow but moving transfer is not
/// capped (the same rule as SMTP `data_write`). A line longer than `max_bytes`
/// is `Malformed`; a stream that ends first is `Eof`.
pub(super) async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    budget: Duration,
) -> Result<Vec<u8>, IoFail> {
    let mut raw = Vec::new();
    loop {
        let (chunk, newline) = {
            let available = timeout(budget, reader.fill_buf())
                .await
                .map_err(|_| IoFail::Timeout)?
                .map_err(|_| IoFail::Io)?;
            if available.is_empty() {
                return Err(IoFail::Eof);
            }
            let room = max_bytes.saturating_sub(raw.len() as u64) as usize;
            match available.iter().position(|&byte| byte == b'\n') {
                Some(index) => {
                    let end = index + 1;
                    if end > room {
                        return Err(IoFail::Malformed);
                    }
                    (available[..end].to_vec(), true)
                }
                None => {
                    if available.len() > room {
                        return Err(IoFail::Malformed);
                    }
                    (available.to_vec(), false)
                }
            }
        };
        let length = chunk.len();
        raw.extend_from_slice(&chunk);
        reader.consume(length);
        if newline {
            return Ok(raw);
        }
    }
}

/// Parses a status line: `+OK`, `-ERR`, or a `+` / `+ …` continuation
/// (servers differ on the space). Anything else is `Malformed`.
pub(super) fn parse_status(line: &[u8]) -> Result<Status, IoFail> {
    let line = trim_eol(line);
    for (prefix, indicator) in [
        (b"+OK".as_slice(), Indicator::Ok),
        (b"-ERR".as_slice(), Indicator::Err),
        (b"+".as_slice(), Indicator::Continue),
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return Ok(Status {
                indicator,
                text: text_after(rest),
            });
        }
    }
    Err(IoFail::Malformed)
}

/// The text after an indicator: nothing, or one space and the text.
fn text_after(rest: &[u8]) -> String {
    let rest = rest.strip_prefix(b" ").unwrap_or(rest);
    String::from_utf8_lossy(rest).trim_start().to_owned()
}

/// Splits a leading `[code]` off an `-ERR` text (RFC 2449 section 8). Only
/// bracket contents without whitespace count as a code; the code is
/// upper-cased and the text after it starts at the first non-space.
pub(super) fn split_response_code(text: &str) -> (Option<String>, &str) {
    let trimmed = text.trim_start();
    let Some(rest) = trimmed.strip_prefix('[') else {
        return (None, trimmed);
    };
    let Some(end) = rest.find(']') else {
        return (None, trimmed);
    };
    let code = &rest[..end];
    if code.is_empty() || code.contains(char::is_whitespace) {
        return (None, trimmed);
    }
    (
        Some(code.to_ascii_uppercase()),
        rest[end + 1..].trim_start(),
    )
}

/// Whether an `-ERR` without a response code says the maildrop is in use.
/// Like the clients that inspired it, `lock` also matches `blocked`.
pub(super) fn looks_locked(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["lock", "in-use", "in use", "busy"]
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Recognize longer base64 echoes even when a server wraps the credential in
/// its own payload. Process whole tokens before masking known substrings.
fn mask_encoded_tokens(mut text: &str, user: &str, password: &str) -> String {
    let alphabet = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_');
    let mut masked = String::with_capacity(text.len());
    while let Some(start) = text.find(alphabet) {
        masked.push_str(&text[..start]);
        text = &text[start..];
        let end = text.find(|c| !alphabet(c)).unwrap_or(text.len());
        let token = &text[..end];
        let rest = text[end..].trim_start_matches('=');
        let padded = &text[..text.len() - rest.len()];
        let sensitive = padded.len() >= 16
            && STANDARD_NO_PAD
                .decode(token)
                .or_else(|_| URL_SAFE_NO_PAD.decode(token))
                .is_ok_and(|bytes| {
                    [password, user].iter().any(|value| {
                        !value.is_empty()
                            && bytes
                                .windows(value.len())
                                .any(|window| window == value.as_bytes())
                    })
                });
        masked.push_str(if sensitive { "[redacted]" } else { padded });
        text = rest;
    }
    masked.push_str(text);
    masked
}

/// Mask the password and every encoding of it this client sends before
/// flattening and truncating the text. No decoded token or provider-supplied
/// credential enters a failure. The user name in the clear is not masked.
pub(super) fn sanitize(text: &str, user: &str, password: &str) -> String {
    let mut masked = mask_encoded_tokens(text, user, password);
    if !password.is_empty() {
        let mut encodings = vec![STANDARD.encode(password)];
        if !user.is_empty() {
            encodings.push(STANDARD.encode(format!("\0{user}\0{password}")));
            encodings.push(STANDARD.encode(user));
        }
        for encoded in encodings {
            masked = masked.replace(&encoded, "[redacted]");
        }
        masked = masked.replace(password, "[redacted]");
    }
    let flat: String = masked
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(MAX_TEXT_CHARS).collect()
}

fn trim_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines_accept_bare_and_spaced_indicators() {
        assert_eq!(
            parse_status(b"+OK\r\n").unwrap(),
            Status {
                indicator: Indicator::Ok,
                text: String::new(),
            },
        );
        assert_eq!(
            parse_status(b"+OK 2 320\n").unwrap(),
            Status {
                indicator: Indicator::Ok,
                text: "2 320".into(),
            },
        );
        assert_eq!(
            parse_status(b"-ERR [IN-USE] mailbox locked\r\n").unwrap(),
            Status {
                indicator: Indicator::Err,
                text: "[IN-USE] mailbox locked".into(),
            },
        );
        for continuation in ["+\r\n", "+ \r\n", "+ VXNlcm5hbWU6\r\n"] {
            assert_eq!(
                parse_status(continuation.as_bytes()).unwrap().indicator,
                Indicator::Continue
            );
        }
        for malformed in ["OK\r\n", "-NO\r\n", "\r\n", ""] {
            assert_eq!(parse_status(malformed.as_bytes()), Err(IoFail::Malformed));
        }
    }

    #[test]
    fn response_codes_need_brackets_and_no_spaces() {
        assert_eq!(
            split_response_code("[SYS/PERM] not allowed"),
            (Some("SYS/PERM".into()), "not allowed")
        );
        assert_eq!(
            split_response_code("[in-use] lock"),
            (Some("IN-USE".into()), "lock")
        );
        assert_eq!(
            split_response_code("[not a code] x"),
            (None, "[not a code] x")
        );
        assert_eq!(split_response_code("no code"), (None, "no code"));
        assert_eq!(
            split_response_code("[unterminated"),
            (None, "[unterminated")
        );
        assert_eq!(split_response_code("[]"), (None, "[]"));
    }

    #[test]
    fn locked_texts_are_recognized_case_insensitively() {
        for text in [
            "Mailbox is locked",
            "IN-USE",
            "in use by another session",
            "Server busy",
        ] {
            assert!(looks_locked(text), "{text}");
        }
        assert!(!looks_locked("no such message"));
    }

    #[test]
    fn sanitize_masks_the_password_and_its_encodings() {
        let user = "zhang";
        let password = "hunter2";
        let text = format!(
            "-ERR bad {} {} {} {}",
            password,
            STANDARD.encode(password),
            STANDARD.encode(format!("\0{user}\0{password}")),
            STANDARD.encode(user)
        );
        let masked = sanitize(&text, user, password);
        assert!(!masked.contains(password), "{masked}");
        assert!(!masked.contains(&STANDARD.encode(password)), "{masked}");
        assert!(!masked.contains(&STANDARD.encode(user)), "{masked}");
        assert!(masked.contains("bad"), "{masked}");
    }

    #[test]
    fn sanitize_flattens_controls_and_truncates() {
        let masked = sanitize(&format!("-ERR {}\n\tx", "y".repeat(500)), "u", "p");
        assert_eq!(masked.chars().count(), MAX_TEXT_CHARS);
        assert!(!masked.contains('\n'));
        let spaced = sanitize("a   b", "u", "p");
        assert_eq!(spaced, "a b");
    }

    #[test]
    fn sanitize_tolerates_empty_parts() {
        assert_eq!(sanitize("plain", "", ""), "plain");
        assert_eq!(sanitize("plain", "user", ""), "plain");
    }
}
