//! Pre-egress, snapshot, and terminal-safe credential redaction for browser relay payloads
//! (`CS-55`, `CS-56`).
//!
//! Redacts cookies, `Authorization` headers, storage tokens, secret URL parameters, inline
//! `Bearer`/`Basic` tokens (across spaces and tabs), and JSON/punctuated secret fields while
//! stripping ANSI/OSC/bidi terminal control sequences via [`oms_sdk::sanitize_terminal_text`].

use std::collections::BTreeMap;

use oms_sdk::sanitize_terminal_text;
use serde_json::{Map, Value};
use url::{Url, form_urlencoded};

/// Placeholder substituted in place of redacted credentials, cookies, and tokens (`CS-55`).
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
    "authentication-info",
    "proxy-authentication-info",
    "cookie",
    "set-cookie",
    "cookie2",
    "set-cookie2",
    "api-key",
    "apikey",
    "x-api-key",
    "x-apikey",
    "x-goog-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-id",
    "session-id",
    "x-access-key",
    "x-secret-key",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
];

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "secret",
    "token",
    "api-key",
    "apikey",
    "api_key",
    "session",
    "password",
    "passwd",
    "credential",
    "cookie",
    "auth",
    "csrf",
    "xsrf",
    "private-key",
    "private_key",
    "access-key",
    "access_key",
    "refresh",
    "jwt",
    "bearer",
    "id_token",
    "oauth",
];

const SENSITIVE_QUERY_EXACT: &[&str] = &[
    "key",
    "sig",
    "signature",
    "jwt",
    "sid",
    "pwd",
    "pass",
    "auth",
    "oauth",
    "code",
    "sas",
];

/// Returns `true` when `name` matches a sensitive HTTP header carrying credentials or cookies.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADER_NAMES.contains(&lower.as_str())
        || SENSITIVE_KEY_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
}

/// Returns `true` when a cookie or web storage key name may hold session tokens or secrets.
pub fn is_sensitive_storage_key(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|frag| lower.contains(frag))
}

/// Returns `true` when a URL query or fragment parameter name carries credentials or tokens.
pub fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_EXACT.contains(&lower.as_str())
        || SENSITIVE_KEY_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
}

/// Redact userinfo, sensitive query parameters, and sensitive fragment parameters in `raw_url`.
pub fn redact_sensitive_url(raw_url: &str) -> String {
    let sanitized = sanitize_terminal_text(raw_url);
    let Ok(mut parsed) = Url::parse(&sanitized) else {
        return redact_freeform_text(&sanitized);
    };
    let mut changed = false;
    if !parsed.username().is_empty() && parsed.set_username(REDACTED_PLACEHOLDER).is_ok() {
        changed = true;
    }
    if parsed.password().is_some() && parsed.set_password(Some(REDACTED_PLACEHOLDER)).is_ok() {
        changed = true;
    }
    if parsed.query().is_some() {
        let mut any_sensitive = false;
        let pairs: Vec<(String, String, bool)> = parsed
            .query_pairs()
            .map(|(key, val)| {
                let sensitive = is_sensitive_query_param(&key);
                if sensitive {
                    any_sensitive = true;
                }
                (key.into_owned(), val.into_owned(), sensitive)
            })
            .collect();
        if any_sensitive {
            changed = true;
            let mut parts = Vec::with_capacity(pairs.len());
            for (key, val, sensitive) in pairs {
                let enc_key: String = form_urlencoded::byte_serialize(key.as_bytes()).collect();
                let enc_val: String = if sensitive {
                    REDACTED_PLACEHOLDER.to_owned()
                } else {
                    form_urlencoded::byte_serialize(val.as_bytes()).collect()
                };
                parts.push(format!("{enc_key}={enc_val}"));
            }
            parsed.set_query(Some(&parts.join("&")));
        }
    }
    if let Some(fragment) = parsed.fragment().map(str::to_owned) {
        if let Some(redacted) = redact_sensitive_fragment(&fragment) {
            parsed.set_fragment(Some(&redacted));
            changed = true;
        }
    }
    if changed { parsed.into() } else { sanitized }
}

fn redact_sensitive_fragment(fragment: &str) -> Option<String> {
    if let Some((prefix, query_part)) = fragment.split_once('?') {
        let red_prefix = redact_fragment_pairs(prefix);
        let red_query = redact_fragment_pairs(query_part);
        if red_prefix.is_none() && red_query.is_none() {
            return None;
        }
        return Some(format!(
            "{}?{}",
            red_prefix.as_deref().unwrap_or(prefix),
            red_query.as_deref().unwrap_or(query_part)
        ));
    }
    redact_fragment_pairs(fragment)
}

fn redact_fragment_pairs(segment: &str) -> Option<String> {
    if !segment.contains('=') {
        return None;
    }
    let mut changed = false;
    let mut parts = Vec::new();
    for item in segment.split('&') {
        if let Some((raw_key, _)) = item.split_once('=') {
            let decoded_key = form_urlencoded::parse(raw_key.as_bytes())
                .next()
                .map_or_else(|| raw_key.to_owned(), |(key, _)| key.into_owned());
            if is_sensitive_query_param(&decoded_key) {
                changed = true;
                parts.push(format!("{raw_key}={REDACTED_PLACEHOLDER}"));
                continue;
            }
        }
        parts.push(item.to_owned());
    }
    changed.then(|| parts.join("&"))
}

/// Return a copy of `headers` with every sensitive header value replaced by
/// [`REDACTED_PLACEHOLDER`] and all terminal control sequences stripped (`CS-55`).
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(name, val)| {
            let safe_name = sanitize_terminal_text(name);
            let safe_val = if is_sensitive_header_name(&safe_name) {
                REDACTED_PLACEHOLDER.to_owned()
            } else {
                redact_freeform_text(val)
            };
            (safe_name, safe_val)
        })
        .collect()
}

/// Return a copy of web storage (`localStorage` / `sessionStorage`) entries with all sensitive
/// token/auth/session values redacted and terminal control sequences stripped (`CS-55`).
pub fn redact_storage_entries(entries: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(key, val)| {
            let safe_key = sanitize_terminal_text(key);
            let safe_val = if is_sensitive_storage_key(&safe_key) || looks_like_secret_token(val) {
                REDACTED_PLACEHOLDER.to_owned()
            } else {
                redact_freeform_text(val)
            };
            (safe_key, safe_val)
        })
        .collect()
}

/// Return a copy of cookie `(name -> value)` pairs with EVERY cookie value replaced by
/// [`REDACTED_PLACEHOLDER`] so browser session cookies never leak into snapshots or logs (`CS-55`).
pub fn redact_cookies(cookies: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    cookies
        .keys()
        .map(|name| {
            (
                sanitize_terminal_text(name),
                REDACTED_PLACEHOLDER.to_owned(),
            )
        })
        .collect()
}

/// Check whether a raw string value resembles a bearer/JWT/API token.
pub fn looks_like_secret_token(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 12 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ")
        || lower.starts_with("bearer\t")
        || lower.starts_with("basic ")
        || lower.starts_with("basic\t")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("AIza")
    {
        return true;
    }
    // Three-segment base64url JWT pattern (`eyJ...`).
    if trimmed.starts_with("eyJ") {
        let mut segments = trimmed.split('.');
        let first = segments.next();
        let second = segments.next();
        let third = segments.next();
        let fourth = segments.next();
        if let (Some(part1), Some(part2), Some(part3), None) = (first, second, third, fourth) {
            return part1.len() >= 8 && part2.len() >= 8 && part3.len() >= 8;
        }
    }
    false
}

/// Strip terminal escape/bidi sequences and scrub inline `Authorization:`, `Cookie:`,
/// `Set-Cookie:`, `Bearer <tok>` / `Basic <tok>` (including multi-space/tab whitespace),
/// JSON-embedded `"secret_key": "..."` fields, `key=value` secrets, and known token patterns
/// (`CS-55`).
pub fn redact_freeform_text(input: &str) -> String {
    let safe_text = sanitize_terminal_text(input);
    let mut lines = Vec::new();
    for line in safe_text.split('\n') {
        lines.push(redact_single_line(line));
    }
    lines.join("\n")
}

fn redact_single_line(line: &str) -> String {
    // 1. Scrub JSON/quoted `"sensitive_key": "value"` or `'sensitive_key': 'value'` fields first
    //    so inline JSON objects inside ARIA trees, titles, or Teach steps are cleanly redacted.
    let after_json = redact_quoted_kv_fields(line);

    // 2. Scrub bare HTTP header lines (`Authorization: ...`, `Cookie: ...`, `Set-Cookie: ...`).
    if let Some(redacted_header) = redact_bare_header_line(&after_json) {
        return redacted_header;
    }

    // 3. Tokenize preserving whitespace runs and JSON/punctuation delimiters so double-spaces,
    //    tabs (`Bearer  tok`, `Bearer\ttok`), and punctuated tokens (`{"x":"sk-..."}`) never
    //    bypass redaction.
    redact_tokens_preserving_delimiters(&after_json)
}

fn redact_bare_header_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for header_prefix in [
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-auth-token:",
    ] {
        if let Some(pos) = lower.find(header_prefix) {
            let preceded_by_boundary = pos == 0
                || line
                    .get(..pos)
                    .and_then(|head| head.chars().next_back())
                    .is_some_and(char::is_whitespace);
            if preceded_by_boundary {
                let prefix_end = pos.saturating_add(header_prefix.len());
                if let Some(prefix) = line.get(..prefix_end) {
                    return Some(format!("{prefix} {REDACTED_PLACEHOLDER}"));
                }
            }
        }
    }
    None
}

fn redact_quoted_kv_fields(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;

    while let Some(rest) = line.get(cursor..) {
        let Some(first_ch) = rest.chars().next() else {
            break;
        };
        if first_ch == '"' || first_ch == '\'' {
            let quote = first_ch;
            let key_start = cursor.saturating_add(quote.len_utf8());
            if let Some(key_end) = find_closing_quote(line, key_start, quote) {
                let key = line.get(key_start..key_end).unwrap_or_default();
                let after_key = key_end.saturating_add(quote.len_utf8());
                let after_ws = skip_ascii_ws(line, after_key);
                if line
                    .get(after_ws..)
                    .is_some_and(|tail| tail.starts_with(':'))
                    && (is_sensitive_header_name(key) || is_sensitive_storage_key(key))
                {
                    let after_colon = after_ws.saturating_add(1);
                    let val_start = skip_ascii_ws(line, after_colon);
                    if let Some(prefix) = line.get(cursor..val_start) {
                        out.push_str(prefix);
                    }
                    if let Some(val_tail) = line.get(val_start..) {
                        if let Some(val_quote) = val_tail
                            .chars()
                            .next()
                            .filter(|ch| *ch == '"' || *ch == '\'')
                        {
                            let inner_start = val_start.saturating_add(val_quote.len_utf8());
                            if let Some(val_end) = find_closing_quote(line, inner_start, val_quote)
                            {
                                out.push(val_quote);
                                out.push_str(REDACTED_PLACEHOLDER);
                                out.push(val_quote);
                                cursor = val_end.saturating_add(val_quote.len_utf8());
                                continue;
                            }
                        } else {
                            let val_end = find_unquoted_value_end(line, val_start);
                            out.push_str(REDACTED_PLACEHOLDER);
                            cursor = val_end;
                            continue;
                        }
                    }
                }
            }
        }
        out.push(first_ch);
        cursor = cursor.saturating_add(first_ch.len_utf8());
    }

    out
}

fn find_closing_quote(input: &str, start: usize, quote: char) -> Option<usize> {
    let mut escaped = false;
    let slice = input.get(start..)?;
    for (rel_idx, ch) in slice.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(start.saturating_add(rel_idx));
        }
    }
    None
}

fn skip_ascii_ws(input: &str, mut pos: usize) -> usize {
    while let Some(ch) = input.get(pos..).and_then(|tail| tail.chars().next()) {
        if ch == ' ' || ch == '\t' {
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    pos
}

fn find_unquoted_value_end(input: &str, start: usize) -> usize {
    let Some(slice) = input.get(start..) else {
        return input.len();
    };
    for (rel_idx, ch) in slice.char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | '}' | ']' | ')' | ';') {
            return start.saturating_add(rel_idx);
        }
    }
    input.len()
}

fn is_token_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '{' | '}' | '[' | ']' | '"' | '\'' | ',' | ';' | '(' | ')'
    )
}

fn redact_tokens_preserving_delimiters(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;
    let mut redact_next = false;

    while let Some(rest) = line.get(cursor..) {
        let Some(first_ch) = rest.chars().next() else {
            break;
        };
        if first_ch.is_whitespace() {
            // Preserve spaces and tabs without consuming `redact_next` (blocks double-space / tab bypass).
            out.push(first_ch);
            cursor = cursor.saturating_add(first_ch.len_utf8());
            continue;
        }
        if is_token_delimiter(first_ch) {
            out.push(first_ch);
            cursor = cursor.saturating_add(first_ch.len_utf8());
            if matches!(first_ch, '"' | '\'' | '}' | ']' | ',' | ';' | ')') {
                redact_next = false;
            }
            continue;
        }

        let mut word_len: usize = 0;
        for ch in rest.chars() {
            if ch.is_whitespace() || is_token_delimiter(ch) {
                break;
            }
            word_len = word_len.saturating_add(ch.len_utf8());
        }
        let word = rest.get(..word_len).unwrap_or_default();
        cursor = cursor.saturating_add(word_len);

        if redact_next {
            out.push_str(REDACTED_PLACEHOLDER);
            redact_next = false;
            continue;
        }
        if word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic") {
            out.push_str(word);
            redact_next = true;
            continue;
        }
        if word.starts_with("http://") || word.starts_with("https://") {
            out.push_str(&redact_sensitive_url(word));
            continue;
        }
        if looks_like_secret_token(word) {
            out.push_str(REDACTED_PLACEHOLDER);
            continue;
        }
        if let Some((key, _)) = word.split_once('=') {
            if is_sensitive_storage_key(key)
                || is_sensitive_header_name(key)
                || is_sensitive_query_param(key)
            {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED_PLACEHOLDER);
                continue;
            }
        }
        out.push_str(word);
    }

    out
}

/// Recursively redact sensitive keys, cookies, headers, storage tokens, and secret strings inside
/// arbitrary JSON metadata (`CS-55`).
pub fn redact_json_value(value: &Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(text) => {
            if text.starts_with("http://") || text.starts_with("https://") {
                Value::String(redact_sensitive_url(text))
            } else if looks_like_secret_token(text) {
                Value::String(REDACTED_PLACEHOLDER.to_owned())
            } else {
                Value::String(redact_freeform_text(text))
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, val) in map {
                let safe_key = sanitize_terminal_text(key);
                if is_sensitive_header_name(&safe_key) || is_sensitive_storage_key(&safe_key) {
                    out.insert(safe_key, Value::String(REDACTED_PLACEHOLDER.to_owned()));
                } else {
                    out.insert(safe_key, redact_json_value(val));
                }
            }
            Value::Object(out)
        }
    }
}
