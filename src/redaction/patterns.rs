//! High-confidence secret pattern scanners and JSON sensitive-key helpers for
//! [`super::MemoryRedactor`] (`CS-55`).

use std::ops::Range;

use super::{MIN_REDACTED_KEY_BYTES, REDACTED_PLACEHOLDER};

pub(super) fn collect_subslice_spans(haystack: &[u8], needle: &[u8], out: &mut Vec<Range<usize>>) {
    if needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    let mut pos = 0usize;
    while let Some(rem) = haystack.get(pos..) {
        if rem.len() < needle.len() {
            break;
        }
        if rem.starts_with(needle) {
            let end = pos.saturating_add(needle.len());
            out.push(pos..end);
            pos = end;
        } else {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn collect_pem_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const PRIV_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
    const END_PREFIX: &[u8] = b"-----END ";

    let mut pos = 0usize;
    while pos < data.len() {
        let Some(slice) = data.get(pos..) else {
            break;
        };
        if !slice.starts_with(BEGIN) {
            pos = pos.saturating_add(1);
            continue;
        }
        let header_limit = slice.len().min(96);
        let Some(header) = slice.get(..header_limit) else {
            break;
        };
        if find_subslice(header, PRIV_KEY_SUFFIX).is_none() {
            pos = pos.saturating_add(BEGIN.len());
            continue;
        }
        let mut end = data.len();
        if let Some(end_offset) = find_subslice(slice, END_PREFIX) {
            let after_end_prefix = pos
                .saturating_add(end_offset)
                .saturating_add(END_PREFIX.len());
            if let Some(trailer) = data.get(after_end_prefix..) {
                if let Some(trailer_done) = find_subslice(trailer, b"-----") {
                    end = after_end_prefix
                        .saturating_add(trailer_done)
                        .saturating_add(5);
                }
            }
        }
        out.push(pos..end);
        pos = end;
    }
}

pub(super) fn collect_prefixed_token_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const PREFIXES: [(&[u8], usize); 14] = [
        (b"sk-ant-", 16),
        (b"sk-proj-", 16),
        (b"sk-", 16),
        (b"rk_live_", 16),
        (b"pk_live_", 16),
        (b"ghp_", 16),
        (b"gho_", 16),
        (b"ghu_", 16),
        (b"ghs_", 16),
        (b"ghr_", 16),
        (b"github_pat_", 20),
        (b"xoxb-", 16),
        (b"xoxp-", 16),
        (b"AIza", 32),
    ];

    let mut pos = 0usize;
    while pos < data.len() {
        let Some(slice) = data.get(pos..) else {
            break;
        };
        let mut matched_end: Option<usize> = None;
        for (prefix, min_total_len) in PREFIXES {
            if slice.starts_with(prefix) && is_token_boundary(data, pos) {
                let token_len = scan_token_len(slice);
                if token_len >= min_total_len {
                    matched_end = Some(pos.saturating_add(token_len));
                    break;
                }
            }
        }
        if let Some(end) = matched_end {
            out.push(pos..end);
            pos = end;
        } else {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn collect_aws_key_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const AWS_LEN: usize = 20;
    let mut pos = 0usize;
    while pos.saturating_add(AWS_LEN) <= data.len() {
        let Some(candidate) = data.get(pos..pos.saturating_add(AWS_LEN)) else {
            break;
        };
        let valid_prefix = candidate.starts_with(b"AKIA") || candidate.starts_with(b"ASIA");
        if valid_prefix
            && is_token_boundary(data, pos)
            && candidate.get(4..).is_some_and(|rest| {
                rest.iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            })
            && !data
                .get(pos.saturating_add(AWS_LEN))
                .is_some_and(|byte| is_token_char(*byte))
        {
            out.push(pos..pos.saturating_add(AWS_LEN));
            pos = pos.saturating_add(AWS_LEN);
        } else {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn collect_jwt_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const JWT_PREFIX: &[u8] = b"eyJ";
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(slice) = data.get(pos..) else {
            break;
        };
        if !slice.starts_with(JWT_PREFIX) || !is_token_boundary(data, pos) {
            pos = pos.saturating_add(1);
            continue;
        }
        let Some(seg1) = scan_base64url_len(slice) else {
            pos = pos.saturating_add(1);
            continue;
        };
        let dot1 = seg1;
        if slice.get(dot1) != Some(&b'.') {
            pos = pos.saturating_add(1);
            continue;
        }
        let after_dot1 = dot1.saturating_add(1);
        let Some(rest1) = slice.get(after_dot1..) else {
            break;
        };
        if !rest1.starts_with(JWT_PREFIX) {
            pos = pos.saturating_add(1);
            continue;
        }
        let Some(seg2) = scan_base64url_len(rest1) else {
            pos = pos.saturating_add(1);
            continue;
        };
        let dot2 = after_dot1.saturating_add(seg2);
        if slice.get(dot2) != Some(&b'.') {
            pos = pos.saturating_add(1);
            continue;
        }
        let after_dot2 = dot2.saturating_add(1);
        let Some(rest2) = slice.get(after_dot2..) else {
            break;
        };
        let Some(seg3) = scan_base64url_len(rest2) else {
            pos = pos.saturating_add(1);
            continue;
        };
        let total = after_dot2.saturating_add(seg3);
        if seg1 >= 8 && seg2 >= 8 && seg3 >= 8 {
            out.push(pos..pos.saturating_add(total));
            pos = pos.saturating_add(total);
        } else {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn redact_sensitive_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            value.clone()
        }
        serde_json::Value::String(text) => {
            if text.is_empty() {
                serde_json::Value::String(String::new())
            } else {
                serde_json::Value::String(REDACTED_PLACEHOLDER.to_owned())
            }
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_sensitive_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut redacted = serde_json::Map::with_capacity(map.len());
            for (key, val) in map {
                redacted.insert(key.clone(), redact_sensitive_json_value(val));
            }
            serde_json::Value::Object(redacted)
        }
    }
}

pub(super) fn is_sensitive_json_key(raw_key: &str) -> bool {
    const EXACT_KEYS: [&str; 26] = [
        "password",
        "passwords",
        "passwd",
        "passphrase",
        "secret",
        "secrets",
        "token",
        "tokens",
        "api_key",
        "apikey",
        "api_keys",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "bearer_token",
        "private_key",
        "signing_key",
        "encryption_key",
        "client_secret",
        "secret_key",
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
    ];
    const SUFFIXES: [&str; 12] = [
        "_password",
        "_passwd",
        "_passphrase",
        "_secret",
        "_secrets",
        "_token",
        "_tokens",
        "_api_key",
        "_apikey",
        "_private_key",
        "_authorization",
        "_credential",
    ];

    let normalized: String = raw_key
        .trim()
        .chars()
        .map(|ch| {
            if ch == '-' || ch == ' ' {
                '_'
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect();
    if normalized.ends_with("_count")
        || normalized.ends_with("_len")
        || normalized.ends_with("_length")
        || normalized.ends_with("_limit")
        || normalized.ends_with("_bytes")
        || normalized.ends_with("_size")
    {
        return false;
    }
    if EXACT_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    SUFFIXES.iter().any(|suffix| normalized.ends_with(suffix))
        || normalized == "credential"
        || normalized == "credentials"
        || normalized.ends_with("_credentials")
}

pub(super) fn collect_auth_header_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const SCHEMES: [&[u8]; 2] = [b"bearer", b"basic"];
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(slice) = data.get(pos..) else {
            break;
        };
        let mut matched = false;
        for scheme in SCHEMES {
            if starts_with_ascii_ignore_case(slice, scheme) && is_token_boundary(data, pos) {
                let after_scheme = pos.saturating_add(scheme.len());
                if !data
                    .get(after_scheme)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
                {
                    continue;
                }
                let mut val_start = after_scheme.saturating_add(1);
                while data
                    .get(val_start)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
                {
                    val_start = val_start.saturating_add(1);
                }
                if let Some(val_slice) = data.get(val_start..) {
                    let val_len = scan_header_token_len(val_slice);
                    if val_len >= MIN_REDACTED_KEY_BYTES {
                        let end = val_start.saturating_add(val_len);
                        out.push(val_start..end);
                        pos = end;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn collect_kv_secret_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
    const KEYS: [&[u8]; 19] = [
        b"password",
        b"passwd",
        b"passphrase",
        b"api_key",
        b"api-key",
        b"apikey",
        b"access_token",
        b"access-token",
        b"refresh_token",
        b"refresh-token",
        b"client_secret",
        b"client-secret",
        b"private_key",
        b"private-key",
        b"secret_key",
        b"secret-key",
        b"authorization",
        b"token",
        b"secret",
    ];

    let mut pos = 0usize;
    while pos < data.len() {
        let Some(slice) = data.get(pos..) else {
            break;
        };
        let mut matched = false;
        for key in KEYS {
            if starts_with_ascii_ignore_case(slice, key) && is_key_boundary(data, pos) {
                let mut cursor = pos.saturating_add(key.len());
                if data
                    .get(cursor)
                    .is_some_and(|byte| *byte == b'"' || *byte == b'\'')
                {
                    cursor = cursor.saturating_add(1);
                }
                while data
                    .get(cursor)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
                {
                    cursor = cursor.saturating_add(1);
                }
                if !data
                    .get(cursor)
                    .is_some_and(|byte| *byte == b'=' || *byte == b':')
                {
                    continue;
                }
                cursor = cursor.saturating_add(1);
                while data
                    .get(cursor)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
                {
                    cursor = cursor.saturating_add(1);
                }
                let quote = data
                    .get(cursor)
                    .copied()
                    .filter(|byte| *byte == b'"' || *byte == b'\'');
                if quote.is_some() {
                    cursor = cursor.saturating_add(1);
                }
                let mut val_start = cursor;
                let Some(val_slice) = data.get(val_start..) else {
                    break;
                };
                let val_len = match quote {
                    Some(delim) => val_slice
                        .iter()
                        .take_while(|byte| **byte != delim && **byte >= 0x20 && **byte != 0x7f)
                        .count(),
                    None if key == b"authorization" => {
                        let (offset, len) = scan_authorization_unquoted_token(val_slice);
                        val_start = val_start.saturating_add(offset);
                        len
                    }
                    None => scan_kv_unquoted_len(val_slice),
                };
                if val_len >= MIN_REDACTED_KEY_BYTES {
                    let end = val_start.saturating_add(val_len);
                    out.push(val_start..end);
                    pos = end;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            pos = pos.saturating_add(1);
        }
    }
}

pub(super) fn merge_spans(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.retain(|span| span.start < span.end);
    if spans.is_empty() {
        return spans;
    }
    spans.sort_unstable_by_key(|span| (span.start, span.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut() {
            if span.start <= last.end {
                last.end = last.end.max(span.end);
                continue;
            }
        }
        merged.push(span);
    }
    merged
}

fn scan_authorization_unquoted_token(slice: &[u8]) -> (usize, usize) {
    let first_len = scan_header_token_len(slice);
    let first_is_scheme = (2..=16).contains(&first_len)
        && slice
            .get(..first_len)
            .is_some_and(|head| head.iter().all(u8::is_ascii_alphabetic));
    if first_is_scheme
        && slice
            .get(first_len)
            .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        let mut second_start = first_len.saturating_add(1);
        while slice
            .get(second_start)
            .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
        {
            second_start = second_start.saturating_add(1);
        }
        if let Some(rest) = slice.get(second_start..) {
            let second_len = scan_header_token_len(rest);
            if second_len >= MIN_REDACTED_KEY_BYTES {
                return (second_start, second_len);
            }
        }
    }
    (0, first_len)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|win| win == needle)
}

fn starts_with_ascii_ignore_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_token_boundary(data: &[u8], pos: usize) -> bool {
    if pos == 0 || preceded_by_ansi_csi(data, pos) {
        return true;
    }
    data.get(pos.saturating_sub(1))
        .is_none_or(|prev| !is_token_char(*prev))
}

fn preceded_by_ansi_csi(data: &[u8], pos: usize) -> bool {
    let Some(&final_byte) = data.get(pos.saturating_sub(1)) else {
        return false;
    };
    if !(0x40..=0x7e).contains(&final_byte) {
        return false;
    }
    let lookback_start = pos.saturating_sub(32);
    let mut cursor = pos.saturating_sub(2);
    while cursor > lookback_start {
        let Some(&byte) = data.get(cursor) else {
            break;
        };
        if byte == b'[' && data.get(cursor.saturating_sub(1)) == Some(&0x1b) {
            return true;
        }
        if !(0x20..=0x3f).contains(&byte) {
            return false;
        }
        cursor = cursor.saturating_sub(1);
    }
    false
}

fn is_key_boundary(data: &[u8], pos: usize) -> bool {
    if pos == 0 || preceded_by_ansi_csi(data, pos) {
        return true;
    }
    data.get(pos.saturating_sub(1))
        .is_none_or(|prev| !(prev.is_ascii_alphanumeric() || *prev == b'_' || *prev == b'-'))
}

fn scan_token_len(slice: &[u8]) -> usize {
    slice
        .iter()
        .take_while(|byte| is_token_char(**byte))
        .count()
}

fn scan_header_token_len(slice: &[u8]) -> usize {
    slice
        .iter()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(**byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
        })
        .count()
}

fn scan_kv_unquoted_len(slice: &[u8]) -> usize {
    slice
        .iter()
        .take_while(|byte| {
            **byte > 0x20
                && **byte < 0x7f
                && !matches!(**byte, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
        })
        .count()
}

fn scan_base64url_len(slice: &[u8]) -> Option<usize> {
    let len = slice
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(**byte, b'_' | b'-'))
        .count();
    (len > 0).then_some(len)
}
