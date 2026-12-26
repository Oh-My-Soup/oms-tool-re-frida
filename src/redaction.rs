//! Pre-output memory dump and text secret redaction (`CS-55`).
//!
//! Scans raw target memory bytes, base64 binary message payloads, plain text, and structured
//! JSON values for high-confidence credential/secret patterns as well as caller-registered
//! literal secrets (at least [`MIN_REDACTED_KEY_BYTES`] bytes). Redacted spans in memory dumps
//! are masked in both the hex column (`XX`) and the ASCII column (`*`) as well as in the
//! serialized `details_json` hex string so secret bytes never leave the tool boundary.

use std::ops::Range;

use base64::Engine as _;

use crate::types::{FridaMemoryRead, FridaMessageRecord, HARD_MAX_READ_BYTES};

/// Minimum literal secret length honored for literal redaction (`CS-55`).
pub const MIN_REDACTED_KEY_BYTES: usize = 8;

/// Replacement token inserted into redacted text and JSON strings.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Deterministic memory-dump and text secret redactor (`CS-55`).
#[derive(Debug, Clone, Default)]
pub struct MemoryRedactor {
    literal_secrets: Vec<Vec<u8>>,
}

/// Result of redacting a [`FridaMemoryRead`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedMemoryRead {
    pub address: String,
    pub size: usize,
    /// Hex dump string where every redacted byte pair is replaced with `XX`.
    pub redacted_hex: String,
    /// Per-byte view of the dump (`None` for a redacted byte, `Some(byte)` otherwise).
    pub bytes: Vec<Option<u8>>,
    /// Number of distinct secret spans redacted.
    pub redacted_spans: usize,
    /// Total number of bytes masked across all redacted spans.
    pub redacted_bytes: usize,
}

impl MemoryRedactor {
    /// Create a redactor with built-in secret pattern detectors and no extra literals.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a redactor pre-seeded with caller-supplied literal secrets.
    ///
    /// Literals shorter than [`MIN_REDACTED_KEY_BYTES`] are ignored per `CS-55`.
    pub fn with_literal_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut redactor = Self::new();
        for secret in secrets {
            redactor.register_secret(secret.as_ref());
        }
        redactor
    }

    /// Register an additional literal secret byte sequence (`len >= MIN_REDACTED_KEY_BYTES`).
    pub fn register_secret(&mut self, secret: &[u8]) {
        if secret.len() >= MIN_REDACTED_KEY_BYTES
            && !self
                .literal_secrets
                .iter()
                .any(|existing| existing.as_slice() == secret)
        {
            self.literal_secrets.push(secret.to_vec());
        }
    }

    /// Decode and redact a [`FridaMemoryRead`] across both hex bytes and ASCII characters.
    ///
    /// Caps allocation at [`HARD_MAX_READ_BYTES`] even when an untrusted worker reports an
    /// oversized `size` or malformed/oversized `hex` payload (`CS-37`).
    pub fn redact_memory_read(&self, read: &FridaMemoryRead) -> RedactedMemoryRead {
        let capped_size = read.size.min(HARD_MAX_READ_BYTES);
        let trimmed = read.hex.trim();
        let max_hex_chars = HARD_MAX_READ_BYTES.saturating_mul(2);
        let decoded = if trimmed.len() <= max_hex_chars {
            hex::decode(trimmed).ok()
        } else {
            None
        };
        let Some(mut raw_bytes) = decoded else {
            let masked_len = capped_size;
            let redacted_hex = "XX".repeat(masked_len);
            return RedactedMemoryRead {
                address: read.address.clone(),
                size: masked_len,
                redacted_hex,
                bytes: vec![None; masked_len],
                redacted_spans: usize::from(masked_len > 0),
                redacted_bytes: masked_len,
            };
        };
        if raw_bytes.len() > HARD_MAX_READ_BYTES {
            raw_bytes.truncate(HARD_MAX_READ_BYTES);
        }

        let spans = self.find_secret_spans(&raw_bytes);
        let mut mask = vec![false; raw_bytes.len()];
        for span in &spans {
            for slot in mask.iter_mut().take(span.end).skip(span.start) {
                *slot = true;
            }
        }

        let mut redacted_hex = String::with_capacity(raw_bytes.len().saturating_mul(2));
        let mut bytes = Vec::with_capacity(raw_bytes.len());
        let mut redacted_bytes = 0usize;

        for (raw_byte, is_redacted) in raw_bytes.iter().copied().zip(mask.iter().copied()) {
            if is_redacted {
                redacted_hex.push_str("XX");
                bytes.push(None);
                redacted_bytes = redacted_bytes.saturating_add(1);
            } else {
                const HEX_DIGITS: [char; 16] = [
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                ];
                let high = usize::from(raw_byte >> 4);
                let low = usize::from(raw_byte & 0x0f);
                if let (Some(&hi_ch), Some(&lo_ch)) = (HEX_DIGITS.get(high), HEX_DIGITS.get(low)) {
                    redacted_hex.push(hi_ch);
                    redacted_hex.push(lo_ch);
                }
                bytes.push(Some(raw_byte));
            }
        }

        RedactedMemoryRead {
            address: read.address.clone(),
            size: capped_size,
            redacted_hex,
            bytes,
            redacted_spans: spans.len(),
            redacted_bytes,
        }
    }

    /// Redact secrets inside arbitrary UTF-8 text.
    pub fn redact_text(&self, input: &str) -> String {
        let bytes = input.as_bytes();
        let spans = self.find_secret_spans(bytes);
        if spans.is_empty() {
            return input.to_owned();
        }
        let mut output = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for span in spans {
            if span.start > cursor {
                if let Some(segment) = bytes.get(cursor..span.start) {
                    output.push_str(&String::from_utf8_lossy(segment));
                }
            }
            output.push_str(REDACTED_PLACEHOLDER);
            cursor = span.end.max(cursor);
        }
        if cursor < bytes.len() {
            if let Some(tail) = bytes.get(cursor..) {
                output.push_str(&String::from_utf8_lossy(tail));
            }
        }
        output
    }

    /// Recursively redact secrets in all string leaves of a JSON value, including opaque string
    /// values (and string arrays) nested under sensitive JSON object keys.
    pub fn redact_json_value(&self, value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                value.clone()
            }
            serde_json::Value::String(text) => serde_json::Value::String(self.redact_text(text)),
            serde_json::Value::Array(items) => serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| self.redact_json_value(item))
                    .collect(),
            ),
            serde_json::Value::Object(map) => {
                let mut redacted = serde_json::Map::with_capacity(map.len());
                for (key, val) in map {
                    let next_val = if is_sensitive_json_key(key) {
                        redact_sensitive_json_value(val)
                    } else {
                        self.redact_json_value(val)
                    };
                    redacted.insert(key.clone(), next_val);
                }
                serde_json::Value::Object(redacted)
            }
        }
    }

    /// Redact both JSON payload and optional base64-encoded binary data in a [`FridaMessageRecord`].
    pub fn redact_message_record(&self, record: &FridaMessageRecord) -> FridaMessageRecord {
        let redacted_data = record
            .data
            .as_deref()
            .map(|b64| self.redact_base64_blob(b64));
        FridaMessageRecord {
            seq: record.seq,
            kind: record.kind,
            session: record.session.clone(),
            script: record.script.clone(),
            payload: self.redact_json_value(&record.payload),
            data: redacted_data,
            timestamp: record.timestamp,
        }
    }

    fn redact_base64_blob(&self, encoded: &str) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        let Ok(mut decoded) = engine.decode(encoded.trim()) else {
            return REDACTED_PLACEHOLDER.to_owned();
        };
        let spans = self.find_secret_spans(&decoded);
        if spans.is_empty() {
            return encoded.to_owned();
        }
        for span in spans {
            for slot in decoded.iter_mut().take(span.end).skip(span.start) {
                *slot = b'*';
            }
        }
        engine.encode(decoded)
    }

    /// Locate all merged, non-overlapping secret byte ranges in `data`.
    pub fn find_secret_spans(&self, data: &[u8]) -> Vec<Range<usize>> {
        let mut raw_spans: Vec<Range<usize>> = Vec::new();
        self.collect_literal_spans(data, &mut raw_spans);
        collect_pem_spans(data, &mut raw_spans);
        collect_prefixed_token_spans(data, &mut raw_spans);
        collect_aws_key_spans(data, &mut raw_spans);
        collect_jwt_spans(data, &mut raw_spans);
        collect_auth_header_spans(data, &mut raw_spans);
        collect_kv_secret_spans(data, &mut raw_spans);
        merge_spans(raw_spans)
    }

    fn collect_literal_spans(&self, data: &[u8], out: &mut Vec<Range<usize>>) {
        for literal in &self.literal_secrets {
            collect_subslice_spans(data, literal, out);
            // Also redact UTF-16LE encoding of ASCII literals (common in Windows target memory).
            if literal.is_ascii() {
                let mut utf16le = Vec::with_capacity(literal.len().saturating_mul(2));
                for &byte in literal {
                    utf16le.push(byte);
                    utf16le.push(0);
                }
                collect_subslice_spans(data, &utf16le, out);
            }
        }
    }
}

fn collect_subslice_spans(haystack: &[u8], needle: &[u8], out: &mut Vec<Range<usize>>) {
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

fn collect_pem_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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
        // Extend to the matching END trailer (or to the end of the buffer if truncated).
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

fn collect_prefixed_token_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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

fn collect_aws_key_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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

fn collect_jwt_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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

fn redact_sensitive_json_value(value: &serde_json::Value) -> serde_json::Value {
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

fn is_sensitive_json_key(raw_key: &str) -> bool {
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

fn collect_auth_header_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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

fn collect_kv_secret_spans(data: &[u8], out: &mut Vec<Range<usize>>) {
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
                // Skip optional closing quote on JSON keys (`"password": "..."`).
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

/// Parse an unquoted `Authorization:` value, supporting either `<scheme> <credential>` (such as
/// `Token <secret>`, `ApiKey <secret>`, `Bearer\t<secret>`) or a direct `<credential>` token,
/// without swallowing unrelated space-separated fields that follow on the same line.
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
    if pos == 0 {
        return true;
    }
    if preceded_by_ansi_csi(data, pos) {
        return true;
    }
    data.get(pos.saturating_sub(1))
        .is_none_or(|prev| !is_token_char(*prev))
}

/// Returns `true` iff `data[..pos]` ends with an ANSI CSI sequence (`ESC [ <params> <final>`),
/// preventing colored log/memory buffers such as `\x1b[31msk-...` from bypassing token boundaries.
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

fn merge_spans(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_redaction_masks_bearer_and_api_key_in_hex_and_bytes() {
        let token = b"sk-test-live-0123456789abcdef";
        let payload = b"header Authorization: Bearer sk-test-live-0123456789abcdef\0tail";
        let read = FridaMemoryRead {
            address: "0x1000".to_owned(),
            size: payload.len(),
            hex: hex::encode(payload),
        };
        let redactor = MemoryRedactor::new();
        let redacted = redactor.redact_memory_read(&read);

        assert_eq!(redacted.redacted_spans, 1);
        assert_eq!(redacted.redacted_bytes, token.len());
        assert!(redacted.redacted_hex.contains("XX"));
        assert!(!redacted.redacted_hex.contains(&hex::encode(token)));
    }

    #[test]
    fn text_redaction_scrubs_pem_jwt_github_and_kv_credentials() {
        let redactor = MemoryRedactor::new();
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----";
        assert_eq!(redactor.redact_text(pem), REDACTED_PLACEHOLDER);

        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assert_eq!(
            redactor.redact_text(&format!("jwt={jwt}")),
            format!("jwt={REDACTED_PLACEHOLDER}")
        );

        let gh = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        assert_eq!(redactor.redact_text(gh), REDACTED_PLACEHOLDER);

        assert_eq!(
            redactor.redact_text("password=supersecretpass; user=alice"),
            format!("password={REDACTED_PLACEHOLDER}; user=alice")
        );
    }

    #[test]
    fn literal_redactor_ignores_short_keys_and_masks_utf16le_secrets() {
        let redactor = MemoryRedactor::with_literal_secrets([
            b"short".as_slice(),
            b"SuperSecretToken99".as_slice(),
        ]);
        assert_eq!(
            redactor.redact_text("short value stays"),
            "short value stays"
        );
        assert_eq!(
            redactor.redact_text("leak=SuperSecretToken99!"),
            "leak=[REDACTED]!"
        );

        let mut wide = Vec::new();
        for &byte in b"SuperSecretToken99" {
            wide.push(byte);
            wide.push(0);
        }
        let read = FridaMemoryRead {
            address: "0x2000".to_owned(),
            size: wide.len(),
            hex: hex::encode(&wide),
        };
        let redacted = redactor.redact_memory_read(&read);
        assert_eq!(redacted.redacted_bytes, wide.len());
        assert_eq!(redacted.redacted_hex, "XX".repeat(wide.len()));
    }
}
