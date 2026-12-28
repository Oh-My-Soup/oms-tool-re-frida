//! Pre-output memory dump, JSON, text, and error secret redaction (`CS-55`).
//!
//! Scans raw target memory bytes, base64 binary message payloads, plain text, structured JSON
//! values, and every error crossing the tool boundary for high-confidence credential/secret
//! patterns as well as caller-registered literal secrets (at least [`MIN_REDACTED_KEY_BYTES`]
//! bytes). Redacted spans in memory dumps are masked in both the hex column (`XX`) and the ASCII
//! column (`*`) as well as in the serialized `details_json` hex string so secret bytes never
//! leave the tool boundary.

mod patterns;

use std::ops::Range;

use base64::Engine as _;
use oms_sdk::{SdkError, sanitize_terminal_text};

use self::patterns::{
    collect_auth_header_spans, collect_aws_key_spans, collect_jwt_spans, collect_kv_secret_spans,
    collect_pem_spans, collect_prefixed_token_spans, collect_subslice_spans, is_sensitive_json_key,
    merge_spans, redact_sensitive_json_value,
};
use crate::{
    error::FridaError,
    types::{FridaMemoryRead, FridaMessageRecord, HARD_MAX_READ_BYTES, MAX_ERROR_MESSAGE_BYTES},
};

/// Minimum literal secret length honored for literal redaction (`CS-55`).
pub const MIN_REDACTED_KEY_BYTES: usize = 8;

/// Replacement token inserted into redacted text, errors, and JSON strings.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Deterministic memory-dump, text, JSON, and error secret redactor (`CS-55`).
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

    /// Redact secrets, strip ANSI/bidi control sequences, and bound error text length before
    /// crossing the tool boundary (`CS-37`, `CS-55`).
    pub fn redact_error_message(&self, raw: &str) -> String {
        const SUFFIX: &str = "... [truncated]";
        // Strip ANSI/bidi control sequences BEFORE secret scanning so escape sequences injected
        // mid-token (e.g. `sk-\x1b[0mlive-...`) cannot evade pattern matching and reassemble.
        let sanitized = sanitize_terminal_text(raw);
        let scrubbed = sanitize_terminal_text(&self.redact_text(&sanitized));
        if scrubbed.len() <= MAX_ERROR_MESSAGE_BYTES {
            return scrubbed;
        }
        let budget = MAX_ERROR_MESSAGE_BYTES.saturating_sub(SUFFIX.len());
        let mut end = 0usize;
        for (byte_idx, ch) in scrubbed.char_indices() {
            let next = byte_idx.saturating_add(ch.len_utf8());
            if next > budget {
                break;
            }
            end = next;
        }
        let mut bounded = String::with_capacity(end.saturating_add(SUFFIX.len()));
        if let Some(prefix) = scrubbed.get(..end) {
            bounded.push_str(prefix);
        }
        bounded.push_str(SUFFIX);
        bounded
    }

    /// Redact every error message carried by a [`FridaError`] before propagation (`CS-55`).
    pub fn redact_frida_error(&self, error: FridaError) -> FridaError {
        match error {
            FridaError::CapabilityDenied(msg) => {
                FridaError::CapabilityDenied(self.redact_error_message(&msg))
            }
            FridaError::ForeignOwnerConflict {
                resource,
                owner,
                attempted,
            } => FridaError::ForeignOwnerConflict {
                resource: self.redact_error_message(&resource),
                owner,
                attempted,
            },
            FridaError::WorkspaceViolation(msg) => {
                FridaError::WorkspaceViolation(self.redact_error_message(&msg))
            }
            FridaError::InvalidArgument(msg) => {
                FridaError::InvalidArgument(self.redact_error_message(&msg))
            }
            FridaError::NotFound(msg) => FridaError::NotFound(self.redact_error_message(&msg)),
            FridaError::LimitExceeded(msg) => {
                FridaError::LimitExceeded(self.redact_error_message(&msg))
            }
            FridaError::Cancelled(msg) => FridaError::Cancelled(self.redact_error_message(&msg)),
            FridaError::TimedOut(msg) => FridaError::TimedOut(self.redact_error_message(&msg)),
            FridaError::WorkerNotRunning(msg) => {
                FridaError::WorkerNotRunning(self.redact_error_message(&msg))
            }
            FridaError::WorkerProtocol(msg) => {
                FridaError::WorkerProtocol(self.redact_error_message(&msg))
            }
            FridaError::WorkerOperation(msg) => {
                FridaError::WorkerOperation(self.redact_error_message(&msg))
            }
            FridaError::TransportClosed(msg) => {
                FridaError::TransportClosed(self.redact_error_message(&msg))
            }
            FridaError::Io(msg) => FridaError::Io(self.redact_error_message(&msg)),
            FridaError::Confinement(inner) => {
                FridaError::CapabilityDenied(self.redact_error_message(&inner.to_string()))
            }
            FridaError::WorkspacePath(inner) => {
                FridaError::WorkspaceViolation(self.redact_error_message(&inner.to_string()))
            }
            FridaError::FsSafe(inner) => {
                FridaError::WorkspaceViolation(self.redact_error_message(&inner.to_string()))
            }
        }
    }

    /// Redact every error message carried by an [`SdkError`] crossing the tool boundary (`CS-55`).
    pub fn redact_sdk_error(&self, error: SdkError) -> SdkError {
        match error {
            SdkError::CapabilityDenied(msg) => {
                SdkError::CapabilityDenied(self.redact_error_message(&msg))
            }
            SdkError::StaleEpoch(msg) => SdkError::StaleEpoch(self.redact_error_message(&msg)),
            SdkError::NotFound(msg) => SdkError::NotFound(self.redact_error_message(&msg)),
            SdkError::InvalidArgument(msg) => {
                SdkError::InvalidArgument(self.redact_error_message(&msg))
            }
            SdkError::Cancelled(msg) => SdkError::Cancelled(self.redact_error_message(&msg)),
            SdkError::TimedOut(msg) => SdkError::TimedOut(self.redact_error_message(&msg)),
            SdkError::FenceConflict(msg) => {
                SdkError::FenceConflict(self.redact_error_message(&msg))
            }
            SdkError::MemoryDeleted(msg) => {
                SdkError::MemoryDeleted(self.redact_error_message(&msg))
            }
            SdkError::Internal(msg) => SdkError::Internal(self.redact_error_message(&msg)),
            SdkError::ConnectionLost(wire) => {
                SdkError::connection_lost(self.redact_error_message(&wire.to_string()))
            }
            SdkError::Wire(wire) => {
                SdkError::Internal(self.redact_error_message(&wire.to_string()))
            }
            SdkError::Contract(contract) => {
                SdkError::InvalidArgument(self.redact_error_message(&contract.to_string()))
            }
            SdkError::ProviderRejected {
                status,
                retryable,
                retry_after,
                context_overflow,
                message,
            } => SdkError::ProviderRejected {
                status,
                retryable,
                retry_after,
                context_overflow,
                message: self.redact_error_message(&message),
            },
        }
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

    #[test]
    fn error_redaction_scrubs_secrets_terminal_escapes_and_truncates_oversized_messages() {
        let redactor = MemoryRedactor::with_literal_secrets([b"WorkerLiteralSecret42".as_slice()]);
        let raw = SdkError::Internal(format!(
            "\x1b[31mError: Bearer sk-live-secret0123456789abcdef WorkerLiteralSecret42 {}\x1b[0m",
            "x".repeat(MAX_ERROR_MESSAGE_BYTES + 256)
        ));
        let scrubbed = redactor.redact_sdk_error(raw);
        let text = scrubbed.to_string();
        assert!(!text.contains("sk-live-secret0123456789abcdef"));
        assert!(!text.contains("WorkerLiteralSecret42"));
        assert!(!text.contains('\x1b'));
        assert!(text.contains(REDACTED_PLACEHOLDER));
        assert!(text.contains("[truncated]"));

        // ANSI escape injected mid-token must not evade redaction and reassemble after stripping.
        let split_token = "failed: sk-\x1b[31mlive-secret0123456789abcdef\x1b[0m end";
        let scrubbed_split = redactor.redact_error_message(split_token);
        assert!(!scrubbed_split.contains("sk-live-secret0123456789abcdef"));
        assert!(!scrubbed_split.contains('\x1b'));
        assert!(scrubbed_split.contains(REDACTED_PLACEHOLDER));
    }
}
