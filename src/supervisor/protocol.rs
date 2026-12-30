//! NDJSON worker wire framing, bounded line reading, handshake validation, and bounded event
//! ring buffer (`CS-37`).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::{
    error::FridaError,
    types::{FridaMessageRecord, FridaProcessIdentity, WorkerReadyInfo},
    worker_script::{FRIDA_PINNED_DEPENDENCY, FRIDA_PROTOCOL_VERSION, pinned_frida_version},
};

/// Outbound JSON-RPC request frame sent to the Frida stdio worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerRequestFrame {
    pub id: String,
    pub op: String,
    #[serde(flatten)]
    pub params: serde_json::Map<String, serde_json::Value>,
}

impl WorkerRequestFrame {
    /// Build a new NDJSON request frame from an operation name and JSON object parameters.
    pub fn new(
        id: impl Into<String>,
        op: impl Into<String>,
        params: serde_json::Value,
    ) -> Result<Self, FridaError> {
        let map = match params {
            serde_json::Value::Null => serde_json::Map::new(),
            serde_json::Value::Object(map) => map,
            other => {
                return Err(FridaError::WorkerProtocol(format!(
                    "worker request parameters must be a JSON object, got {other}"
                )));
            }
        };
        Ok(Self {
            id: id.into(),
            op: op.into(),
            params: map,
        })
    }

    /// Encode this frame as a single newline-terminated JSON line.
    pub fn encode_ndjson_line(&self) -> Result<Vec<u8>, FridaError> {
        let mut bytes = serde_json::to_vec(self).map_err(|error| {
            FridaError::WorkerProtocol(format!("failed serializing worker request: {error}"))
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Encode this frame while enforcing `max_bytes` BEFORE allocating an unbounded outbound
    /// buffer (`CS-37`).
    pub fn encode_ndjson_line_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, FridaError> {
        let cap = max_bytes.max(128);
        let mut writer = BoundedByteWriter::new(cap);
        serde_json::to_writer(&mut writer, self).map_err(|error| {
            if writer.overflowed {
                FridaError::LimitExceeded(format!(
                    "outbound worker request frame exceeded {cap} byte cap"
                ))
            } else {
                FridaError::WorkerProtocol(format!("failed serializing worker request: {error}"))
            }
        })?;
        if writer.buf.len().saturating_add(1) > cap {
            return Err(FridaError::LimitExceeded(format!(
                "outbound worker request frame exceeded {cap} byte cap"
            )));
        }
        writer.buf.push(b'\n');
        Ok(writer.buf)
    }
}

struct BoundedByteWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    overflowed: bool,
}

impl BoundedByteWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_bytes.min(4096)),
            max_bytes,
            overflowed: false,
        }
    }
}

impl std::io::Write for BoundedByteWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next_len = self.buf.len().checked_add(buf.len());
        if next_len.is_none_or(|len| len > self.max_bytes) {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame size cap exceeded",
            ));
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Validate worker startup handshake protocol version and exact pinned Frida runtime
/// compatibility declared by [`FRIDA_PINNED_DEPENDENCY`].
pub fn validate_worker_ready_info(ready: &WorkerReadyInfo) -> Result<(), FridaError> {
    if ready.protocol != FRIDA_PROTOCOL_VERSION {
        return Err(FridaError::WorkerProtocol(format!(
            "unsupported Frida worker protocol version {} (expected {FRIDA_PROTOCOL_VERSION})",
            ready.protocol
        )));
    }
    let frida_ver = ready.frida_version.trim();
    if frida_ver.is_empty()
        || frida_ver.len() > 128
        || frida_ver.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(FridaError::WorkerProtocol(
            "worker handshake reported empty or malformed fridaVersion".to_owned(),
        ));
    }
    let expected_version = pinned_frida_version()?;
    if frida_ver != expected_version {
        return Err(FridaError::WorkerProtocol(format!(
            "unsupported Frida runtime version `{frida_ver}` (expected exact pinned dependency `{FRIDA_PINNED_DEPENDENCY}`)"
        )));
    }
    if ready.python.trim().is_empty() || ready.executable.trim().is_empty() {
        return Err(FridaError::WorkerProtocol(
            "worker handshake missing Python version or executable path".to_owned(),
        ));
    }
    Ok(())
}

/// Maximum number of pre-spawn matching PIDs carried on one `spawn_prepared` handshake frame.
pub const MAX_PRE_SPAWN_PIDS: usize = 256;

/// Decoded inbound frame emitted by the Frida stdio worker.
#[derive(Debug, Clone, PartialEq)]
pub enum WorkerInboundFrame {
    /// Response correlated to an in-flight request `id`.
    Response {
        id: String,
        ok: bool,
        result: Option<serde_json::Value>,
        error: Option<String>,
    },
    /// Pre-spawn acknowledgment carrying the spawn correlation token and pre-spawn PID baseline
    /// BEFORE `device.spawn` is invoked.
    SpawnPrepared {
        request_id: String,
        device: String,
        program: String,
        spawn_token: String,
        pre_spawn_pids: Vec<u32>,
        pre_spawn_truncated: bool,
    },
    /// Progress event emitted immediately after host `spawn_commit` and before `device.spawn`.
    SpawnInvoking {
        request_id: String,
        device: String,
        spawn_token: String,
    },
    /// Confirmation that `spawn` aborted cleanly before creating a suspended target process.
    SpawnAborted { request_id: String, phase: String },
    /// Cancellation-safe spawn progress event emitted immediately after `device.spawn` returns.
    SpawnCreated {
        request_id: String,
        device: String,
        pid: u32,
        process_identity: Option<FridaProcessIdentity>,
    },
    /// Cancellation-safe spawn cleanup confirmation emitted after killing a suspended spawn PID.
    SpawnCleaned { request_id: String, pid: u32 },
    /// Asynchronous event pushed by the worker (`message`, `detached`, `output`).
    Event {
        event: String,
        record: Option<FridaMessageRecord>,
    },
    /// Non-JSON or id-less worker diagnostic line safely ignored by the reader loop.
    Noise,
}

/// Parse one NDJSON line emitted by the Frida worker.
pub fn parse_worker_frame(line: &str) -> WorkerInboundFrame {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return WorkerInboundFrame::Noise;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return WorkerInboundFrame::Noise;
    };
    let Some(obj) = value.as_object() else {
        return WorkerInboundFrame::Noise;
    };
    if let Some(event_name) = obj.get("event").and_then(serde_json::Value::as_str) {
        if event_name == "spawn_prepared" {
            let request_id = obj
                .get("requestId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let device = obj
                .get("device")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("local")
                .to_owned();
            let program = obj
                .get("program")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let spawn_token = obj
                .get("spawnToken")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let pre_spawn_pids: Vec<u32> = obj
                .get("preSpawnPids")
                .and_then(serde_json::Value::as_array)
                .map_or_default(|items| {
                    items
                        .iter()
                        .take(MAX_PRE_SPAWN_PIDS)
                        .filter_map(|val| val.as_u64().and_then(|num| u32::try_from(num).ok()))
                        .collect()
                });
            let pre_spawn_truncated = obj
                .get("preSpawnTruncated")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if let (Some(req_id), Some(token)) = (request_id, spawn_token) {
                return WorkerInboundFrame::SpawnPrepared {
                    request_id: req_id,
                    device,
                    program,
                    spawn_token: token,
                    pre_spawn_pids,
                    pre_spawn_truncated,
                };
            }
            return WorkerInboundFrame::Noise;
        }
        if event_name == "spawn_invoking" {
            let request_id = obj
                .get("requestId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let device = obj
                .get("device")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("local")
                .to_owned();
            let spawn_token = obj
                .get("spawnToken")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            if let (Some(req_id), Some(token)) = (request_id, spawn_token) {
                return WorkerInboundFrame::SpawnInvoking {
                    request_id: req_id,
                    device,
                    spawn_token: token,
                };
            }
            return WorkerInboundFrame::Noise;
        }
        if event_name == "spawn_aborted" {
            let request_id = obj
                .get("requestId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let phase = obj
                .get("phase")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("before_spawn")
                .to_owned();
            if let Some(req_id) = request_id {
                return WorkerInboundFrame::SpawnAborted {
                    request_id: req_id,
                    phase,
                };
            }
            return WorkerInboundFrame::Noise;
        }
        if event_name == "spawn_created" {
            let request_id = obj
                .get("requestId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let device = obj
                .get("device")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("local")
                .to_owned();
            let pid = obj
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|val| u32::try_from(val).ok());
            let process_identity = obj
                .get("processIdentity")
                .and_then(|raw| serde_json::from_value::<FridaProcessIdentity>(raw.clone()).ok());
            if let (Some(req_id), Some(spawn_pid)) = (request_id, pid) {
                return WorkerInboundFrame::SpawnCreated {
                    request_id: req_id,
                    device,
                    pid: spawn_pid,
                    process_identity,
                };
            }
            return WorkerInboundFrame::Noise;
        }
        if event_name == "spawn_cleaned" {
            let request_id = obj
                .get("requestId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let pid = obj
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|val| u32::try_from(val).ok());
            if let (Some(req_id), Some(cleaned_pid)) = (request_id, pid) {
                return WorkerInboundFrame::SpawnCleaned {
                    request_id: req_id,
                    pid: cleaned_pid,
                };
            }
            return WorkerInboundFrame::Noise;
        }
        let record = obj
            .get("record")
            .and_then(|raw| serde_json::from_value::<FridaMessageRecord>(raw.clone()).ok());
        return WorkerInboundFrame::Event {
            event: event_name.to_owned(),
            record,
        };
    }
    let Some(id) = obj.get("id").and_then(serde_json::Value::as_str) else {
        return WorkerInboundFrame::Noise;
    };
    let ok = obj
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let result = obj.get("result").cloned();
    let error = obj
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    WorkerInboundFrame::Response {
        id: id.to_owned(),
        ok,
        result,
        error,
    }
}

/// Read a single newline-delimited UTF-8 frame while enforcing `max_bytes` BEFORE unbounded
/// allocation (`CS-37`). Returns `Ok(None)` cleanly on EOF.
pub async fn read_bounded_ndjson_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, FridaError>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|error| {
            FridaError::TransportClosed(format!("failed reading worker stdout: {error}"))
        })?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(newline_pos) = available.iter().position(|byte| *byte == b'\n') {
            let chunk_len = newline_pos;
            let next_len = line.len().checked_add(chunk_len).ok_or_else(|| {
                FridaError::LimitExceeded("worker frame length overflow".to_owned())
            })?;
            if next_len > max_bytes {
                return Err(FridaError::LimitExceeded(format!(
                    "frida worker response frame exceeded {max_bytes} byte cap"
                )));
            }
            if let Some(chunk) = available.get(..chunk_len) {
                line.extend_from_slice(chunk);
            }
            reader.consume(newline_pos.saturating_add(1));
            break;
        }
        let chunk_len = available.len();
        let next_len = line
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| FridaError::LimitExceeded("worker frame length overflow".to_owned()))?;
        if next_len > max_bytes {
            return Err(FridaError::LimitExceeded(format!(
                "frida worker response frame exceeded {max_bytes} byte cap"
            )));
        }
        line.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map(Some).map_err(|error| {
        FridaError::WorkerProtocol(format!("worker emitted non-UTF-8 frame: {error}"))
    })
}

/// Bounded host-side ring buffer tracking asynchronous worker events (`CS-37`).
#[derive(Debug, Clone)]
pub struct BoundedEventRing {
    max_messages: usize,
    max_bytes: usize,
    current_bytes: usize,
    events_seen: u64,
    dropped_events: u64,
    entries: VecDeque<(FridaMessageRecord, usize)>,
}

impl BoundedEventRing {
    /// Construct an empty ring buffer bounded by both entry count and total payload bytes.
    pub fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            max_messages: max_messages.max(1),
            max_bytes: max_bytes.max(1024),
            current_bytes: 0,
            events_seen: 0,
            dropped_events: 0,
            entries: VecDeque::new(),
        }
    }

    /// Record an observed event frame (even if it carried no structured message record).
    pub fn record_seen(&mut self) {
        self.events_seen = self.events_seen.saturating_add(1);
    }

    /// Push a structured message record, evicting the oldest entries to maintain count & byte caps.
    pub fn push(&mut self, record: FridaMessageRecord) {
        self.record_seen();
        let approx_bytes = estimate_record_bytes(&record);
        if approx_bytes > self.max_bytes {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        while self.entries.len() >= self.max_messages
            || self.current_bytes.saturating_add(approx_bytes) > self.max_bytes
        {
            if let Some((_, evicted_bytes)) = self.entries.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(evicted_bytes);
                self.dropped_events = self.dropped_events.saturating_add(1);
            } else {
                break;
            }
        }
        self.current_bytes = self.current_bytes.saturating_add(approx_bytes);
        self.entries.push_back((record, approx_bytes));
    }

    pub const fn events_seen(&self) -> u64 {
        self.events_seen
    }

    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.current_bytes = 0;
    }
}

fn estimate_record_bytes(record: &FridaMessageRecord) -> usize {
    let payload_len = serde_json::to_vec(&record.payload).map_or(64, |bytes| bytes.len());
    let data_len = record.data.as_ref().map_or(0, String::len);
    let script_len = record.script.as_ref().map_or(0, String::len);
    record
        .session
        .len()
        .saturating_add(payload_len)
        .saturating_add(data_len)
        .saturating_add(script_len)
        .saturating_add(64)
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;
    use crate::types::FridaMessageKind;

    #[tokio::test]
    async fn bounded_ndjson_reader_rejects_oversized_frame_before_unbounded_allocation() {
        let oversized = format!("{}\n", "x".repeat(2048));
        let mut reader = BufReader::new(oversized.as_bytes());
        let err = read_bounded_ndjson_line(&mut reader, 1024)
            .await
            .unwrap_err();
        assert!(matches!(err, FridaError::LimitExceeded(_)));
    }

    #[test]
    fn bounded_outbound_encoder_rejects_oversized_request_before_full_allocation() {
        let frame = WorkerRequestFrame::new(
            "req-1",
            "eval",
            serde_json::json!({ "source": "a".repeat(2048) }),
        )
        .unwrap();
        let err = frame.encode_ndjson_line_bounded(512).unwrap_err();
        assert!(matches!(err, FridaError::LimitExceeded(_)));
    }

    #[test]
    fn worker_ready_validation_enforces_exact_pinned_frida_version_and_protocol() {
        let exact = WorkerReadyInfo {
            protocol: FRIDA_PROTOCOL_VERSION,
            frida_version: "17.17.0".to_owned(),
            python: "3.12.0".to_owned(),
            executable: "/usr/bin/python3".to_owned(),
        };
        assert!(validate_worker_ready_info(&exact).is_ok());

        let bad_proto = WorkerReadyInfo {
            protocol: 99,
            frida_version: "17.17.0".to_owned(),
            python: "3.12.0".to_owned(),
            executable: "/usr/bin/python3".to_owned(),
        };
        assert!(matches!(
            validate_worker_ready_info(&bad_proto),
            Err(FridaError::WorkerProtocol(_))
        ));

        for unpinned in [
            "16.5.9",
            "17.0.0",
            "17.16.9",
            "17.17.1",
            "17.18.0",
            "18.0.0",
            "17.17.0-dev",
        ] {
            let candidate = WorkerReadyInfo {
                protocol: FRIDA_PROTOCOL_VERSION,
                frida_version: unpinned.to_owned(),
                python: "3.12.0".to_owned(),
                executable: "/usr/bin/python3".to_owned(),
            };
            assert!(
                matches!(
                    validate_worker_ready_info(&candidate),
                    Err(FridaError::WorkerProtocol(_))
                ),
                "unpinned Frida version `{unpinned}` must fail handshake"
            );
        }
    }

    #[test]
    fn bounded_event_ring_evicts_oldest_entries_when_capped() {
        let mut ring = BoundedEventRing::new(2, 4096);
        for seq in 1..=4_u64 {
            ring.push(FridaMessageRecord {
                seq,
                kind: FridaMessageKind::Send,
                session: "session-1".to_owned(),
                script: None,
                payload: serde_json::json!({"seq": seq}),
                data: None,
                timestamp: 1_700_000_000_000,
            });
        }
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.events_seen(), 4);
        assert_eq!(ring.dropped_events(), 2);
    }

    #[test]
    fn spawn_protocol_frames_parse_and_bound_pre_spawn_pids() {
        let many_pids: Vec<u32> = (1..=300).collect();
        let prepared_json = serde_json::json!({
            "event": "spawn_prepared",
            "requestId": "req-7",
            "device": "127.0.0.1:27042",
            "program": "/remote/app",
            "spawnToken": "oms-spawn-0123456789abcdef0123456789abcdef",
            "preSpawnPids": many_pids,
            "preSpawnTruncated": true,
        })
        .to_string();
        match parse_worker_frame(&prepared_json) {
            WorkerInboundFrame::SpawnPrepared {
                request_id,
                device,
                program,
                spawn_token,
                pre_spawn_pids,
                pre_spawn_truncated,
            } => {
                assert_eq!(request_id, "req-7");
                assert_eq!(device, "127.0.0.1:27042");
                assert_eq!(program, "/remote/app");
                assert!(spawn_token.starts_with("oms-spawn-"));
                assert_eq!(pre_spawn_pids.len(), MAX_PRE_SPAWN_PIDS);
                assert!(pre_spawn_truncated);
            }
            other => panic!("expected SpawnPrepared, got {other:?}"),
        }

        let invoking_json = r#"{"event":"spawn_invoking","requestId":"req-7","device":"127.0.0.1:27042","spawnToken":"oms-spawn-abc"}"#;
        assert!(matches!(
            parse_worker_frame(invoking_json),
            WorkerInboundFrame::SpawnInvoking { .. }
        ));

        let aborted_json =
            r#"{"event":"spawn_aborted","requestId":"req-7","phase":"before_spawn"}"#;
        assert!(matches!(
            parse_worker_frame(aborted_json),
            WorkerInboundFrame::SpawnAborted { ref phase, .. } if phase == "before_spawn"
        ));
    }
}
