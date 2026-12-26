//! Structured text rendering, redacted hex dump formatting (`CS-55`), terminal control-sequence
//! sanitization, and bounded inline output truncation (`CS-37`).

use std::fmt::Write as _;

use oms_sdk::sanitize_terminal_text;
use serde_json::Value;

use crate::{
    redaction::RedactedMemoryRead,
    types::{
        FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo, FridaHookInfo, FridaMessagesDrain,
        FridaModuleInfo, FridaProcessInfo, FridaRangeInfo, FridaRuntimeSnapshot, FridaScanMatch,
        FridaThreadInfo,
    },
};

/// Sanitize terminal escape/bidi characters and cap inline output to `max_bytes` on a UTF-8
/// character boundary (`CS-37`, `CS-55`).
pub(super) fn finalize_inline_output(raw: &str, max_bytes: usize) -> (String, bool) {
    let clean = sanitize_terminal_text(raw);
    if clean.len() <= max_bytes {
        return (clean, false);
    }
    let suffix = format!(
        "\n... [truncated output to {max_bytes} bytes; {} total bytes]",
        clean.len()
    );
    let budget = max_bytes.saturating_sub(suffix.len());
    let mut end = 0usize;
    for (byte_idx, ch) in clean.char_indices() {
        let next = byte_idx.saturating_add(ch.len_utf8());
        if next > budget {
            break;
        }
        end = next;
    }
    let mut truncated = String::with_capacity(end.saturating_add(suffix.len()));
    if let Some(prefix) = clean.get(..end) {
        truncated.push_str(prefix);
    }
    truncated.push_str(&suffix);
    (truncated, true)
}

pub(super) fn format_devices(devices: &[FridaDeviceInfo]) -> String {
    if devices.is_empty() {
        return "No frida devices.".to_owned();
    }
    devices
        .iter()
        .map(|device| format!("{}  {}  [{}]", device.id, device.name, device.kind))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_processes(processes: &[FridaProcessInfo], total: usize) -> String {
    if processes.is_empty() {
        return "No matching processes.".to_owned();
    }
    let mut out = if processes.len() < total {
        format!("{} of {total} processes\n", processes.len())
    } else {
        format!("{total} processes\n")
    };
    for (idx, proc_info) in processes.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _written = write!(out, "{:>7}  {}", proc_info.pid, proc_info.name);
    }
    out
}

pub(super) fn format_applications(apps: &[FridaApplicationInfo]) -> String {
    if apps.is_empty() {
        return "No applications reported by this device.".to_owned();
    }
    apps.iter()
        .map(|app| match app.pid {
            Some(pid) => format!("{}  {}  pid {pid}", app.identifier, app.name),
            None => format!("{}  {}", app.identifier, app.name),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_snapshot(snapshot: &FridaRuntimeSnapshot) -> String {
    let mut lines = vec![
        format!("frida {}", snapshot.frida_version),
        format!("python {}", snapshot.python),
    ];
    if snapshot.sessions.is_empty() {
        lines.push("No live sessions.".to_owned());
    } else {
        lines.push("Sessions:".to_owned());
        for session in &snapshot.sessions {
            let state = if let Some(reason) = &session.detached {
                format!("detached: {reason}")
            } else if session.pending_resume {
                "suspended (needs resume)".to_owned()
            } else {
                "live".to_owned()
            };
            let name_suffix = session
                .name
                .as_deref()
                .map_or_else(String::new, |name| format!(" {name}"));
            lines.push(format!(
                "  {}  pid {}{}  [{state}]  scripts: {}",
                session.id,
                session.pid,
                name_suffix,
                session.scripts.len()
            ));
        }
    }
    if !snapshot.scripts.is_empty() {
        lines.push("Scripts:".to_owned());
        for script in &snapshot.scripts {
            lines.push(format!(
                "  {}  {}  ({})",
                script.id, script.name, script.session
            ));
        }
    }
    if !snapshot.hooks.is_empty() {
        lines.push("Hooks:".to_owned());
        for hook in &snapshot.hooks {
            lines.push(format!(
                "  {}  {}  {}  ({})",
                hook.id, hook.spec, hook.address, hook.session
            ));
        }
    }
    lines.push(format!("Buffered messages: {}", snapshot.pending_messages));
    lines.join("\n")
}

pub(super) fn format_modules(modules: &[FridaModuleInfo]) -> String {
    if modules.is_empty() {
        return "No matching modules.".to_owned();
    }
    modules
        .iter()
        .map(|module| {
            format!(
                "{}  {:>9}  {}\n    {}",
                module.base, module.size, module.name, module.path
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_exports(module: &str, rows: &[FridaExportInfo]) -> String {
    if rows.is_empty() {
        return format!("No matching entries in {module}.");
    }
    let noun = if rows.len() == 1 { "entry" } else { "entries" };
    let mut lines = Vec::with_capacity(rows.len().saturating_add(1));
    lines.push(format!("{} {noun} in {module}", rows.len()));
    for row in rows {
        lines.push(format!("{}  {:<8}  {}", row.address, row.kind, row.name));
    }
    lines.join("\n")
}

pub(super) fn format_ranges(ranges: &[FridaRangeInfo]) -> String {
    if ranges.is_empty() {
        return "No matching ranges.".to_owned();
    }
    ranges
        .iter()
        .map(|range| match &range.path {
            Some(path) => format!(
                "{}  {:>10}  {}  {path}",
                range.base, range.size, range.protection
            ),
            None => format!("{}  {:>10}  {}", range.base, range.size, range.protection),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_threads(threads: &[FridaThreadInfo]) -> String {
    if threads.is_empty() {
        return "No threads.".to_owned();
    }
    threads
        .iter()
        .map(|thread| format!("thread {}  {}", thread.id, thread.state))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_hooks(hooks: &[FridaHookInfo]) -> String {
    if hooks.is_empty() {
        return "No hooks installed in this session.".to_owned();
    }
    hooks
        .iter()
        .map(|hook| format!("{}  {}  {}", hook.id, hook.spec, hook.address))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_scan_matches(matches: &[FridaScanMatch]) -> String {
    if matches.is_empty() {
        return "No matches.".to_owned();
    }
    let mut lines = Vec::with_capacity(matches.len().saturating_add(1));
    lines.push(format!("{} match(es)", matches.len()));
    for item in matches {
        lines.push(format!("{}  {} bytes", item.address, item.size));
    }
    lines.join("\n")
}

pub(super) fn format_messages(drained: &FridaMessagesDrain) -> String {
    if drained.messages.is_empty() {
        return if drained.dropped > 0 {
            format!(
                "No buffered messages ({} dropped by the buffer cap).",
                drained.dropped
            )
        } else {
            "No buffered messages.".to_owned()
        };
    }
    let dropped_note = if drained.dropped > 0 {
        format!(", {} dropped", drained.dropped)
    } else {
        String::new()
    };
    let mut lines = Vec::with_capacity(drained.messages.len().saturating_add(1));
    lines.push(format!(
        "{} of {} message(s){dropped_note}, cursor {}",
        drained.returned, drained.matched, drained.cursor
    ));
    for msg in &drained.messages {
        let script_note = msg
            .script
            .as_deref()
            .map_or_else(String::new, |script| format!(" {script}"));
        let payload_text = stringify_json(&msg.payload);
        let data_note = msg
            .data
            .as_deref()
            .map_or_else(String::new, |data| format!("\n    data(base64): {data}"));
        lines.push(format!(
            "[seq {} ts {}] {}{script_note}  {payload_text}{data_note}",
            msg.seq,
            msg.timestamp,
            msg.kind.as_str()
        ));
    }
    lines.join("\n")
}

/// Format a [`RedactedMemoryRead`] as an offset/hex/ASCII dump with masked redacted spans.
pub(super) fn format_redacted_hex_dump(read: &RedactedMemoryRead) -> String {
    let mut header = format!("{}  {} bytes", read.address, read.size);
    if read.redacted_bytes > 0 {
        let _written = write!(
            header,
            "  [redacted {} byte(s) across {} span(s)]",
            read.redacted_bytes, read.redacted_spans
        );
    }
    let mut lines = vec![header];
    for (row_idx, chunk) in read.bytes.chunks(16).enumerate() {
        let offset = row_idx.saturating_mul(16);
        let mut hex_col = String::with_capacity(47);
        let mut ascii_col = String::with_capacity(16);
        for (col_idx, cell) in chunk.iter().enumerate() {
            if col_idx > 0 {
                hex_col.push(' ');
            }
            if let Some(byte) = cell {
                let _written = write!(hex_col, "{byte:02x}");
                if (0x20..=0x7e).contains(byte) {
                    ascii_col.push(char::from(*byte));
                } else {
                    ascii_col.push('.');
                }
            } else {
                hex_col.push_str("XX");
                ascii_col.push('*');
            }
        }
        lines.push(format!("  +{offset:04x}  {hex_col:<47}  {ascii_col}"));
    }
    lines.join("\n")
}

pub(super) fn stringify_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::String(text) => text.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}
