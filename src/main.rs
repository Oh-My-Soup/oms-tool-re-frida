//! `oms-tool-re-frida` — Standalone confined Protobuf stdio RPC server binary.
//!
//! Performs zero filesystem I/O prior to tool invocation so zero-capability confined RPC
//! handshakes succeed immediately.

#![forbid(unsafe_code)]

use std::{
    env,
    io::{self, Write as _},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_re_frida::{FridaExecutionMode, FridaToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    python_executable: Option<PathBuf>,
    timeout_secs: Option<u64>,
    max_read_bytes: Option<usize>,
    max_scan_bytes: Option<usize>,
    max_frame_bytes: Option<usize>,
    execution_mode: FridaExecutionMode,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut python_executable: Option<PathBuf> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut max_read_bytes: Option<usize> = None;
    let mut max_scan_bytes: Option<usize> = None;
    let mut max_frame_bytes: Option<usize> = None;
    let mut confined = false;
    let mut unconfined = false;

    while let Some(arg) = iter.next() {
        if arg == "--handshake" {
            // Accepted for confined startup probe compatibility.
        } else if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--python" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --python".to_owned())?;
            python_executable = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--python=") {
            python_executable = Some(PathBuf::from(val));
        } else if arg == "--timeout-secs" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --timeout-secs".to_owned())?;
            timeout_secs = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-secs `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-secs=") {
            timeout_secs = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-secs `{val}`: {error}"))?,
            );
        } else if arg == "--max-read-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-read-bytes".to_owned())?;
            max_read_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-read-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-read-bytes=") {
            max_read_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-read-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--max-scan-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-scan-bytes".to_owned())?;
            max_scan_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-scan-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-scan-bytes=") {
            max_scan_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-scan-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--max-frame-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-frame-bytes".to_owned())?;
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--confined" {
            confined = true;
        } else if arg == "--unconfined" || arg == "--privileged-service" {
            unconfined = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    if confined && unconfined {
        return Err(
            "--confined cannot be combined with --unconfined or --privileged-service".to_owned(),
        );
    }

    let workspace_dir = workspace_dir
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from("/workspace")));

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        python_executable,
        timeout_secs,
        max_read_bytes,
        max_scan_bytes,
        max_frame_bytes,
        execution_mode: if unconfined {
            FridaExecutionMode::CleanEnvProcess
        } else {
            FridaExecutionMode::OsConfined
        },
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            drop(writeln!(io::stderr(), "oms-tool-re-frida: {msg}"));
            return ExitCode::from(2);
        }
    };

    let mut config =
        FridaToolConfig::new(opts.workspace_dir).with_execution_mode(opts.execution_mode);
    if let Some(python) = opts.python_executable {
        config = config.with_python_executable(python);
    }
    if let Some(secs) = opts.timeout_secs {
        config = config.with_request_timeout(Duration::from_secs(secs.max(1)));
    }
    if let Some(max_read) = opts.max_read_bytes {
        config = config.with_max_read_bytes(max_read);
    }
    if let Some(max_scan) = opts.max_scan_bytes {
        config = config.with_max_scan_bytes(max_scan);
    }
    if let Some(max_frame) = opts.max_frame_bytes {
        config = config.with_max_worker_frame_bytes(max_frame);
    }

    run_stdio_server(
        "oms-tool-re-frida",
        serve_tool_stdio(config, opts.connection_epoch),
    )
}
