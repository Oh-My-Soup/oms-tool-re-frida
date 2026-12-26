//! Workspace path confinement (`WorkspaceBoundary` + `ConfinedRoot`), local/remote spawn target
//! validation, and spawn argument/environment sanitization (`CS-37`, `CS-48`).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::{
    ConfinedRoot, ContainedPath, WorkspaceBoundary, check_path_text, slash_text,
};
use oms_platform_user::canonicalize;

use crate::{
    error::FridaError,
    types::{
        MAX_IDENTIFIER_BYTES, MAX_SPAWN_ARG_BYTES, MAX_SPAWN_ARGS, MAX_SPAWN_ENV_VALUE_BYTES,
        MAX_SPAWN_ENV_VARS,
    },
};

/// Environment variable names blocked from `spawn` user overrides because they inject code into
/// dynamic linkers or script runtimes.
const FORBIDDEN_SPAWN_ENV_KEYS: [&str; 10] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "NODE_OPTIONS",
];

/// Returns `true` iff `device` selects the local host device (`None`, empty, or `"local"`).
pub(crate) fn is_local_device(device: Option<&str>) -> bool {
    device
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .is_none_or(|val| val.eq_ignore_ascii_case("local"))
}

/// Workspace confinement validator built on [`WorkspaceBoundary`] and [`ConfinedRoot`].
#[derive(Debug, Clone)]
pub struct FridaWorkspacePolicy {
    boundary: WorkspaceBoundary,
}

impl FridaWorkspacePolicy {
    /// Construct a workspace policy rooted at `workspace_dir` (must be absolute).
    pub fn new(workspace_dir: &Path) -> Result<Self, FridaError> {
        let boundary = WorkspaceBoundary::new(workspace_dir)?;
        Ok(Self { boundary })
    }

    /// Resolve a workspace-relative or workspace-contained path without following escaping links.
    pub fn resolve_path(&self, raw: &str) -> Result<ContainedPath, FridaError> {
        let checked = check_workspace_text(raw)?;
        self.boundary
            .resolve(Path::new(checked))
            .map_err(FridaError::from)
    }

    /// Convert a path to a [`RelativeResourcePath`] without filesystem I/O (used in
    /// [`oms_sdk::Tool::invocation_capabilities`]).
    pub fn relative_resource_path(&self, raw: &str) -> Result<RelativeResourcePath, FridaError> {
        let checked = check_workspace_text(raw)?;
        let relative = self.boundary.relative_without_io(Path::new(checked))?;
        let text = slash_text(&relative)
            .ok_or_else(|| FridaError::WorkspaceViolation("path is not valid UTF-8".to_owned()))?;
        RelativeResourcePath::parse(text)
            .map_err(|error| FridaError::WorkspaceViolation(error.to_string()))
    }

    /// Read a workspace-confined JavaScript file strictly through [`WorkspaceBoundary`] and
    /// [`ConfinedRoot`] (zero TOCTOU symlink-swap gap, bounded by `max_bytes`).
    pub fn read_confined_script(&self, raw: &str, max_bytes: usize) -> Result<String, FridaError> {
        let contained = self.resolve_path(raw)?;
        let rel_text = slash_text(&contained.relative).ok_or_else(|| {
            FridaError::WorkspaceViolation("script path is not valid UTF-8".to_owned())
        })?;
        if rel_text.is_empty() {
            return Err(FridaError::InvalidArgument(
                "script_file must point to a regular file, not the workspace root".to_owned(),
            ));
        }
        let canon_root = canonicalize(self.boundary.as_path()).map_err(|error| {
            FridaError::WorkspaceViolation(format!(
                "workspace root `{}` is not accessible: {error}",
                self.boundary.as_path().display()
            ))
        })?;
        let root = ConfinedRoot::open(&canon_root)?;
        let bounded = root.read_file_bounded(&rel_text, max_bytes)?;
        if bounded.truncated {
            return Err(FridaError::LimitExceeded(format!(
                "script_file `{raw}` exceeds maximum allowed size of {max_bytes} bytes"
            )));
        }
        let source = String::from_utf8(bounded.bytes).map_err(|error| {
            FridaError::InvalidArgument(format!("script_file `{raw}` is not valid UTF-8: {error}"))
        })?;
        if source.trim().is_empty() {
            return Err(FridaError::InvalidArgument(format!(
                "script_file `{raw}` must not be empty"
            )));
        }
        Ok(source)
    }

    /// Validate a `spawn` `program` argument.
    ///
    /// For local devices (`None` or `"local"`), `program` MUST remain strictly inside the
    /// authorized workspace boundary. For remote/USB devices, `program` must be a safe mobile
    /// bundle identifier (no path traversal, separators, leading `-`, or control characters).
    pub fn validate_spawn_program(
        &self,
        device: Option<&str>,
        raw_program: &str,
    ) -> Result<String, FridaError> {
        let trimmed = raw_program.trim();
        if trimmed.is_empty() {
            return Err(FridaError::InvalidArgument(
                "spawn requires non-empty program".to_owned(),
            ));
        }
        if trimmed.len() > MAX_IDENTIFIER_BYTES {
            return Err(FridaError::LimitExceeded(format!(
                "program length {} exceeds {MAX_IDENTIFIER_BYTES} byte limit",
                trimmed.len()
            )));
        }
        if trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(FridaError::WorkspaceViolation(
                "program contains forbidden NUL or control characters".to_owned(),
            ));
        }

        if is_local_device(device) {
            if trimmed.starts_with('-') {
                return Err(FridaError::InvalidArgument(
                    "local spawn program must not begin with `-`".to_owned(),
                ));
            }
            let contained = self.resolve_path(trimmed)?;
            let canonical =
                canonicalize(&contained.absolute).unwrap_or_else(|_| contained.absolute.clone());
            return Ok(canonical.to_string_lossy().into_owned());
        }

        // Non-local (USB / remote) mobile bundle identifier validation.
        if trimmed.starts_with('-')
            || trimmed.starts_with('.')
            || trimmed.contains("..")
            || !trimmed
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(FridaError::InvalidArgument(format!(
                "remote/usb spawn target `{trimmed}` must be a valid bundle identifier"
            )));
        }
        Ok(trimmed.to_owned())
    }

    /// Validate a `spawn` working directory strictly inside the workspace boundary.
    pub fn validate_spawn_cwd(&self, raw_cwd: &str) -> Result<PathBuf, FridaError> {
        let contained = self.resolve_path(raw_cwd)?;
        if !contained.absolute.is_dir() {
            return Err(FridaError::InvalidArgument(format!(
                "spawn cwd `{raw_cwd}` does not exist or is not a directory"
            )));
        }
        Ok(canonicalize(&contained.absolute).unwrap_or(contained.absolute))
    }

    /// Validate an explicit per-call `python` override strictly inside the workspace boundary.
    pub fn validate_python_override(
        &self,
        allow_override: bool,
        configured_python: Option<&Path>,
        raw_python: &str,
    ) -> Result<PathBuf, FridaError> {
        let checked = check_workspace_text(raw_python)?;
        if !allow_override {
            if let Some(expected) = configured_python {
                if Path::new(checked) == expected {
                    return Ok(expected.to_path_buf());
                }
            }
            return Err(FridaError::CapabilityDenied(
                "per-call `python` interpreter override is disabled by policy".to_owned(),
            ));
        }
        let contained = self.resolve_path(checked)?;
        Ok(canonicalize(&contained.absolute).unwrap_or(contained.absolute))
    }
}

/// Validate `spawn` argv list for bounds and absence of NUL bytes (`CS-37`).
pub fn validate_spawn_args(args: &[String]) -> Result<(), FridaError> {
    if args.len() > MAX_SPAWN_ARGS {
        return Err(FridaError::LimitExceeded(format!(
            "spawn args count {} exceeds limit {MAX_SPAWN_ARGS}",
            args.len()
        )));
    }
    for arg in args {
        if arg.len() > MAX_SPAWN_ARG_BYTES {
            return Err(FridaError::LimitExceeded(format!(
                "spawn argument length {} exceeds {MAX_SPAWN_ARG_BYTES} byte limit",
                arg.len()
            )));
        }
        if arg.bytes().any(|byte| byte == 0) {
            return Err(FridaError::InvalidArgument(
                "spawn argument must not contain NUL bytes".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate `spawn` custom environment variables against injection keys and bounds (`CS-37`).
pub fn validate_spawn_env(env: &BTreeMap<String, String>) -> Result<(), FridaError> {
    if env.len() > MAX_SPAWN_ENV_VARS {
        return Err(FridaError::LimitExceeded(format!(
            "spawn env entry count {} exceeds limit {MAX_SPAWN_ENV_VARS}",
            env.len()
        )));
    }
    for (key, value) in env {
        if key.is_empty()
            || key.len() > MAX_IDENTIFIER_BYTES
            || key.contains('=')
            || key.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(FridaError::InvalidArgument(format!(
                "invalid spawn environment key `{key}`"
            )));
        }
        if FORBIDDEN_SPAWN_ENV_KEYS
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(key))
        {
            return Err(FridaError::CapabilityDenied(format!(
                "spawn environment variable `{key}` is forbidden by confinement policy"
            )));
        }
        if value.len() > MAX_SPAWN_ENV_VALUE_BYTES {
            return Err(FridaError::LimitExceeded(format!(
                "spawn env value for `{key}` exceeds {MAX_SPAWN_ENV_VALUE_BYTES} byte limit"
            )));
        }
        if value.bytes().any(|byte| byte == 0) {
            return Err(FridaError::InvalidArgument(format!(
                "spawn env value for `{key}` must not contain NUL bytes"
            )));
        }
    }
    Ok(())
}

fn check_workspace_text(raw: &str) -> Result<&str, FridaError> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(FridaError::WorkspaceViolation(
            "path contains forbidden NUL or control characters".to_owned(),
        ));
    }
    check_path_text(raw).map_err(FridaError::from)
}
