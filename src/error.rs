//! Typed error surface for `oms-tool-re-frida` (`CS-32`).

use oms_confinement::ConfinementError;
use oms_contracts::SessionId;
use oms_platform_fs_safe::{FsSafeError, WorkspacePathError};
use oms_sdk::SdkError;
use thiserror::Error;

/// Actionable error variants for Frida instrumentation, worker supervision, and policy enforcement.
#[derive(Debug, Error)]
pub enum FridaError {
    /// Required capability grant is missing, empty, or insufficient for the requested action.
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Another OMS session owns the targeted Frida session, script, or hook.
    #[error(
        "foreign session ownership conflict on `{resource}`: owned by {owner}, attempted by {attempted}"
    )]
    ForeignOwnerConflict {
        /// Identifier of the fenced Frida session, script, or hook.
        resource: String,
        /// OMS session that created and owns the resource.
        owner: SessionId,
        /// Calling OMS session that attempted unauthorized access.
        attempted: SessionId,
    },

    /// Path escapes the authorized workspace boundary or violates path containment rules.
    #[error("workspace confinement violation: {0}")]
    WorkspaceViolation(String),

    /// Caller supplied missing, malformed, or conflicting action parameters.
    #[error("invalid frida argument: {0}")]
    InvalidArgument(String),

    /// Requested Frida device, session, script, hook, or workspace file was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Request, frame, buffer, or resource count exceeded configured security limits (`CS-37`).
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    /// Operation was cancelled via cooperative [`oms_sdk::CancelSignal`].
    #[error("cancelled: {0}")]
    Cancelled(String),

    /// Worker boot, RPC call, or shutdown exceeded its deadline (`CS-37`).
    #[error("timed out: {0}")]
    TimedOut(String),

    /// OS confinement rejected or failed to enforce the worker sandbox.
    #[error("worker confinement failed: {0}")]
    Confinement(#[from] ConfinementError),

    /// Underlying workspace path validation error.
    #[error("workspace path error: {0}")]
    WorkspacePath(#[from] WorkspacePathError),

    /// Confined filesystem read error.
    #[error("confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Frida worker is not running or exited unexpectedly.
    #[error("frida worker not running: {0}")]
    WorkerNotRunning(String),

    /// Worker emitted malformed or oversized NDJSON protocol traffic.
    #[error("frida worker protocol violation: {0}")]
    WorkerProtocol(String),

    /// Frida worker reported an operational error while executing a target request.
    #[error("frida worker operation failed: {0}")]
    WorkerOperation(String),

    /// Stdio pipe or injected transport closed while a request was in flight.
    #[error("frida worker transport closed: {0}")]
    TransportClosed(String),

    /// Host I/O error preparing worker runtime files or spawning the worker.
    #[error("frida I/O error: {0}")]
    Io(String),
}

impl From<FridaError> for SdkError {
    fn from(error: FridaError) -> Self {
        match error {
            FridaError::CapabilityDenied(reason) | FridaError::WorkspaceViolation(reason) => {
                Self::CapabilityDenied(reason)
            }
            FridaError::ForeignOwnerConflict { .. } => Self::CapabilityDenied(error.to_string()),
            FridaError::Confinement(inner) => Self::CapabilityDenied(inner.to_string()),
            FridaError::WorkspacePath(inner) => Self::CapabilityDenied(inner.to_string()),
            FridaError::FsSafe(inner) => Self::CapabilityDenied(inner.to_string()),
            FridaError::InvalidArgument(reason) | FridaError::LimitExceeded(reason) => {
                Self::InvalidArgument(reason)
            }
            FridaError::NotFound(reason) => Self::NotFound(reason),
            FridaError::Cancelled(reason) => Self::Cancelled(reason),
            FridaError::TimedOut(reason) => Self::TimedOut(reason),
            FridaError::TransportClosed(reason) => Self::connection_lost(reason),
            FridaError::WorkerNotRunning(reason)
            | FridaError::WorkerProtocol(reason)
            | FridaError::WorkerOperation(reason)
            | FridaError::Io(reason) => Self::Internal(reason),
        }
    }
}
