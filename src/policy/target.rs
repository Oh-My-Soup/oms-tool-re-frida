//! Stable target process allowlist and target-bound attach/kill capability verification
//! (`CS-34`).
//!
//! Synthetic `frida-exec` alone is NEVER sufficient to attach to or kill arbitrary OS processes.
//! Every `attach` must match an explicit operator-configured [`FridaAttachTargetRule`] pinned to
//! stable non-PID process attributes (`executable_path`, `process_name`, optional `uid` /
//! `start_time`, and canonical `device`), AND the caller's `granted_capabilities` (plus optional
//! [`AuthorizationBinding`]) must explicitly authorize the derived `frida-attach:<rule_id>`
//! handle before `device.attach` is ever invoked. Similarly, `kill` requires explicit
//! `frida-kill:<target_id>` authorization (and `allow_kill: true` for attached targets).

use oms_contracts::{AuthorizationBinding, CapabilitySpec, ResourceHandleId, ToolInvocation};
use serde::{Deserialize, Serialize};

use crate::{
    error::FridaError,
    policy::canonical_remote_tcp_origin,
    types::{
        FRIDA_ATTACH_HANDLE_PREFIX, FRIDA_KILL_HANDLE_PREFIX, FRIDA_TOOL_ID, FridaProcessIdentity,
        MAX_IDENTIFIER_BYTES,
    },
};

/// Maximum length of a [`FridaAttachTargetRule::id`] so prefixed handles fit within
/// `oms_contracts::MAX_BOUNDED_ID_LEN` (`256`).
const MAX_TARGET_RULE_ID_BYTES: usize = 128;

/// Normalize a Frida device selector to a canonical comparison key:
/// - `None`, empty, or `"local"` (case-insensitive) -> `"local"`
/// - `"usb"` (case-insensitive) -> `"usb"`
/// - Explicit remote TCP endpoints -> canonical `"tcp://<host>:<port>"`
/// - Any other non-empty selector -> lowercased trimmed value
pub fn normalize_device_key(device: Option<&str>) -> String {
    let Some(trimmed) = device.map(str::trim).filter(|val| !val.is_empty()) else {
        return "local".to_owned();
    };
    if trimmed.eq_ignore_ascii_case("local") {
        return "local".to_owned();
    }
    if trimmed.eq_ignore_ascii_case("usb") {
        return "usb".to_owned();
    }
    if let Some(origin) = canonical_remote_tcp_origin(trimmed) {
        return origin;
    }
    trimmed.to_ascii_lowercase()
}

/// Construct the target-bound attach capability handle (`frida-attach:<target_id>`).
pub fn frida_attach_handle(target_id: &str) -> Result<ResourceHandleId, FridaError> {
    validate_target_id_text(target_id)?;
    ResourceHandleId::new(format!("{FRIDA_ATTACH_HANDLE_PREFIX}{target_id}")).map_err(|error| {
        FridaError::CapabilityDenied(format!(
            "invalid attach target handle `{target_id}`: {error}"
        ))
    })
}

/// Construct the target-bound kill capability handle (`frida-kill:<target_id>`).
pub fn frida_kill_handle(target_id: &str) -> Result<ResourceHandleId, FridaError> {
    validate_target_id_text(target_id)?;
    ResourceHandleId::new(format!("{FRIDA_KILL_HANDLE_PREFIX}{target_id}")).map_err(|error| {
        FridaError::CapabilityDenied(format!("invalid kill target handle `{target_id}`: {error}"))
    })
}

/// Derive a deterministic, bounded target identifier for a spawned process
/// (`spawn:<device>:<sanitized_program_key>`).
pub fn frida_spawn_target_id(device: Option<&str>, program_key: &str) -> String {
    let dev = sanitize_handle_segment(&normalize_device_key(device));
    let prog = sanitize_handle_segment(program_key);
    let raw = format!("spawn:{dev}:{prog}");
    if raw.len() <= MAX_TARGET_RULE_ID_BYTES {
        raw
    } else {
        let mut end = 0usize;
        for (byte_idx, ch) in raw.char_indices() {
            let next = byte_idx.saturating_add(ch.len_utf8());
            if next > MAX_TARGET_RULE_ID_BYTES {
                break;
            }
            end = next;
        }
        raw.get(..end).unwrap_or("spawn:target").to_owned()
    }
}

/// One fail-closed allowlist entry authorizing `attach` (and optionally `kill`) against a
/// specific stable process identity on a specific Frida device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaAttachTargetRule {
    /// Stable rule identifier used in `frida-attach:<id>` and `frida-kill:<id>`.
    pub id: String,
    /// Canonical Frida device key (`"local"`, `"usb"`, `"tcp://host:port"`, etc.).
    pub device: String,
    /// Optional exact process name constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// Optional exact canonical executable path constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    /// Optional exact OS user ID constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Optional exact process start-time pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    /// Whether `kill` is permitted against sessions attached via this rule (default `false`).
    #[serde(default)]
    pub allow_kill: bool,
}

impl FridaAttachTargetRule {
    /// Construct a new attach rule anchored to `"local"` with `allow_kill = false`.
    ///
    /// Callers MUST pin at least one stable non-PID attribute (`with_process_name` and/or
    /// `with_executable_path`) before this rule can pass [`Self::validate`].
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            device: "local".to_owned(),
            process_name: None,
            executable_path: None,
            uid: None,
            start_time: None,
            allow_kill: false,
        }
    }

    /// Pin the canonical Frida device for this rule (`"local"`, `"usb"`, `"tcp://host:port"`, ...).
    pub fn with_device(mut self, device: impl AsRef<str>) -> Self {
        self.device = normalize_device_key(Some(device.as_ref()));
        self
    }

    /// Require an exact process name match before attaching.
    pub fn with_process_name(mut self, name: impl Into<String>) -> Self {
        self.process_name = Some(name.into());
        self
    }

    /// Require an exact canonical executable path match before attaching.
    pub fn with_executable_path(mut self, path: impl Into<String>) -> Self {
        self.executable_path = Some(path.into());
        self
    }

    /// Require an exact OS user ID match before attaching.
    pub fn with_uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    /// Require an exact process start-time pin before attaching.
    pub fn with_start_time(mut self, start_time: impl Into<String>) -> Self {
        self.start_time = Some(start_time.into());
        self
    }

    /// Explicitly authorize or forbid `kill` on sessions attached via this rule (default `false`).
    pub fn with_allow_kill(mut self, allow: bool) -> Self {
        self.allow_kill = allow;
        self
    }

    /// Validate that this rule carries a valid identifier and at least one stable non-PID anchor.
    pub fn validate(&self) -> Result<(), FridaError> {
        validate_target_id_text(&self.id)?;
        if self.device.trim().is_empty() {
            return Err(FridaError::CapabilityDenied(format!(
                "attach rule `{}` must specify a non-empty device",
                self.id
            )));
        }
        let has_name = self
            .process_name
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let has_exe = self
            .executable_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        if !has_name && !has_exe {
            return Err(FridaError::CapabilityDenied(format!(
                "attach rule `{}` must pin process_name and/or executable_path (wildcard rules are forbidden)",
                self.id
            )));
        }
        for (field, value) in [
            ("process_name", self.process_name.as_deref()),
            ("executable_path", self.executable_path.as_deref()),
            ("start_time", self.start_time.as_deref()),
        ] {
            if let Some(text) = value {
                if text.trim().is_empty()
                    || text.len() > MAX_IDENTIFIER_BYTES
                    || text.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
                {
                    return Err(FridaError::CapabilityDenied(format!(
                        "attach rule `{}` has invalid `{field}` constraint",
                        self.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Return the required `frida-attach:<id>` capability handle for this rule.
    pub fn attach_handle(&self) -> Result<ResourceHandleId, FridaError> {
        frida_attach_handle(&self.id)
    }

    /// Return the required `frida-kill:<id>` capability handle for this rule.
    pub fn kill_handle(&self) -> Result<ResourceHandleId, FridaError> {
        frida_kill_handle(&self.id)
    }

    /// Returns `true` iff `identity` on `device` satisfies every pinned constraint on this rule.
    pub fn matches_identity(&self, device: Option<&str>, identity: &FridaProcessIdentity) -> bool {
        if self.validate().is_err() {
            return false;
        }
        if normalize_device_key(device) != normalize_device_key(Some(&self.device)) {
            return false;
        }
        if let Some(ref expected_name) = self.process_name {
            if identity.name != *expected_name {
                return false;
            }
        }
        if let Some(ref expected_exe) = self.executable_path {
            if identity.executable_path.as_deref() != Some(expected_exe.as_str()) {
                return false;
            }
        }
        if let Some(expected_uid) = self.uid {
            if identity.uid != Some(expected_uid) {
                return false;
            }
        }
        if let Some(ref expected_start) = self.start_time {
            if identity.start_time.as_deref() != Some(expected_start.as_str()) {
                return false;
            }
        }
        true
    }
}

/// Operator-configured attach target allowlist (empty / fail-closed by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaAttachAllowlist {
    rules: Vec<FridaAttachTargetRule>,
}

impl FridaAttachAllowlist {
    /// Construct an empty fail-closed allowlist (all `attach` requests are denied).
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a target rule to this allowlist.
    pub fn add_rule(&mut self, rule: FridaAttachTargetRule) {
        self.rules.push(rule);
    }

    /// Builder-style variant of [`Self::add_rule`].
    pub fn with_rule(mut self, rule: FridaAttachTargetRule) -> Self {
        self.add_rule(rule);
        self
    }

    /// Returns `true` when no attach target rules are configured.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Borrow all configured attach target rules.
    pub fn rules(&self) -> &[FridaAttachTargetRule] {
        &self.rules
    }

    /// Look up a configured rule by its exact `id`.
    pub fn find_by_id(&self, target_id: &str) -> Option<&FridaAttachTargetRule> {
        self.rules.iter().find(|rule| rule.id == target_id)
    }

    /// Return validated rules compatible with an incoming `attach` request's static fields
    /// (`device`, optional `target_id`, optional `name`).
    pub fn matching_rules_for_request(
        &self,
        device: Option<&str>,
        target_id: Option<&str>,
        name: Option<&str>,
    ) -> Vec<&FridaAttachTargetRule> {
        let wanted_device = normalize_device_key(device);
        let wanted_id = target_id.map(str::trim).filter(|val| !val.is_empty());
        let wanted_name = name.map(str::trim).filter(|val| !val.is_empty());

        self.rules
            .iter()
            .filter(|rule| {
                if rule.validate().is_err() {
                    return false;
                }
                if normalize_device_key(Some(&rule.device)) != wanted_device {
                    return false;
                }
                if let Some(id) = wanted_id {
                    if rule.id != id {
                        return false;
                    }
                }
                if let Some(req_name) = wanted_name {
                    if let Some(ref rule_name) = rule.process_name {
                        if rule_name != req_name {
                            return false;
                        }
                    }
                }
                true
            })
            .collect()
    }

    /// Authorize a resolved live process `identity` BEFORE calling `device.attach`.
    ///
    /// Fails closed unless:
    /// 1. At least one valid rule in `self` matches `(device, target_id, identity)`.
    /// 2. `granted_capabilities` (and `binding`, if present) explicitly grants that rule's
    ///    `frida-attach:<rule.id>` handle.
    pub fn authorize_live_target(
        &self,
        device: Option<&str>,
        target_id: Option<&str>,
        identity: &FridaProcessIdentity,
        granted_capabilities: &[CapabilitySpec],
        binding: Option<&AuthorizationBinding>,
    ) -> Result<&FridaAttachTargetRule, FridaError> {
        if self.rules.is_empty() {
            return Err(FridaError::CapabilityDenied(
                "attach denied: attach_allowlist is empty (no target identities are authorized)"
                    .to_owned(),
            ));
        }

        let wanted_id = target_id.map(str::trim).filter(|val| !val.is_empty());
        let mut matched_any_rule = false;

        for rule in &self.rules {
            if let Some(req_id) = wanted_id {
                if rule.id != req_id {
                    continue;
                }
            }
            if !rule.matches_identity(device, identity) {
                continue;
            }
            matched_any_rule = true;
            let handle = rule.attach_handle()?;
            if verify_target_handle_grant(&handle, granted_capabilities, binding).is_ok() {
                return Ok(rule);
            }
        }

        if matched_any_rule {
            return Err(FridaError::CapabilityDenied(format!(
                "attach denied for process `{}` (pid {}): missing matching target-bound `frida-attach:<id>` capability grant",
                identity.name, identity.pid
            )));
        }

        Err(FridaError::CapabilityDenied(format!(
            "attach denied: target process `{}` (pid {}) on device `{}` does not match any allowlisted target identity",
            identity.name,
            identity.pid,
            normalize_device_key(device)
        )))
    }
}

/// Returns `true` iff `granted_capabilities` includes at least one well-formed
/// `frida-attach:<target_id>` handle inside a `ProcessSpawn` grant.
pub fn has_any_attach_target_grant(granted_capabilities: &[CapabilitySpec]) -> bool {
    has_prefixed_handle(granted_capabilities, FRIDA_ATTACH_HANDLE_PREFIX)
}

/// Returns `true` iff `granted_capabilities` includes at least one well-formed
/// `frida-kill:<target_id>` handle inside a `ProcessSpawn` grant.
pub fn has_any_kill_target_grant(granted_capabilities: &[CapabilitySpec]) -> bool {
    has_prefixed_handle(granted_capabilities, FRIDA_KILL_HANDLE_PREFIX)
}

/// Verify that `granted_capabilities` (and optional `AuthorizationBinding`) explicitly
/// authorizes `required_handle` inside `ProcessSpawn.allowed_program_handles`.
pub fn verify_target_handle_grant(
    required_handle: &ResourceHandleId,
    granted_capabilities: &[CapabilitySpec],
    binding: Option<&AuthorizationBinding>,
) -> Result<(), FridaError> {
    let granted = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|handle| handle == required_handle),
        _ => false,
    });
    if !granted {
        return Err(FridaError::CapabilityDenied(format!(
            "missing required target-bound capability handle `{}`",
            required_handle.as_str()
        )));
    }
    if let Some(bound) = binding {
        if !bound.resolved_resource_ids.contains(required_handle) {
            return Err(FridaError::CapabilityDenied(format!(
                "authorization binding does not include required target handle `{}`",
                required_handle.as_str()
            )));
        }
    }
    Ok(())
}

/// Verify optional [`ToolInvocation::binding`] consistency (`tool_id`, `session_id`, `branch_id`,
/// `logical_call_id`, and optional required target handle).
pub fn verify_invocation_binding(
    invocation: &ToolInvocation,
    required_target_handle: Option<&ResourceHandleId>,
) -> Result<(), FridaError> {
    let Some(ref binding) = invocation.binding else {
        return Ok(());
    };
    if binding.tool_id != FRIDA_TOOL_ID {
        return Err(FridaError::CapabilityDenied(format!(
            "authorization binding tool_id `{}` does not match `{FRIDA_TOOL_ID}`",
            binding.tool_id
        )));
    }
    if binding.session_id != invocation.session_id
        || binding.branch_id != invocation.branch_id
        || binding.logical_call_id != invocation.logical_call_id
    {
        return Err(FridaError::CapabilityDenied(
            "authorization binding invocation identity does not match current call".to_owned(),
        ));
    }
    if let Some(required) = required_target_handle {
        if !binding.resolved_resource_ids.contains(required) {
            return Err(FridaError::CapabilityDenied(format!(
                "authorization binding is not bound to target handle `{}`",
                required.as_str()
            )));
        }
    }
    Ok(())
}

fn has_prefixed_handle(granted_capabilities: &[CapabilitySpec], prefix: &str) -> bool {
    granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles.iter().any(|handle| {
            handle
                .as_str()
                .strip_prefix(prefix)
                .is_some_and(|suffix| validate_target_id_text(suffix).is_ok())
        }),
        _ => false,
    })
}

fn validate_target_id_text(raw: &str) -> Result<(), FridaError> {
    if raw.is_empty() || raw.len() > MAX_TARGET_RULE_ID_BYTES {
        return Err(FridaError::CapabilityDenied(format!(
            "target identifier length {} out of bounds (1..={MAX_TARGET_RULE_ID_BYTES})",
            raw.len()
        )));
    }
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(FridaError::CapabilityDenied(format!(
            "target identifier `{raw}` contains forbidden characters"
        )));
    }
    Ok(())
}

fn sanitize_handle_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(char::from(byte));
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "target".to_owned()
    } else {
        out
    }
}
