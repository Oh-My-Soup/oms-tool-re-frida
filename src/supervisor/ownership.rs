//! Stateful session, script, and hook ownership fencing with persistent remote origin binding,
//! monotonic worker generation tracking, and atomic capacity reservations (`CS-34`, `CS-37`).
//!
//! Every Frida session attached or spawned by an OMS session (`oms_contracts::SessionId`) is
//! bound to:
//! - its owning OMS [`SessionId`]
//! - its [`WorkerScope`] (local vs remote) and monotonic `worker_generation`
//! - its canonical `device` and optional remote TCP `remote_origin` (`requires_network`)
//! - its target identity, `kill_handle`, `allow_kill`, `spawned`/`pending_resume`, and
//!   `agent_installed` flags.
//!
//! Foreign OMS sessions are rejected fail-closed (`ForeignOwnerConflict`) on every
//! session-targeted, script-targeted, hook-targeted, or destructive lifecycle action.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oms_contracts::{ResourceHandleId, SessionId};

const MAX_DETACHED_SESSION_TOMBSTONES: usize = 256;

use crate::{
    error::FridaError,
    policy::{device_requires_network, normalize_device_key},
    types::FridaProcessIdentity,
};

/// Isolated worker authority domain separating network-disabled local/USB workers from
/// network-enabled confined remote workers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkerScope {
    /// Local host or USB Frida device (ALWAYS `allow_network = false`).
    Local,
    /// Remote networked Frida device pinned to its canonical device/origin key.
    Remote(String),
}

impl WorkerScope {
    /// Derive the isolated [`WorkerScope`] for a Frida `device` selector.
    pub fn from_device(device: Option<&str>) -> Self {
        if device_requires_network(device) {
            Self::Remote(normalize_device_key(device))
        } else {
            Self::Local
        }
    }

    /// Canonical suffix used to distinguish `ConfinementPolicy::authorization_domain_id`.
    pub fn domain_suffix(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Remote(key) => format!("remote:{key}"),
        }
    }
}

/// Lifecycle origin and resume state of a Frida session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLifecycleKind {
    /// Attached to an already-running process.
    Attached,
    /// Spawned suspended and not yet resumed.
    SpawnedSuspended,
    /// Spawned suspended and subsequently resumed.
    SpawnedResumed,
}

/// Persistent authorization and identity metadata bound to a live or detached Frida session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuthorityMeta {
    pub owner: SessionId,
    pub worker_scope: WorkerScope,
    pub worker_generation: u64,
    pub device: String,
    pub requires_network: bool,
    pub remote_origin: Option<String>,
    pub target_id: String,
    pub kill_handle: ResourceHandleId,
    pub allow_kill: bool,
    pub lifecycle_kind: SessionLifecycleKind,
    pub agent_installed: bool,
    pub process_identity: Option<FridaProcessIdentity>,
}

#[derive(Debug, Clone)]
struct OwnedSessionEntry {
    meta: SessionAuthorityMeta,
    active: bool,
    scripts: BTreeSet<String>,
    reserved_scripts: BTreeSet<u64>,
    hooks: BTreeSet<String>,
    reserved_hooks: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
struct ReservedSessionEntry {
    owner: SessionId,
    worker_scope: WorkerScope,
    worker_generation: u64,
}

/// Ownership table enforcing strict OMS session isolation, persistent remote origin metadata,
/// worker generation fencing, and atomic pre-RPC capacity reservations.
#[derive(Debug, Default)]
pub struct SessionOwnershipTable {
    sessions: BTreeMap<String, OwnedSessionEntry>,
    detached_order: VecDeque<String>,
    script_to_session: BTreeMap<String, String>,
    reserved_sessions: BTreeMap<u64, ReservedSessionEntry>,
    next_reservation_id: u64,
}

impl SessionOwnershipTable {
    fn alloc_reservation_id(&mut self) -> u64 {
        self.next_reservation_id = self.next_reservation_id.saturating_add(1);
        self.next_reservation_id
    }

    /// Atomically reserve a session capacity slot BEFORE sending `attach` or `spawn` RPCs.
    pub fn reserve_session(
        &mut self,
        owner: SessionId,
        worker_scope: WorkerScope,
        worker_generation: u64,
        max_active_sessions: usize,
    ) -> Result<u64, FridaError> {
        let active_count = self.sessions.values().filter(|entry| entry.active).count();
        let total = active_count.saturating_add(self.reserved_sessions.len());
        if total >= max_active_sessions {
            return Err(FridaError::LimitExceeded(format!(
                "active Frida session limit ({max_active_sessions}) reached; detach or stop an existing session first"
            )));
        }
        let reservation_id = self.alloc_reservation_id();
        self.reserved_sessions.insert(
            reservation_id,
            ReservedSessionEntry {
                owner,
                worker_scope,
                worker_generation,
            },
        );
        Ok(reservation_id)
    }

    /// Release an uncommitted session reservation on error, cancellation, timeout, or drop.
    pub fn cancel_session_reservation(&mut self, reservation_id: u64) {
        self.reserved_sessions.remove(&reservation_id);
    }

    /// Atomically commit a reserved session slot into a registered session entry bound to
    /// [`SessionAuthorityMeta`].
    ///
    /// Fails closed if the reservation was invalidated (for example by worker retirement or a
    /// generation change while the RPC was in flight).
    pub fn commit_session_reservation(
        &mut self,
        reservation_id: u64,
        frida_session_id: String,
        meta: SessionAuthorityMeta,
    ) -> Result<(), FridaError> {
        let Some(reserved) = self.reserved_sessions.remove(&reservation_id) else {
            return Err(FridaError::WorkerNotRunning(
                "session reservation invalidated by worker lifecycle transition".to_owned(),
            ));
        };
        if reserved.owner != meta.owner
            || reserved.worker_scope != meta.worker_scope
            || reserved.worker_generation != meta.worker_generation
        {
            return Err(FridaError::WorkerNotRunning(
                "session reservation generation or scope mismatch".to_owned(),
            ));
        }
        if self.sessions.contains_key(&frida_session_id) {
            return Err(FridaError::WorkerProtocol(format!(
                "duplicate Frida session ID `{frida_session_id}` collided with an existing session"
            )));
        }
        self.sessions.insert(
            frida_session_id,
            OwnedSessionEntry {
                meta,
                active: true,
                scripts: BTreeSet::new(),
                reserved_scripts: BTreeSet::new(),
                hooks: BTreeSet::new(),
                reserved_hooks: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Verify that `caller` owns `frida_session_id` and that its `worker_generation` matches
    /// the currently live generation of its worker scope, returning a clone of its persistent
    /// [`SessionAuthorityMeta`].
    pub fn session_authority(
        &self,
        frida_session_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<SessionAuthorityMeta, FridaError> {
        let Some(entry) = self.sessions.get(frida_session_id) else {
            return Err(FridaError::NotFound(format!(
                "unknown Frida session `{frida_session_id}`"
            )));
        };
        if let Some(live_gen) = current_generation {
            if entry.meta.worker_generation != live_gen {
                return Err(FridaError::NotFound(format!(
                    "Frida session `{frida_session_id}` belonged to retired worker generation {} (current {live_gen})",
                    entry.meta.worker_generation
                )));
            }
        }
        if entry.meta.owner != caller {
            return Err(FridaError::ForeignOwnerConflict {
                resource: frida_session_id.to_owned(),
                owner: entry.meta.owner,
                attempted: caller,
            });
        }
        Ok(entry.meta.clone())
    }

    /// Look up the [`WorkerScope`] recorded for `frida_session_id`, if present.
    pub fn session_scope(&self, frida_session_id: &str) -> Option<WorkerScope> {
        self.sessions
            .get(frida_session_id)
            .map(|entry| entry.meta.worker_scope.clone())
    }

    /// Look up persistent [`SessionAuthorityMeta`] without requiring caller verification (used
    /// strictly by `invocation_capabilities` to advertise required capabilities).
    pub fn peek_session_authority(&self, frida_session_id: &str) -> Option<SessionAuthorityMeta> {
        self.sessions
            .get(frida_session_id)
            .map(|entry| entry.meta.clone())
    }

    /// Look up the Frida session ID and persistent [`SessionAuthorityMeta`] for `script_id`
    /// (used by `invocation_capabilities`).
    pub fn peek_script_authority(&self, script_id: &str) -> Option<(String, SessionAuthorityMeta)> {
        let sid = self.script_to_session.get(script_id)?;
        let entry = self.sessions.get(sid)?;
        Some((sid.clone(), entry.meta.clone()))
    }

    /// Look up the [`WorkerScope`] recorded for the session hosting `script_id`.
    pub fn script_scope(&self, script_id: &str) -> Option<WorkerScope> {
        let sid = self.script_to_session.get(script_id)?;
        self.session_scope(sid)
    }

    /// Mark an owned Frida session as resumed (`pending_resume = false`).
    pub fn mark_session_resumed(
        &mut self,
        frida_session_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<(), FridaError> {
        let _meta = self.session_authority(frida_session_id, caller, current_generation)?;
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            if entry.meta.lifecycle_kind == SessionLifecycleKind::SpawnedSuspended {
                entry.meta.lifecycle_kind = SessionLifecycleKind::SpawnedResumed;
            }
        }
        Ok(())
    }

    /// Mark an owned Frida session as detached (retaining bounded creator ownership & origin
    /// metadata for message fencing, while releasing active session capacity and clearing
    /// scripts/hooks).
    pub fn mark_session_detached(
        &mut self,
        frida_session_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<(), FridaError> {
        let _meta = self.session_authority(frida_session_id, caller, current_generation)?;
        let mut became_detached = false;
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            if entry.active {
                became_detached = true;
            }
            entry.active = false;
            if entry.meta.lifecycle_kind == SessionLifecycleKind::SpawnedSuspended {
                entry.meta.lifecycle_kind = SessionLifecycleKind::SpawnedResumed;
            }
            for script_id in &entry.scripts {
                self.script_to_session.remove(script_id);
            }
            entry.scripts.clear();
            entry.reserved_scripts.clear();
            entry.hooks.clear();
            entry.reserved_hooks.clear();
        }
        if became_detached {
            self.detached_order.push_back(frida_session_id.to_owned());
            while self.detached_order.len() > MAX_DETACHED_SESSION_TOMBSTONES {
                if let Some(oldest_sid) = self.detached_order.pop_front() {
                    if self
                        .sessions
                        .get(&oldest_sid)
                        .is_some_and(|entry| !entry.active)
                    {
                        self.sessions.remove(&oldest_sid);
                    }
                }
            }
        }
        Ok(())
    }

    /// Atomically reserve a per-session script slot BEFORE sending `load` RPC.
    pub fn reserve_script(
        &mut self,
        frida_session_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
        max_scripts_per_session: usize,
    ) -> Result<(u64, SessionAuthorityMeta), FridaError> {
        let meta = self.session_authority(frida_session_id, caller, current_generation)?;
        let reservation_id = self.alloc_reservation_id();
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            let total = entry
                .scripts
                .len()
                .saturating_add(entry.reserved_scripts.len());
            if total >= max_scripts_per_session {
                return Err(FridaError::LimitExceeded(format!(
                    "session `{frida_session_id}` reached max loaded script limit ({max_scripts_per_session})"
                )));
            }
            entry.reserved_scripts.insert(reservation_id);
        }
        Ok((reservation_id, meta))
    }

    /// Release an uncommitted script slot reservation.
    pub fn cancel_script_reservation(&mut self, frida_session_id: &str, reservation_id: u64) {
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.reserved_scripts.remove(&reservation_id);
        }
    }

    /// Commit a reserved script slot into a registered script owned by `frida_session_id`.
    pub fn commit_script_reservation(
        &mut self,
        frida_session_id: &str,
        reservation_id: u64,
        script_id: String,
    ) -> Result<(), FridaError> {
        let Some(entry) = self.sessions.get_mut(frida_session_id) else {
            return Err(FridaError::WorkerNotRunning(format!(
                "session `{frida_session_id}` disappeared before script registration"
            )));
        };
        if !entry.reserved_scripts.remove(&reservation_id) {
            return Err(FridaError::WorkerNotRunning(
                "script reservation invalidated by worker lifecycle transition".to_owned(),
            ));
        }
        if self.script_to_session.contains_key(&script_id) {
            return Err(FridaError::WorkerProtocol(format!(
                "duplicate Frida script ID `{script_id}` collided with an existing script"
            )));
        }
        entry.scripts.insert(script_id.clone());
        self.script_to_session
            .insert(script_id, frida_session_id.to_owned());
        Ok(())
    }

    /// Verify that `caller` owns the session hosting `script_id` and its worker generation is
    /// still live, returning `(frida_session_id, SessionAuthorityMeta)`.
    pub fn script_authority(
        &self,
        script_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<(String, SessionAuthorityMeta), FridaError> {
        let Some(frida_session_id) = self.script_to_session.get(script_id) else {
            return Err(FridaError::NotFound(format!(
                "unknown Frida script `{script_id}`"
            )));
        };
        let Some(entry) = self.sessions.get(frida_session_id) else {
            return Err(FridaError::NotFound(format!(
                "unknown Frida session `{frida_session_id}` for script `{script_id}`"
            )));
        };
        if let Some(live_gen) = current_generation {
            if entry.meta.worker_generation != live_gen {
                return Err(FridaError::NotFound(format!(
                    "Frida script `{script_id}` belonged to retired worker generation {} (current {live_gen})",
                    entry.meta.worker_generation
                )));
            }
        }
        if entry.meta.owner != caller {
            return Err(FridaError::ForeignOwnerConflict {
                resource: script_id.to_owned(),
                owner: entry.meta.owner,
                attempted: caller,
            });
        }
        Ok((frida_session_id.clone(), entry.meta.clone()))
    }

    /// Remove an unloaded script from ownership tracking.
    pub fn remove_script(
        &mut self,
        script_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<(), FridaError> {
        let (frida_session_id, _) = self.script_authority(script_id, caller, current_generation)?;
        self.script_to_session.remove(script_id);
        if let Some(entry) = self.sessions.get_mut(&frida_session_id) {
            entry.scripts.remove(script_id);
        }
        Ok(())
    }

    /// Atomically reserve a per-session hook slot BEFORE sending `hook` RPC.
    pub fn reserve_hook(
        &mut self,
        frida_session_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
        max_hooks_per_session: usize,
    ) -> Result<(u64, SessionAuthorityMeta), FridaError> {
        let meta = self.session_authority(frida_session_id, caller, current_generation)?;
        let reservation_id = self.alloc_reservation_id();
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            let total = entry.hooks.len().saturating_add(entry.reserved_hooks.len());
            if total >= max_hooks_per_session {
                return Err(FridaError::LimitExceeded(format!(
                    "session `{frida_session_id}` reached max hook limit ({max_hooks_per_session})"
                )));
            }
            entry.reserved_hooks.insert(reservation_id);
        }
        Ok((reservation_id, meta))
    }

    /// Release an uncommitted hook slot reservation.
    pub fn cancel_hook_reservation(&mut self, frida_session_id: &str, reservation_id: u64) {
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.reserved_hooks.remove(&reservation_id);
        }
    }

    /// Commit a reserved hook slot on `frida_session_id`.
    pub fn commit_hook_reservation(
        &mut self,
        frida_session_id: &str,
        reservation_id: u64,
        hook_id: String,
    ) -> Result<(), FridaError> {
        let Some(entry) = self.sessions.get_mut(frida_session_id) else {
            return Err(FridaError::WorkerNotRunning(format!(
                "session `{frida_session_id}` disappeared before hook registration"
            )));
        };
        if !entry.reserved_hooks.remove(&reservation_id) {
            return Err(FridaError::WorkerNotRunning(
                "hook reservation invalidated by worker lifecycle transition".to_owned(),
            ));
        }
        entry.hooks.insert(hook_id);
        Ok(())
    }

    /// Remove a detached hook from `frida_session_id`.
    pub fn remove_hook(
        &mut self,
        frida_session_id: &str,
        hook_id: &str,
        caller: SessionId,
        current_generation: Option<u64>,
    ) -> Result<(), FridaError> {
        let _meta = self.session_authority(frida_session_id, caller, current_generation)?;
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.hooks.remove(hook_id);
        }
        Ok(())
    }

    /// Return all Frida session IDs owned by `caller`.
    pub fn owned_session_ids(&self, caller: SessionId) -> BTreeSet<String> {
        self.sessions
            .iter()
            .filter(|&(_, entry)| entry.meta.owner == caller)
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// Return all Frida session IDs owned by `caller` strictly within `scope`.
    pub fn owned_session_ids_for_scope(
        &self,
        caller: SessionId,
        scope: &WorkerScope,
    ) -> BTreeSet<String> {
        self.sessions
            .iter()
            .filter(|&(_, entry)| entry.meta.owner == caller && entry.meta.worker_scope == *scope)
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// Return all Frida sessions `(session_id, meta)` owned by `caller`.
    pub fn owned_sessions(&self, caller: SessionId) -> Vec<(String, SessionAuthorityMeta)> {
        self.sessions
            .iter()
            .filter(|&(_, entry)| entry.meta.owner == caller)
            .map(|(sid, entry)| (sid.clone(), entry.meta.clone()))
            .collect()
    }

    /// Return the first active or in-flight reserved Frida session owned by a different OMS
    /// session, if any.
    pub fn first_foreign_active_or_reserved_session(
        &self,
        caller: SessionId,
    ) -> Option<(String, SessionId)> {
        if let Some(found) = self.sessions.iter().find_map(|(sid, entry)| {
            (entry.active && entry.meta.owner != caller).then(|| (sid.clone(), entry.meta.owner))
        }) {
            return Some(found);
        }
        self.reserved_sessions.iter().find_map(|(res_id, entry)| {
            (entry.owner != caller).then(|| (format!("pending-session-{res_id}"), entry.owner))
        })
    }

    /// Evict all ownership entries and reservations belonging to `worker_scope` whose
    /// `worker_generation != live_generation` (or ALL entries on `worker_scope` if
    /// `live_generation` is `None`).
    pub fn evict_scope_stale(&mut self, worker_scope: &WorkerScope, live_generation: Option<u64>) {
        let stale_sessions: Vec<String> = self
            .sessions
            .iter()
            .filter(|&(_, entry)| {
                entry.meta.worker_scope == *worker_scope
                    && live_generation.is_none_or(|live| entry.meta.worker_generation != live)
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in stale_sessions {
            if let Some(removed) = self.sessions.remove(&sid) {
                for script_id in removed.scripts {
                    self.script_to_session.remove(&script_id);
                }
            }
        }
        self.detached_order
            .retain(|sid| self.sessions.contains_key(sid));
        self.reserved_sessions.retain(|_, entry| {
            entry.worker_scope != *worker_scope
                || live_generation.is_some_and(|live| entry.worker_generation == live)
        });
    }

    /// Evict all ownership entries and reservations across ALL scopes whose
    /// `worker_generation != live_generation` (used when one custom transport serves all scopes).
    pub fn evict_all_stale_generation(&mut self, live_generation: u64) {
        let stale_sessions: Vec<String> = self
            .sessions
            .iter()
            .filter(|&(_, entry)| entry.meta.worker_generation != live_generation)
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in stale_sessions {
            if let Some(removed) = self.sessions.remove(&sid) {
                for script_id in removed.scripts {
                    self.script_to_session.remove(&script_id);
                }
            }
        }
        self.detached_order
            .retain(|sid| self.sessions.contains_key(sid));
        self.reserved_sessions
            .retain(|_, entry| entry.worker_generation == live_generation);
    }

    /// Clear all tracked ownership entries and reservations (called after full worker shutdown).
    pub fn clear_all(&mut self) {
        self.sessions.clear();
        self.detached_order.clear();
        self.script_to_session.clear();
        self.reserved_sessions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::frida_kill_handle;

    fn sample_meta(owner: SessionId, gen: u64, scope: WorkerScope) -> SessionAuthorityMeta {
        let requires_network = matches!(scope, WorkerScope::Remote(_));
        SessionAuthorityMeta {
            owner,
            worker_scope: scope,
            worker_generation: gen,
            device: if requires_network {
                "tcp://127.0.0.1:27042".to_owned()
            } else {
                "local".to_owned()
            },
            requires_network,
            remote_origin: requires_network.then(|| "tcp://127.0.0.1:27042".to_owned()),
            target_id: "target_app".to_owned(),
            kill_handle: frida_kill_handle("target_app").unwrap(),
            allow_kill: true,
            lifecycle_kind: SessionLifecycleKind::Attached,
            agent_installed: true,
            process_identity: None,
        }
    }

    #[test]
    fn foreign_session_and_stale_generation_rejected_on_session_and_script_access() {
        let mut table = SessionOwnershipTable::default();
        let owner = SessionId::new(1);
        let intruder = SessionId::new(2);

        let res_id = table
            .reserve_session(owner, WorkerScope::Local, 1, 1)
            .unwrap();
        // Second concurrent reservation must fail closed BEFORE commit.
        assert!(matches!(
            table.reserve_session(owner, WorkerScope::Local, 1, 1),
            Err(FridaError::LimitExceeded(_))
        ));
        // Foreign stop must see the in-flight reservation BEFORE commit.
        assert!(
            table
                .first_foreign_active_or_reserved_session(intruder)
                .is_some()
        );

        table
            .commit_session_reservation(
                res_id,
                "session-1".to_owned(),
                sample_meta(owner, 1, WorkerScope::Local),
            )
            .unwrap();

        let (script_res, _) = table
            .reserve_script("session-1", owner, Some(1), 1)
            .unwrap();
        table
            .commit_script_reservation("session-1", script_res, "script-1".to_owned())
            .unwrap();

        assert!(table.session_authority("session-1", owner, Some(1)).is_ok());
        // Stale generation (worker restarted to gen 2) must fail closed.
        assert!(matches!(
            table.session_authority("session-1", owner, Some(2)),
            Err(FridaError::NotFound(_))
        ));
        assert!(matches!(
            table.session_authority("session-1", intruder, Some(1)),
            Err(FridaError::ForeignOwnerConflict { .. })
        ));
        assert!(matches!(
            table.script_authority("script-1", intruder, Some(1)),
            Err(FridaError::ForeignOwnerConflict { .. })
        ));
        assert_eq!(
            table.first_foreign_active_or_reserved_session(intruder),
            Some(("session-1".to_owned(), owner))
        );

        // Duplicate session IDs and script IDs across scopes must fail closed (never overwrite).
        let dup_res = table
            .reserve_session(
                intruder,
                WorkerScope::Remote("tcp://127.0.0.1:27042".to_owned()),
                2,
                4,
            )
            .unwrap();
        assert!(matches!(
            table.commit_session_reservation(
                dup_res,
                "session-1".to_owned(),
                sample_meta(
                    intruder,
                    2,
                    WorkerScope::Remote("tcp://127.0.0.1:27042".to_owned())
                ),
            ),
            Err(FridaError::WorkerProtocol(_))
        ));
        assert!(
            table.session_authority("session-1", owner, Some(1)).is_ok(),
            "duplicate session-1 collision must never overwrite original owner"
        );

        let other_res = table
            .reserve_session(
                intruder,
                WorkerScope::Remote("tcp://127.0.0.1:27042".to_owned()),
                2,
                4,
            )
            .unwrap();
        table
            .commit_session_reservation(
                other_res,
                "session-g2-1".to_owned(),
                sample_meta(
                    intruder,
                    2,
                    WorkerScope::Remote("tcp://127.0.0.1:27042".to_owned()),
                ),
            )
            .unwrap();
        let (dup_script_res, _) = table
            .reserve_script("session-g2-1", intruder, Some(2), 4)
            .unwrap();
        assert!(matches!(
            table.commit_script_reservation("session-g2-1", dup_script_res, "script-1".to_owned()),
            Err(FridaError::WorkerProtocol(_))
        ));
        assert!(
            table.script_authority("script-1", owner, Some(1)).is_ok(),
            "duplicate script-1 collision must never overwrite original script owner"
        );
    }

    #[test]
    fn detached_session_tombstones_are_bounded_and_fifo_pruned() {
        let mut table = SessionOwnershipTable::default();
        let owner = SessionId::new(9);
        let total = MAX_DETACHED_SESSION_TOMBSTONES.saturating_add(40);
        for idx in 0..total {
            let sid = format!("session-prune-{idx}");
            let res_id = table
                .reserve_session(owner, WorkerScope::Local, 1, 4)
                .unwrap();
            table
                .commit_session_reservation(
                    res_id,
                    sid.clone(),
                    sample_meta(owner, 1, WorkerScope::Local),
                )
                .unwrap();
            table.mark_session_detached(&sid, owner, Some(1)).unwrap();
        }
        assert!(
            table.sessions.len() <= MAX_DETACHED_SESSION_TOMBSTONES,
            "detached tombstones exceeded cap: {}",
            table.sessions.len()
        );
        assert!(table.peek_session_authority("session-prune-0").is_none());
        let newest = format!("session-prune-{}", total.saturating_sub(1));
        assert!(table.peek_session_authority(&newest).is_some());
    }
}
