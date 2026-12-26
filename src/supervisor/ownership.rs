//! Stateful session, script, and hook ownership fencing (`CS-34`).
//!
//! Every Frida session attached or spawned by an OMS session (`oms_contracts::SessionId`) is bound
//! to that owner. Foreign OMS sessions are rejected fail-closed (`ForeignOwnerConflict`) on every
//! session-targeted, script-targeted, hook-targeted, or destructive lifecycle action, and cannot
//! enumerate or drain messages belonging to another OMS session.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::SessionId;

use crate::error::FridaError;

#[derive(Debug, Clone)]
struct OwnedSessionEntry {
    owner: SessionId,
    active: bool,
    scripts: BTreeSet<String>,
    hooks: BTreeSet<String>,
}

/// Ownership table enforcing strict isolation between OMS sessions sharing one supervisor.
#[derive(Debug, Default)]
pub struct SessionOwnershipTable {
    sessions: BTreeMap<String, OwnedSessionEntry>,
    script_to_session: BTreeMap<String, String>,
}

impl SessionOwnershipTable {
    /// Check whether creating a new active session is within `max_active_sessions`.
    pub fn ensure_session_capacity(&self, max_active_sessions: usize) -> Result<(), FridaError> {
        let active_count = self.sessions.values().filter(|entry| entry.active).count();
        if active_count >= max_active_sessions {
            return Err(FridaError::LimitExceeded(format!(
                "active Frida session limit ({max_active_sessions}) reached; detach or stop an existing session first"
            )));
        }
        Ok(())
    }

    /// Bind a newly created Frida session to `owner`.
    pub fn register_session(&mut self, frida_session_id: String, owner: SessionId) {
        self.sessions.insert(
            frida_session_id,
            OwnedSessionEntry {
                owner,
                active: true,
                scripts: BTreeSet::new(),
                hooks: BTreeSet::new(),
            },
        );
    }

    /// Verify that `caller` owns `frida_session_id`, failing closed on unknown or foreign sessions.
    pub fn verify_session_owner(
        &self,
        frida_session_id: &str,
        caller: SessionId,
    ) -> Result<(), FridaError> {
        let Some(entry) = self.sessions.get(frida_session_id) else {
            return Err(FridaError::NotFound(format!(
                "unknown Frida session `{frida_session_id}`"
            )));
        };
        if entry.owner != caller {
            return Err(FridaError::ForeignOwnerConflict {
                resource: frida_session_id.to_owned(),
                owner: entry.owner,
                attempted: caller,
            });
        }
        Ok(())
    }

    /// Mark an owned Frida session as detached (retaining creator ownership for message fencing).
    pub fn mark_session_detached(
        &mut self,
        frida_session_id: &str,
        caller: SessionId,
    ) -> Result<(), FridaError> {
        self.verify_session_owner(frida_session_id, caller)?;
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.active = false;
            for script_id in &entry.scripts {
                self.script_to_session.remove(script_id);
            }
            entry.scripts.clear();
            entry.hooks.clear();
        }
        Ok(())
    }

    /// Verify script capacity on an owned session before loading a new user script.
    pub fn ensure_script_capacity(
        &self,
        frida_session_id: &str,
        caller: SessionId,
        max_scripts_per_session: usize,
    ) -> Result<(), FridaError> {
        self.verify_session_owner(frida_session_id, caller)?;
        if let Some(entry) = self.sessions.get(frida_session_id) {
            if entry.scripts.len() >= max_scripts_per_session {
                return Err(FridaError::LimitExceeded(format!(
                    "session `{frida_session_id}` reached max loaded script limit ({max_scripts_per_session})"
                )));
            }
        }
        Ok(())
    }

    /// Record a newly loaded script owned by `frida_session_id`.
    pub fn register_script(&mut self, frida_session_id: &str, script_id: String) {
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.scripts.insert(script_id.clone());
            self.script_to_session
                .insert(script_id, frida_session_id.to_owned());
        }
    }

    /// Verify that `caller` owns the session hosting `script_id` and return that Frida session ID.
    pub fn verify_script_owner(
        &self,
        script_id: &str,
        caller: SessionId,
    ) -> Result<String, FridaError> {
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
        if entry.owner != caller {
            return Err(FridaError::ForeignOwnerConflict {
                resource: script_id.to_owned(),
                owner: entry.owner,
                attempted: caller,
            });
        }
        Ok(frida_session_id.clone())
    }

    /// Remove an unloaded script from ownership tracking.
    pub fn remove_script(&mut self, script_id: &str, caller: SessionId) -> Result<(), FridaError> {
        let frida_session_id = self.verify_script_owner(script_id, caller)?;
        self.script_to_session.remove(script_id);
        if let Some(entry) = self.sessions.get_mut(&frida_session_id) {
            entry.scripts.remove(script_id);
        }
        Ok(())
    }

    /// Verify hook capacity on an owned session before installing a new interceptor hook.
    pub fn ensure_hook_capacity(
        &self,
        frida_session_id: &str,
        caller: SessionId,
        max_hooks_per_session: usize,
    ) -> Result<(), FridaError> {
        self.verify_session_owner(frida_session_id, caller)?;
        if let Some(entry) = self.sessions.get(frida_session_id) {
            if entry.hooks.len() >= max_hooks_per_session {
                return Err(FridaError::LimitExceeded(format!(
                    "session `{frida_session_id}` reached max hook limit ({max_hooks_per_session})"
                )));
            }
        }
        Ok(())
    }

    /// Record a newly installed hook on `frida_session_id`.
    pub fn register_hook(&mut self, frida_session_id: &str, hook_id: String) {
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.hooks.insert(hook_id);
        }
    }

    /// Remove a detached hook from `frida_session_id`.
    pub fn remove_hook(
        &mut self,
        frida_session_id: &str,
        hook_id: &str,
        caller: SessionId,
    ) -> Result<(), FridaError> {
        self.verify_session_owner(frida_session_id, caller)?;
        if let Some(entry) = self.sessions.get_mut(frida_session_id) {
            entry.hooks.remove(hook_id);
        }
        Ok(())
    }

    /// Return all Frida session IDs owned by `caller`.
    pub fn owned_session_ids(&self, caller: SessionId) -> BTreeSet<String> {
        self.sessions
            .iter()
            .filter(|&(_, entry)| entry.owner == caller)
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// Return the first active Frida session owned by a different OMS session, if any.
    pub fn first_foreign_active_session(&self, caller: SessionId) -> Option<(String, SessionId)> {
        self.sessions.iter().find_map(|(sid, entry)| {
            (entry.active && entry.owner != caller).then(|| (sid.clone(), entry.owner))
        })
    }

    /// Clear all tracked ownership entries (called after worker shutdown/retirement).
    pub fn clear_all(&mut self) {
        self.sessions.clear();
        self.script_to_session.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_session_rejected_on_session_and_script_access() {
        let mut table = SessionOwnershipTable::default();
        let owner = SessionId::new(1);
        let intruder = SessionId::new(2);

        table.register_session("session-1".to_owned(), owner);
        table.register_script("session-1", "script-1".to_owned());

        assert!(table.verify_session_owner("session-1", owner).is_ok());
        assert!(matches!(
            table.verify_session_owner("session-1", intruder),
            Err(FridaError::ForeignOwnerConflict { .. })
        ));
        assert!(matches!(
            table.verify_script_owner("script-1", intruder),
            Err(FridaError::ForeignOwnerConflict { .. })
        ));
        assert_eq!(
            table.first_foreign_active_session(intruder),
            Some(("session-1".to_owned(), owner))
        );
    }
}
