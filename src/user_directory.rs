//! Live user directory shared by every `Config` clone.
//!
//! The operator config file remains the durable user store, but authentication
//! and permission lookups must see admin-API changes immediately (disable must
//! revoke a live cookie, not only after a restart). `Config` therefore carries
//! this small `Arc<RwLock<..>>` overlay: cloning a `Config` clones the handle,
//! never the entries, so one update is visible to the HTTP router, the agent
//! runtime and every automation that captured the startup config.
//!
//! Entries are complete `User` records (no partial patches). Readers clone the
//! one record they need and drop the lock before doing anything else, so no
//! caller can hold a guard across I/O or another user lookup.

use crate::config::User;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

#[derive(Clone, Default)]
pub struct UserDirectory {
    inner: Arc<RwLock<BTreeMap<String, User>>>,
}

impl std::fmt::Debug for UserDirectory {
    /// Never print password hashes or external ids: the directory ends up in
    /// `Config`'s `Debug` output.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UserDirectory")
            .field("users", &self.len())
            .finish()
    }
}

impl UserDirectory {
    pub fn new(users: &[User]) -> Self {
        let directory = Self::default();
        directory.replace(users);
        directory
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, User>> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, User>> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get(&self, username: &str) -> Option<User> {
        self.read().get(username).cloned()
    }

    pub fn by_external_id(&self, external_id: &str) -> Option<User> {
        self.read()
            .values()
            .find(|user| user.external_id.as_deref() == Some(external_id))
            .cloned()
    }

    pub fn all(&self) -> Vec<User> {
        self.read().values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Replace the whole directory (startup seed, config reload, admin write).
    pub fn replace(&self, users: &[User]) {
        let mut slot = self.write();
        slot.clear();
        for user in users {
            slot.insert(user.username.clone(), user.clone());
        }
    }

    pub fn upsert(&self, user: User) {
        self.write().insert(user.username.clone(), user);
    }

    pub fn remove(&self, username: &str) -> Option<User> {
        self.write().remove(username)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, external: Option<&str>) -> User {
        User {
            username: name.to_string(),
            password_hash: "scrypt$1$a$b".to_string(),
            role: "user".to_string(),
            external_id: external.map(str::to_string),
            disabled: false,
        }
    }

    #[test]
    fn clones_share_one_live_directory() {
        let directory = UserDirectory::new(&[user("alice", Some("ext-1"))]);
        let clone = directory.clone();
        assert_eq!(clone.get("alice").unwrap().username, "alice");
        assert_eq!(clone.by_external_id("ext-1").unwrap().username, "alice");

        directory.upsert(user("bob", None));
        assert_eq!(
            clone.all().len(),
            2,
            "updates are visible through the clone"
        );

        clone.remove("alice");
        assert!(directory.get("alice").is_none());

        directory.replace(&[user("carol", Some("ext-2"))]);
        assert_eq!(clone.all().len(), 1);
        assert_eq!(clone.by_external_id("ext-2").unwrap().username, "carol");
    }
}
