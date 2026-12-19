//! Live user directory shared by every `Config` clone.
//!
//! The operator config file remains the durable user store, but authentication
//! and permission lookups must see admin-API changes immediately (disable must
//! revoke a live cookie, not only after a restart). `Config` therefore carries
//! this small `Arc<RwLock<..>>` overlay: cloning a `Config` clones the handle,
//! never the entries, so one update is visible to the HTTP router, the agent
//! runtime and every automation that captured the startup config.
//!
//! Entries are complete `User` records (no partial patches) and keep the order
//! of the operator file: "first admin" means first in the file, not
//! lexicographically first. Readers clone the one record they need and drop
//! the lock before doing anything else, so no caller can hold a guard across
//! I/O or another user lookup.

use crate::config::User;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

#[derive(Default)]
struct Entries {
    users: BTreeMap<String, User>,
    /// File order of `users` (the map only provides lookup).
    order: Vec<String>,
}

impl Entries {
    fn replace(&mut self, users: &[User]) {
        self.users.clear();
        self.order.clear();
        for user in users {
            self.upsert(user.clone());
        }
    }

    fn upsert(&mut self, user: User) {
        let name = user.username.clone();
        if self.users.insert(name.clone(), user).is_none() {
            self.order.push(name);
        }
    }

    fn remove(&mut self, username: &str) -> Option<User> {
        let removed = self.users.remove(username);
        if removed.is_some() {
            self.order.retain(|name| name != username);
        }
        removed
    }

    fn all(&self) -> Vec<User> {
        self.order
            .iter()
            .filter_map(|name| self.users.get(name).cloned())
            .collect()
    }

    fn by_external_id(&self, external_id: &str) -> Option<User> {
        self.order
            .iter()
            .filter_map(|name| self.users.get(name))
            .find(|user| user.external_id.as_deref() == Some(external_id))
            .cloned()
    }
}

#[derive(Clone, Default)]
pub struct UserDirectory {
    inner: Arc<RwLock<Entries>>,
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

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Entries> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Entries> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get(&self, username: &str) -> Option<User> {
        self.read().users.get(username).cloned()
    }

    pub fn by_external_id(&self, external_id: &str) -> Option<User> {
        self.read().by_external_id(external_id)
    }

    /// Users in operator-file order.
    pub fn all(&self) -> Vec<User> {
        self.read().all()
    }

    pub fn len(&self) -> usize {
        self.read().users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Replace the whole directory (startup seed, config reload, admin write).
    pub fn replace(&self, users: &[User]) {
        self.write().replace(users);
    }

    pub fn upsert(&self, user: User) {
        self.write().upsert(user);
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

        // File order is preserved: "first admin" is not lexicographic.
        directory.replace(&[user("zed", Some("ext-2")), user("alice", None)]);
        assert_eq!(clone.all().len(), 2);
        assert_eq!(clone.by_external_id("ext-2").unwrap().username, "zed");
        let names: Vec<String> = clone.all().into_iter().map(|user| user.username).collect();
        assert_eq!(names, ["zed", "alice"]);
    }
}
