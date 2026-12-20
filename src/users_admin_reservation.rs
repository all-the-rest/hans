//! Username reservations for in-flight deletes (issue #131).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// Names whose account row is already gone but whose data cleanup is still
/// running. Re-provisioning one of them would hand the old identity's rows
/// (and, because the data key is derived from the name, their decryptability)
/// to a fresh account while the delete is still destroying them. Create,
/// implicit SSO, rename and a `users` reload therefore refuse a reserved name
/// until the delete's guard is dropped.
#[derive(Default)]
pub struct DeletingUsers {
    names: Mutex<BTreeSet<String>>,
}

impl DeletingUsers {
    fn names(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn contains(&self, username: &str) -> bool {
        self.names().contains(username)
    }

    /// Reserve `username` as deleting for the lifetime of the returned guard.
    pub fn begin(self: &Arc<Self>, username: &str) -> DeletingGuard {
        self.names().insert(username.to_string());
        DeletingGuard {
            owner: self.clone(),
            username: username.to_string(),
        }
    }
}

/// Releases one [`DeletingUsers`] reservation on drop (including every error
/// path of the delete that took it).
pub struct DeletingGuard {
    owner: Arc<DeletingUsers>,
    username: String,
}

impl Drop for DeletingGuard {
    fn drop(&mut self) {
        self.owner.names().remove(&self.username);
    }
}
