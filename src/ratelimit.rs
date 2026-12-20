//! Small in-memory token-bucket limiter.
//!
//! Keys are caller-defined (`login:<ip>`, `messages:<user>`, `tools:<user>`,
//! `tools:<user>:observability`).
//! Buckets refill continuously and are pruned once they have been idle for a
//! full window and are back at capacity, so long-running servers do not
//! accumulate one entry per address forever.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_ms: u64,
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Consume one token. `Ok(())` allows the request; `Err(retry_after_ms)`
    /// tells the caller how long until one token is available again.
    /// `max == 0` disables the limit for this key.
    pub fn check(&self, key: &str, max: u32, window_ms: u64, now_ms: u64) -> Result<(), u64> {
        if max == 0 || window_ms == 0 {
            return Ok(());
        }
        self.prune(now_ms, window_ms);
        let capacity = max as f64;
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: capacity,
            last_ms: now_ms,
        });
        let elapsed = now_ms.saturating_sub(bucket.last_ms) as f64;
        bucket.tokens = (bucket.tokens + elapsed * capacity / window_ms as f64).min(capacity);
        bucket.last_ms = now_ms;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let retry_ms = ((1.0 - bucket.tokens) * window_ms as f64 / capacity).ceil() as u64;
            Err(retry_ms.max(1))
        }
    }

    pub fn reset(&self, key: &str) {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(key);
    }

    /// Drop every bucket owned by one user on delete, so a re-created name
    /// does not inherit the old exhaustion. Keys are
    /// `<surface>:<username>[:<sub-key>]`, so the username is matched as a
    /// segment (e.g. `tools:<user>:observability`), never as a suffix.
    /// Address-keyed `login:<ip>` buckets are deliberately untouched.
    pub fn remove_owner(&self, username: &str) {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|key, _| {
                let mut segments = key.split(':');
                if segments.next() == Some("login") {
                    return true;
                }
                !segments.any(|segment| segment == username)
            });
    }

    /// Drop idle, refilled buckets. Called opportunistically from `check`.
    pub fn prune(&self, now_ms: u64, window_ms: u64) {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buckets.len() < 4096 {
            return;
        }
        buckets.retain(|_, bucket| now_ms.saturating_sub(bucket.last_ms) <= window_ms);
    }

    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_capacity_then_rejects_with_retry_hint() {
        let limiter = RateLimiter::new();
        let window = 60_000;
        assert!(limiter.check("k", 2, window, 0).is_ok());
        assert!(limiter.check("k", 2, window, 0).is_ok());
        let retry = limiter.check("k", 2, window, 0).unwrap_err();
        assert!(retry > 0 && retry <= window);
    }

    #[test]
    fn refills_continuously_and_isolates_keys() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("a", 2, 1000, 0).is_ok());
        assert!(limiter.check("a", 2, 1000, 0).is_ok());
        assert!(limiter.check("a", 2, 1000, 0).is_err());
        // Half a window refills one token.
        assert!(limiter.check("a", 2, 1000, 500).is_ok());
        // A different key has its own bucket.
        assert!(limiter.check("b", 2, 1000, 500).is_ok());
        assert!(limiter.check("a", 2, 1000, 500).is_err());
        assert!(limiter.check("a", 2, 1000, 1000).is_ok());
    }

    #[test]
    fn zero_disables_and_reset_clears() {
        let limiter = RateLimiter::new();
        for _ in 0..100 {
            assert!(limiter.check("k", 0, 1000, 0).is_ok());
        }
        assert!(limiter.check("k", 1, 1000, 0).is_ok());
        assert!(limiter.check("k", 1, 1000, 0).is_err());
        limiter.reset("k");
        assert!(limiter.check("k", 1, 1000, 0).is_ok());
    }

    #[test]
    fn remove_owner_only_drops_that_users_buckets() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("tools:alice", 1, 1000, 0).is_ok());
        assert!(limiter
            .check("tools:alice:observability", 1, 1000, 0)
            .is_ok());
        assert!(limiter.check("tools:alice2", 1, 1000, 0).is_ok());
        assert!(limiter.check("login:127.0.0.1", 1, 1000, 0).is_ok());
        limiter.remove_owner("alice");
        assert!(limiter.check("tools:alice", 1, 1000, 0).is_ok());
        assert!(
            limiter
                .check("tools:alice:observability", 1, 1000, 0)
                .is_ok(),
            "the username segment is matched, not only the suffix"
        );
        assert!(limiter.check("tools:alice2", 1, 1000, 0).is_err());
        assert!(limiter.check("login:127.0.0.1", 1, 1000, 0).is_err());
    }

    #[test]
    fn idle_buckets_are_pruned_above_the_threshold() {
        let limiter = RateLimiter::new();
        let window = 1000;
        for index in 0..5000 {
            assert!(limiter.check(&format!("key-{index}"), 1, window, 0).is_ok());
        }
        assert_eq!(limiter.len(), 5000);
        limiter.prune(window + 1, window);
        assert_eq!(limiter.len(), 0);
    }
}
