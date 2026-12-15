//! In-memory registry of background jobs (later waves record turns,
//! automations and queue deliveries here). No call sites yet.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub session_id: Option<String>,
    pub label: String,
    pub status: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
}

const MAX_JOBS_PER_USER: usize = 200;
const FINISHED_TTL_MS: i64 = 60 * 60 * 1000;

struct RegistryInner {
    jobs: HashMap<String, Vec<Job>>,
    next_id: u64,
}

pub struct JobRegistry {
    inner: Mutex<RegistryInner>,
}

impl JobRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RegistryInner {
                jobs: HashMap::new(),
                next_id: 1,
            }),
        }
    }

    fn prune(jobs: &mut Vec<Job>, now: i64) {
        jobs.retain(|job| {
            job.status == "running"
                || job
                    .ended_at
                    .is_none_or(|ended| now.saturating_sub(ended) <= FINISHED_TTL_MS)
        });
        while jobs.len() > MAX_JOBS_PER_USER {
            // Drop the oldest finished job; never drop a running one.
            let Some(pos) = jobs.iter().position(|job| job.status != "running") else {
                break;
            };
            jobs.remove(pos);
        }
    }

    pub fn begin(&self, user: &str, kind: &str, session_id: Option<&str>, label: &str) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = format!("job_{}", inner.next_id);
        inner.next_id += 1;
        let jobs = inner.jobs.entry(user.to_string()).or_default();
        Self::prune(jobs, crate::db::now_ms());
        jobs.push(Job {
            id: id.clone(),
            kind: kind.to_string(),
            session_id: session_id.map(str::to_string),
            label: label.to_string(),
            status: "running".to_string(),
            started_at: crate::db::now_ms(),
            ended_at: None,
        });
        Self::prune(jobs, crate::db::now_ms());
        id
    }

    pub fn finish(&self, id: &str, status: &str) {
        let status = if status == "failed" {
            "failed"
        } else {
            "finished"
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for jobs in inner.jobs.values_mut() {
            for job in jobs.iter_mut() {
                if job.id == id {
                    job.status = status.to_string();
                    job.ended_at = Some(crate::db::now_ms());
                    return;
                }
            }
        }
    }

    pub fn list(&self, user: &str, limit: usize) -> Vec<Job> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(jobs) = inner.jobs.get_mut(user) else {
            return Vec::new();
        };
        Self::prune(jobs, crate::db::now_ms());
        jobs.iter().rev().take(limit).cloned().collect()
    }
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_finish_list_newest_first() {
        let registry = JobRegistry::new();
        let first = registry.begin("alice", "turn", Some("ses_1"), "one");
        let second = registry.begin("alice", "turn", None, "two");
        registry.finish(&first, "finished");
        let jobs = registry.list("alice", 10);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].id, second);
        assert_eq!(jobs[1].status, "finished");
        assert!(jobs[1].ended_at.is_some());
        assert!(registry.list("bob", 10).is_empty());
    }
}
