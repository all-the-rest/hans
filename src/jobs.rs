//! In-memory registry of background jobs (turns, subagents, automations).
//! Lifecycle events `job.started|updated|finished` go to the owner-scoped
//! event bus with metadata only (never prompt/message/output content).

use crate::events::EventBus;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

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
    events: Option<Arc<EventBus>>,
}

fn job_event_data(job: &Job) -> Value {
    json!({
        "jobId": job.id,
        "kind": job.kind,
        "sessionId": job.session_id,
        "label": job.label,
        "status": job.status,
        "startedAt": job.started_at,
        "endedAt": job.ended_at,
    })
}

impl JobRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RegistryInner {
                jobs: HashMap::new(),
                next_id: 1,
            }),
            events: None,
        }
    }

    /// Registry wired to the owner-scoped event bus (`GET /api/events`).
    pub fn with_events(events: Arc<EventBus>) -> Self {
        let mut registry = Self::new();
        registry.events = Some(events);
        registry
    }

    fn publish(&self, owner: &str, ty: &str, job: &Job) {
        if let Some(events) = &self.events {
            events.publish(owner, ty, job_event_data(job));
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
        let (id, job) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let id = format!("job_{}", inner.next_id);
            inner.next_id += 1;
            let jobs = inner.jobs.entry(user.to_string()).or_default();
            Self::prune(jobs, crate::db::now_ms());
            let job = Job {
                id: id.clone(),
                kind: kind.to_string(),
                session_id: session_id.map(str::to_string),
                label: label.to_string(),
                status: "running".to_string(),
                started_at: crate::db::now_ms(),
                ended_at: None,
            };
            jobs.push(job.clone());
            Self::prune(jobs, crate::db::now_ms());
            (id, job)
        };
        self.publish(user, "job.started", &job);
        id
    }

    pub fn finish(&self, id: &str, status: &str) {
        let status = if status == "failed" {
            "failed"
        } else {
            "finished"
        };
        let changed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut changed = None;
            'outer: for (owner, jobs) in inner.jobs.iter_mut() {
                for job in jobs.iter_mut() {
                    if job.id == id {
                        job.status = status.to_string();
                        job.ended_at = Some(crate::db::now_ms());
                        changed = Some((owner.clone(), job.clone()));
                        break 'outer;
                    }
                }
            }
            changed
        };
        if let Some((owner, job)) = changed {
            self.publish(&owner, "job.updated", &job);
            self.publish(&owner, "job.finished", &job);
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
