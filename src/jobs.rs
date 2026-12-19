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
    /// Bounded failure metadata (#101): a stable code plus a redacted,
    /// capped message. Never prompt/message/output content.
    pub error: Option<JobError>,
    /// Base names of files the job produced (#101), bounded and deduped.
    pub result_files: Vec<String>,
    /// Bounded state timeline (#101): oldest entry may be evicted.
    pub timeline: Vec<JobTimelineEntry>,
}

#[derive(Clone, Debug)]
pub struct JobError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct JobTimelineEntry {
    pub at: i64,
    pub state: String,
}

const MAX_JOBS_PER_USER: usize = 200;
const FINISHED_TTL_MS: i64 = 60 * 60 * 1000;
/// Caps for the metadata-only surface (#101).
const MAX_TIMELINE: usize = 8;
const MAX_RESULT_FILES: usize = 16;
const MAX_ERROR_CODE: usize = 40;
const MAX_ERROR_MESSAGE: usize = 200;
const MAX_FILE_NAME: usize = 128;

impl Job {
    /// One job as JSON for `GET /api/jobs`: additive metadata fields (#101),
    /// including the bounded error message.
    pub fn to_value(&self) -> Value {
        let error = self
            .error
            .as_ref()
            .map(|error| json!({"code": error.code, "message": error.message}));
        let timeline: Vec<Value> = self
            .timeline
            .iter()
            .map(|entry| json!({"at": entry.at, "state": entry.state}))
            .collect();
        json!({
            "id": self.id,
            "kind": self.kind,
            "sessionId": self.session_id,
            "label": self.label,
            "status": self.status,
            "startedAt": self.started_at,
            "endedAt": self.ended_at,
            "error": error,
            "resultFiles": self.result_files,
            "timeline": timeline,
        })
    }

    /// Event payload (#101): the documented event shape keeps `jobId` and is
    /// ids/codes-metadata only — never a free-text error message (matching
    /// the `run.failed` contract, which never puts error text on the bus).
    fn event_data(&self) -> Value {
        let mut value = self.to_value();
        if let Some(object) = value.as_object_mut() {
            let id = object.get("id").cloned().unwrap_or(Value::Null);
            object.insert("jobId".to_string(), id);
            object.remove("id");
            object.insert(
                "error".to_string(),
                self.error
                    .as_ref()
                    .map(|error| json!({"code": error.code}))
                    .unwrap_or(Value::Null),
            );
        }
        value
    }
}

struct RegistryInner {
    jobs: HashMap<String, Vec<Job>>,
    next_id: u64,
}

pub struct JobRegistry {
    inner: Mutex<RegistryInner>,
    events: Option<Arc<EventBus>>,
}

fn job_event_data(job: &Job) -> Value {
    job.event_data()
}

/// One-line, bounded error text: whitespace collapsed, URLs redacted and
/// hard-capped. Error strings already shown to the owner may still carry a
/// transport URL, so it never reaches the metadata-only job surface.
fn bounded_error_message(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        let redact = word.contains("http://") || word.contains("https://");
        let part = if redact { "[url]" } else { word };
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
        if out.chars().count() >= MAX_ERROR_MESSAGE {
            break;
        }
    }
    out.chars().take(MAX_ERROR_MESSAGE).collect()
}

fn bounded_error_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(MAX_ERROR_CODE)
        .collect()
}

/// Base name only, controls stripped and capped: a job reports file names,
/// never paths or content.
fn bounded_file_name(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FILE_NAME)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn push_result_file(job: &mut Job, name: &str) -> bool {
    if job.result_files.len() >= MAX_RESULT_FILES
        || job.result_files.iter().any(|existing| existing == name)
    {
        return false;
    }
    job.result_files.push(name.to_string());
    true
}

fn push_timeline(job: &mut Job, at: i64, state: &str) {
    job.timeline.push(JobTimelineEntry {
        at,
        state: state.to_string(),
    });
    if job.timeline.len() > MAX_TIMELINE {
        let overflow = job.timeline.len() - MAX_TIMELINE;
        job.timeline.drain(..overflow);
    }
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

    /// Forget an owner's job history on delete: a re-created name must not
    /// list or wait on the old identity's jobs.
    pub fn remove_owner(&self, owner: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .jobs
            .remove(owner);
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
            let now = crate::db::now_ms();
            let job = Job {
                id: id.clone(),
                kind: kind.to_string(),
                session_id: session_id.map(str::to_string),
                label: label.to_string(),
                status: "running".to_string(),
                started_at: now,
                ended_at: None,
                error: None,
                result_files: Vec::new(),
                timeline: vec![JobTimelineEntry {
                    at: now,
                    state: "running".to_string(),
                }],
            };
            jobs.push(job.clone());
            Self::prune(jobs, crate::db::now_ms());
            (id, job)
        };
        self.publish(user, "job.started", &job);
        id
    }

    pub fn finish(&self, id: &str, status: &str) {
        self.settle(id, status, None)
    }

    /// Settle a failed job with bounded, redacted error metadata (#101).
    pub fn fail(&self, id: &str, code: &str, message: &str) {
        self.settle(id, "failed", Some((code, message)))
    }

    /// Attach one produced file name (base name only, bounded, deduped).
    pub fn add_result_file(&self, id: &str, name: &str) {
        let Some(name) = bounded_file_name(name) else {
            return;
        };
        let changed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut changed = None;
            'outer: for (owner, jobs) in inner.jobs.iter_mut() {
                for job in jobs.iter_mut() {
                    if job.id == id {
                        if push_result_file(job, &name) {
                            changed = Some((owner.clone(), job.clone()));
                        }
                        break 'outer;
                    }
                }
            }
            changed
        };
        if let Some((owner, job)) = changed {
            self.publish(&owner, "job.updated", &job);
        }
    }

    /// Attach a produced file to the running job of this owner/session. The
    /// agent tool loop calls this after a successful `write_file`/`edit_file`
    /// so `resultFiles` has a production writer. Names only, bounded.
    pub fn add_result_file_for_session(&self, user: &str, session_id: &str, name: &str) {
        let Some(name) = bounded_file_name(name) else {
            return;
        };
        let changed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(jobs) = inner.jobs.get_mut(user) else {
                return;
            };
            let mut changed = None;
            for job in jobs.iter_mut() {
                if job.status == "running" && job.session_id.as_deref() == Some(session_id) {
                    if push_result_file(job, &name) {
                        changed = Some(job.clone());
                    }
                    break;
                }
            }
            changed
        };
        if let Some(job) = changed {
            self.publish(user, "job.updated", &job);
        }
    }

    fn settle(&self, id: &str, status: &str, error: Option<(&str, &str)>) {
        let status = if status == "failed" {
            "failed"
        } else {
            "finished"
        };
        let now = crate::db::now_ms();
        let changed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut changed = None;
            'outer: for (owner, jobs) in inner.jobs.iter_mut() {
                for job in jobs.iter_mut() {
                    if job.id == id {
                        job.status = status.to_string();
                        job.ended_at = Some(now);
                        push_timeline(job, now, status);
                        if let Some((code, message)) = error {
                            job.error = Some(JobError {
                                code: bounded_error_code(code),
                                message: bounded_error_message(message),
                            });
                        }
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

    #[test]
    fn remove_owner_forgets_jobs() {
        let registry = JobRegistry::new();
        registry.begin("alice", "turn", None, "one");
        registry.begin("bob", "turn", None, "two");
        registry.remove_owner("alice");
        assert!(registry.list("alice", 10).is_empty());
        assert_eq!(registry.list("bob", 10).len(), 1);
    }

    #[test]
    fn failure_and_file_metadata_is_bounded_and_redacted() {
        let registry = JobRegistry::new();
        let id = registry.begin("alice", "turn", Some("ses_1"), "general");
        registry.add_result_file(&id, "/home/alice/secret/report.txt");
        registry.add_result_file(&id, "/home/alice/secret/report.txt");
        for index in 0..40 {
            registry.add_result_file(&id, &format!("file-{index}.txt"));
        }
        let long = format!(
            "provider error at https://api.example.com/v1?key=MARKER {}",
            "x".repeat(500)
        );
        registry.fail(&id, "turn_failed", &long);
        let jobs = registry.list("alice", 10);
        let job = &jobs[0];
        assert_eq!(job.status, "failed");
        let error = job.error.as_ref().unwrap();
        assert_eq!(error.code, "turn_failed");
        assert!(error.message.chars().count() <= 200);
        assert!(!error.message.contains("https://"), "{}", error.message);
        assert!(error.message.contains("[url]"), "{}", error.message);
        assert_eq!(job.result_files[0], "report.txt");
        assert_eq!(job.result_files.len(), 16);
        assert_eq!(job.timeline.first().unwrap().state, "running");
        assert_eq!(job.timeline.last().unwrap().state, "failed");
        assert!(registry.list("bob", 10).is_empty());
    }

    #[test]
    fn event_payload_keeps_job_id_and_adds_metadata() {
        let events = Arc::new(EventBus::new());
        let subscription = events.try_subscribe("alice", None).unwrap();
        let registry = JobRegistry::with_events(events);
        let id = registry.begin("alice", "turn", Some("ses_1"), "general");
        registry.fail(&id, "turn_failed", "boom at https://host/secret");
        let mut values = Vec::new();
        while let Ok(event) = subscription
            .rx
            .recv_timeout(std::time::Duration::from_millis(50))
        {
            values.push((*event).clone());
        }
        let finished = values
            .iter()
            .find(|event| event["type"] == "job.finished")
            .expect("job.finished event");
        assert_eq!(finished["data"]["jobId"], id.as_str());
        assert!(finished["data"].get("id").is_none());
        assert_eq!(finished["data"]["error"]["code"], "turn_failed");
        assert!(
            finished["data"]["error"].get("message").is_none(),
            "event error must carry the code only: {finished}"
        );
        assert_eq!(finished["data"]["timeline"].as_array().unwrap().len(), 2);
        let text = finished.to_string();
        assert!(
            !text.contains("https://") && !text.contains("boom") && !text.contains("secret"),
            "{text}"
        );
    }

    #[test]
    fn result_files_attach_to_the_running_session_job() {
        let events = Arc::new(EventBus::new());
        let subscription = events.try_subscribe("alice", None).unwrap();
        let registry = JobRegistry::with_events(events);
        let id = registry.begin("alice", "turn", Some("ses_1"), "general");
        registry.add_result_file_for_session("alice", "ses_1", "/workspace/out/report.txt");
        registry.add_result_file_for_session("alice", "ses_1", "report.txt");
        registry.add_result_file_for_session("bob", "ses_1", "other.txt");
        let jobs = registry.list("alice", 10);
        assert_eq!(jobs[0].result_files, vec!["report.txt".to_string()]);
        assert!(registry.list("bob", 10).is_empty());
        let mut updates = Vec::new();
        while let Ok(event) = subscription
            .rx
            .recv_timeout(std::time::Duration::from_millis(20))
        {
            if event["type"] == "job.updated" {
                updates.push((*event).clone());
            }
        }
        assert_eq!(updates.len(), 1, "{updates:?}");
        assert_eq!(updates[0]["data"]["jobId"], id.as_str());
        assert_eq!(updates[0]["data"]["resultFiles"][0], "report.txt");
    }
}
