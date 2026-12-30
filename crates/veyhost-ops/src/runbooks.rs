//! Runbooks, batch jobs and scheduled execution (issue #26).
//! A runbook is an ordered list of steps; every step pauses for
//! confirmation (the step state machine lives in
//! `veyhost_monitor::fleet::RunbookStep`, reused by the app).
//! This module adds the batch-job queue model (per-host results,
//! cancellation) and the schedule model the app ticker evaluates.
//! Scheduling is client-side only — nothing is installed on the
//! server and a schedule never fires while the app is closed.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchTargetState {
    Queued,
    Running,
    Succeeded,
    Failed,
    /// Host had no live session; reported, never silently skipped
    /// and never auto-connected.
    NotConnected,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchTarget {
    pub host_id: String,
    pub host_name: String,
    pub state: BatchTargetState,
    pub exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchJob {
    pub id: String,
    pub title: String,
    pub command: String,
    pub targets: Vec<BatchTarget>,
    pub cancelled: bool,
}

impl BatchJob {
    pub fn new(id: String, title: String, command: String, hosts: Vec<(String, String)>) -> Self {
        Self {
            id,
            title,
            command,
            targets: hosts
                .into_iter()
                .map(|(host_id, host_name)| BatchTarget {
                    host_id,
                    host_name,
                    state: BatchTargetState::Queued,
                    exit_code: None,
                    detail: String::new(),
                })
                .collect(),
            cancelled: false,
        }
    }

    /// Next queued target index, or `None` when done/cancelled.
    pub fn next_queued(&self) -> Option<usize> {
        if self.cancelled {
            return None;
        }
        self.targets
            .iter()
            .position(|t| t.state == BatchTargetState::Queued)
    }

    pub fn finish(
        &mut self,
        index: usize,
        state: BatchTargetState,
        exit_code: Option<i32>,
        detail: String,
    ) {
        if let Some(target) = self.targets.get_mut(index) {
            target.state = state;
            target.exit_code = exit_code;
            target.detail = detail.chars().take(500).collect();
        }
    }

    /// Cancel: queued targets become Cancelled; a running target
    /// is left to finish (its exec channel is not yanked).
    pub fn cancel(&mut self) {
        self.cancelled = true;
        for target in &mut self.targets {
            if target.state == BatchTargetState::Queued {
                target.state = BatchTargetState::Cancelled;
            }
        }
    }

    pub fn is_done(&self) -> bool {
        self.targets.iter().all(|t| {
            !matches!(
                t.state,
                BatchTargetState::Queued | BatchTargetState::Running
            )
        })
    }

    pub fn summary(&self) -> String {
        let count =
            |state: BatchTargetState| self.targets.iter().filter(|t| t.state == state).count();
        format!(
            "{} succeeded · {} failed · {} not connected · {} cancelled",
            count(BatchTargetState::Succeeded),
            count(BatchTargetState::Failed),
            count(BatchTargetState::NotConnected),
            count(BatchTargetState::Cancelled),
        )
    }
}

/// When a scheduled snippet/runbook fires. Client-side, evaluated
/// by the app ticker against unix time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Schedule {
    /// Every N minutes (minimum 5, enforced in `next_after`).
    Interval { minutes: u32 },
    /// Daily at HH:MM UTC.
    Daily { hour: u8, minute: u8 },
}

impl Schedule {
    /// Next fire time strictly after `after_unix`.
    pub fn next_after(&self, after_unix: i64) -> i64 {
        match *self {
            Schedule::Interval { minutes } => {
                let step = i64::from(minutes.max(5)) * 60;
                (after_unix.div_euclid(step) + 1) * step
            }
            Schedule::Daily { hour, minute } => {
                let day_start = after_unix.div_euclid(86_400) * 86_400;
                let today =
                    day_start + i64::from(hour.min(23)) * 3600 + i64::from(minute.min(59)) * 60;
                if today > after_unix {
                    today
                } else {
                    today + 86_400
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRun {
    pub id: String,
    pub title: String,
    pub command: String,
    pub host_ids: Vec<String>,
    pub schedule: Schedule,
    pub enabled: bool,
    pub last_run_unix: Option<i64>,
}

impl ScheduledRun {
    /// Due when enabled and the next fire time after the last run
    /// (or after creation, passed as `created_unix`) has passed.
    /// A missed window fires once, not once per missed interval.
    pub fn is_due(&self, now_unix: i64, created_unix: i64) -> bool {
        if !self.enabled {
            return false;
        }
        let since = self.last_run_unix.unwrap_or(created_unix);
        self.schedule.next_after(since) <= now_unix
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_job_lifecycle_and_cancel() {
        let mut job = BatchJob::new(
            "j1".into(),
            "uptime".into(),
            "uptime".into(),
            vec![
                ("a".into(), "web".into()),
                ("b".into(), "db".into()),
                ("c".into(), "cache".into()),
            ],
        );
        assert_eq!(job.next_queued(), Some(0));
        job.finish(0, BatchTargetState::Succeeded, Some(0), "ok".into());
        job.finish(1, BatchTargetState::NotConnected, None, "no session".into());
        job.cancel();
        assert_eq!(job.targets[2].state, BatchTargetState::Cancelled);
        assert!(job.is_done());
        assert!(job.summary().contains("1 succeeded"));
    }

    #[test]
    fn schedules_compute_next_fire() {
        let interval = Schedule::Interval { minutes: 30 };
        assert_eq!(interval.next_after(0), 1800);
        assert_eq!(interval.next_after(1800), 3600);
        // Minimum interval is enforced.
        assert_eq!(Schedule::Interval { minutes: 1 }.next_after(0), 300);
        let daily = Schedule::Daily {
            hour: 3,
            minute: 30,
        };
        assert_eq!(daily.next_after(0), 3 * 3600 + 1800);
        assert_eq!(daily.next_after(3 * 3600 + 1800), 86_400 + 3 * 3600 + 1800);
    }

    #[test]
    fn scheduled_run_due_once() {
        let run = ScheduledRun {
            id: "s1".into(),
            title: "check".into(),
            command: "true".into(),
            host_ids: vec!["a".into()],
            schedule: Schedule::Interval { minutes: 60 },
            enabled: true,
            last_run_unix: Some(0),
        };
        assert!(!run.is_due(3599, 0));
        assert!(run.is_due(3600, 0));
        assert!(run.is_due(86_400, 0)); // missed windows: still just due
    }
}
