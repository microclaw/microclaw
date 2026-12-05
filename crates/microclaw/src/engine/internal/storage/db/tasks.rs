use super::*;

#[derive(Debug, Clone)]
pub struct TaskRunLog {
    pub id: i64,
    pub task_id: i64,
    pub chat_id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: i64,
    pub success: bool,
    pub result_summary: Option<String>,
    /// `running` while the run is in flight, then exactly one of
    /// `succeeded` / `failed`.
    pub status: String,
    /// `none` (nothing to send), `pending` (queued in the outbox),
    /// `delivered` or `delivery_failed`.
    pub delivery_status: String,
    /// Outbox delivery the reply was queued as, when it was queued.
    pub delivery_id: Option<String>,
    pub error: Option<String>,
    /// `agent` or `exec`.
    pub kind: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub llm_requests: i64,
}

/// Task kind: an LLM turn over the stored prompt.
pub const TASK_KIND_AGENT: &str = "agent";
/// Task kind: the stored command runs through the shell tool, no LLM call.
pub const TASK_KIND_EXEC: &str = "exec";

/// Final state of one scheduled run, written by [`Database::finish_task_run`].
#[derive(Debug, Clone, Default)]
pub struct TaskRunOutcome {
    pub success: bool,
    pub result_summary: Option<String>,
    pub error: Option<String>,
    /// `none`, `pending`, `delivered` or `delivery_failed`.
    pub delivery_status: String,
    pub delivery_id: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub llm_requests: i64,
}

/// A run whose queued reply reached a final outbox state.
#[derive(Debug, Clone)]
pub struct TaskRunDeliveryChange {
    pub run_id: i64,
    pub task_id: i64,
    pub chat_id: i64,
    pub delivered: bool,
    pub last_error: Option<String>,
}

/// What to tell the chat after a failed run (see [`Database::record_task_failure`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureNotice {
    /// First failure since the task last worked: notify now.
    First,
    /// Still failing and the quiet period is over: one notice covering
    /// `failures` runs since the previous notice.
    Repeat { failures: i64 },
    /// Still failing, a notice went out recently: stay quiet.
    Suppressed,
}

#[derive(Debug, Clone)]
pub struct ScheduledTask {
    pub id: i64,
    pub chat_id: i64,
    pub prompt: String,
    pub schedule_type: String,  // "cron" or "once"
    pub schedule_value: String, // cron expression or ISO timestamp
    pub timezone: String,       // IANA timezone; empty means "use app default"
    pub next_run: String,       // ISO timestamp
    pub last_run: Option<String>,
    pub status: String, // "active", "paused", "completed", "cancelled"
    pub created_at: String,
    /// Optional completion contract: JSON array of exit criteria, verified
    /// after each run (see src/completion_contract.rs).
    pub exit_criteria: Option<String>,
    /// Number of times this task has run (success or failure).
    pub run_count: i64,
    /// Retire as `completed` after this many runs. NULL = unlimited.
    pub max_runs: Option<i64>,
    /// Retire as `completed` once the next firing would pass this instant.
    pub not_after: Option<String>,
    /// `agent` (LLM turn over `prompt`) or `exec` (`prompt` is a shell
    /// command run without an LLM call).
    pub kind: String,
    /// Failed runs in a row; 0 after a success.
    pub consecutive_failures: i64,
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskDlqEntry {
    pub id: i64,
    pub task_id: i64,
    pub chat_id: i64,
    pub failed_at: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: i64,
    pub error_summary: Option<String>,
    pub replayed_at: Option<String>,
    pub replay_note: Option<String>,
}

impl Database {
    pub fn create_scheduled_task(
        &self,
        chat_id: i64,
        prompt: &str,
        schedule_type: &str,
        schedule_value: &str,
        next_run: &str,
    ) -> Result<i64, MicroClawError> {
        self.create_scheduled_task_with_timezone(
            chat_id,
            prompt,
            schedule_type,
            schedule_value,
            "",
            next_run,
        )
    }

    pub fn create_scheduled_task_with_timezone(
        &self,
        chat_id: i64,
        prompt: &str,
        schedule_type: &str,
        schedule_value: &str,
        timezone: &str,
        next_run: &str,
    ) -> Result<i64, MicroClawError> {
        self.create_scheduled_task_full(
            chat_id,
            prompt,
            schedule_type,
            schedule_value,
            timezone,
            next_run,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_scheduled_task_full(
        &self,
        chat_id: i64,
        prompt: &str,
        schedule_type: &str,
        schedule_value: &str,
        timezone: &str,
        next_run: &str,
        exit_criteria: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        self.create_scheduled_task_lifecycle(
            chat_id,
            prompt,
            schedule_type,
            schedule_value,
            timezone,
            next_run,
            exit_criteria,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_scheduled_task_lifecycle(
        &self,
        chat_id: i64,
        prompt: &str,
        schedule_type: &str,
        schedule_value: &str,
        timezone: &str,
        next_run: &str,
        exit_criteria: Option<&str>,
        max_runs: Option<i64>,
        not_after: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        self.create_scheduled_task_of_kind(
            TASK_KIND_AGENT,
            chat_id,
            prompt,
            schedule_type,
            schedule_value,
            timezone,
            next_run,
            exit_criteria,
            max_runs,
            not_after,
        )
    }

    /// Create a task of `kind` ([`TASK_KIND_AGENT`] or [`TASK_KIND_EXEC`]).
    /// For an `exec` task `prompt` holds the shell command.
    #[allow(clippy::too_many_arguments)]
    pub fn create_scheduled_task_of_kind(
        &self,
        kind: &str,
        chat_id: i64,
        prompt: &str,
        schedule_type: &str,
        schedule_value: &str,
        timezone: &str,
        next_run: &str,
        exit_criteria: Option<&str>,
        max_runs: Option<i64>,
        not_after: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO scheduled_tasks (chat_id, prompt, schedule_type, schedule_value, timezone, next_run, status, created_at, exit_criteria, max_runs, not_after, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, ?10, ?11)",
            params![
                chat_id,
                prompt,
                schedule_type,
                schedule_value,
                timezone,
                next_run,
                now,
                exit_criteria,
                max_runs,
                not_after,
                kind
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_due_tasks(&self, now: &str) -> Result<Vec<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks
             WHERE status = 'active' AND next_run <= ?1",
        )?;
        let tasks = stmt
            .query_map(params![now], |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(tasks)
    }

    /// The chat's live tasks: `active`, `paused` and `running`. A task is
    /// `running` for the length of its own run; leaving it out made the run
    /// itself see "no tasks" and schedule a second copy (1.8.5).
    pub fn get_tasks_for_chat(&self, chat_id: i64) -> Result<Vec<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks
             WHERE chat_id = ?1 AND status IN ('active', 'paused', 'running')
             ORDER BY id",
        )?;
        let tasks = stmt
            .query_map(params![chat_id], |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(tasks)
    }

    /// List scheduled tasks across all chats for management views.
    /// `status` filters to one status; `None` returns every task. Newest first.
    pub fn list_scheduled_tasks(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks
             WHERE (?1 IS NULL OR status = ?1)
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let tasks = stmt
            .query_map(params![status, limit as i64], |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(tasks)
    }

    pub fn get_task_by_id(&self, task_id: i64) -> Result<Option<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let result = conn.query_row(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks
             WHERE id = ?1",
            params![task_id],
            |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            },
        );
        match result {
            Ok(task) => Ok(Some(task)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Fetch one scheduled task by id regardless of status (management/
    /// detail views and tests need retired tasks too).
    pub fn get_scheduled_task(
        &self,
        task_id: i64,
    ) -> Result<Option<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks WHERE id = ?1",
        )?;
        let task = stmt
            .query_map(params![task_id], |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            })?
            .next()
            .transpose()?;
        Ok(task)
    }

    /// Set a task's status. Making a `running` task `active` is refused
    /// (returns `false`): the scheduler would claim it a second time while
    /// its run is still going; the run itself makes it `active` again.
    pub fn update_task_status(&self, task_id: i64, status: &str) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let rows = conn.execute(
            "UPDATE scheduled_tasks SET status = ?1
             WHERE id = ?2 AND NOT (?1 = 'active' AND status = 'running')",
            params![status, task_id],
        )?;
        Ok(rows > 0)
    }

    pub fn requeue_scheduled_task(
        &self,
        task_id: i64,
        next_run: &str,
    ) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let rows = conn.execute(
            "UPDATE scheduled_tasks
             SET status = 'active', next_run = ?1
             WHERE id = ?2",
            params![next_run, task_id],
        )?;
        Ok(rows > 0)
    }

    pub fn update_task_after_run(
        &self,
        task_id: i64,
        last_run: &str,
        next_run: Option<&str>,
        success: bool,
    ) -> Result<(), MicroClawError> {
        self.update_task_after_run_lifecycle(task_id, last_run, next_run, success, false)
    }

    /// `lifecycle_finished` marks a RECURRING task that just retired on
    /// purpose (max_runs reached / not_after passed): it becomes `completed`
    /// regardless of this run's outcome, so DLQ auto-replay never resurrects
    /// a task whose lifecycle has ended. `run_count` increments on every run.
    pub fn update_task_after_run_lifecycle(
        &self,
        task_id: i64,
        last_run: &str,
        next_run: Option<&str>,
        success: bool,
        lifecycle_finished: bool,
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        match next_run {
            Some(next) => {
                // Recurring task: reschedule and stay active regardless of this
                // run's outcome (a transient failure retries on the next tick).
                // A task paused or cancelled during its own run stays so.
                conn.execute(
                    "UPDATE scheduled_tasks
                     SET last_run = ?1, next_run = ?2,
                         status = CASE WHEN status = 'running' THEN 'active' ELSE status END,
                         run_count = run_count + 1
                     WHERE id = ?3",
                    params![last_run, next, task_id],
                )?;
            }
            None => {
                // One-shot task: reflect the actual outcome. A failed one-shot
                // becomes 'failed' (and is recorded in the DLQ) rather than
                // masquerading as 'completed'. A lifecycle retirement is always
                // 'completed' — the task did all the running it was asked to.
                let status = if lifecycle_finished || success {
                    "completed"
                } else {
                    "failed"
                };
                conn.execute(
                    "UPDATE scheduled_tasks
                     SET last_run = ?1,
                         status = CASE WHEN status = 'cancelled' THEN status ELSE ?2 END,
                         run_count = run_count + 1
                     WHERE id = ?3",
                    params![last_run, status, task_id],
                )?;
            }
        }
        Ok(())
    }

    pub fn recover_running_tasks(&self) -> Result<usize, MicroClawError> {
        let conn = self.lock_conn();
        let rows = conn.execute(
            "UPDATE scheduled_tasks
             SET status = 'active'
             WHERE status = 'running'",
            [],
        )?;
        Ok(rows)
    }

    // --- Task run logs ---

    #[allow(clippy::too_many_arguments)]
    pub fn log_task_run(
        &self,
        task_id: i64,
        chat_id: i64,
        started_at: &str,
        finished_at: &str,
        duration_ms: i64,
        success: bool,
        result_summary: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO task_run_logs (task_id, chat_id, started_at, finished_at, duration_ms, success, result_summary, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                task_id,
                chat_id,
                started_at,
                finished_at,
                duration_ms,
                success as i32,
                result_summary,
                if success { "succeeded" } else { "failed" },
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_task_run_logs(
        &self,
        task_id: i64,
        limit: usize,
    ) -> Result<Vec<TaskRunLog>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, task_id, chat_id, started_at, finished_at, duration_ms, success, result_summary,
                    status, delivery_status, delivery_id, error, kind, input_tokens, output_tokens, llm_requests
             FROM task_run_logs
             WHERE task_id = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let logs = stmt
            .query_map(params![task_id, limit as i64], |row| {
                Ok(TaskRunLog {
                    id: row.get(0)?,
                    task_id: row.get(1)?,
                    chat_id: row.get(2)?,
                    started_at: row.get(3)?,
                    finished_at: row.get(4)?,
                    duration_ms: row.get(5)?,
                    success: row.get::<_, i32>(6)? != 0,
                    result_summary: row.get(7)?,
                    status: row.get(8)?,
                    delivery_status: row.get(9)?,
                    delivery_id: row.get(10)?,
                    error: row.get(11)?,
                    kind: row.get(12)?,
                    input_tokens: row.get(13)?,
                    output_tokens: row.get(14)?,
                    llm_requests: row.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(logs)
    }

    pub fn get_task_run_summary_since(
        &self,
        since: Option<&str>,
    ) -> Result<(i64, i64), MicroClawError> {
        let conn = self.lock_conn();
        if let Some(since) = since {
            let (total, success): (i64, i64) = conn.query_row(
                "SELECT
                    COUNT(*) AS total_runs,
                    COALESCE(SUM(CASE WHEN success != 0 THEN 1 ELSE 0 END), 0) AS success_runs
                 FROM task_run_logs
                 WHERE started_at >= ?1",
                params![since],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok((total, success))
        } else {
            let (total, success): (i64, i64) = conn.query_row(
                "SELECT
                    COUNT(*) AS total_runs,
                    COALESCE(SUM(CASE WHEN success != 0 THEN 1 ELSE 0 END), 0) AS success_runs
                 FROM task_run_logs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok((total, success))
        }
    }

    pub fn insert_scheduled_task_dlq(
        &self,
        task_id: i64,
        chat_id: i64,
        started_at: &str,
        finished_at: &str,
        duration_ms: i64,
        error_summary: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let failed_at = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO scheduled_task_dlq (
                task_id, chat_id, failed_at, started_at, finished_at, duration_ms, error_summary
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                task_id,
                chat_id,
                failed_at,
                started_at,
                finished_at,
                duration_ms,
                error_summary
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_scheduled_task_dlq(
        &self,
        chat_id: Option<i64>,
        task_id: Option<i64>,
        include_replayed: bool,
        limit: usize,
    ) -> Result<Vec<ScheduledTaskDlqEntry>, MicroClawError> {
        let conn = self.lock_conn();
        let replay_filter = if include_replayed {
            ""
        } else {
            " AND replayed_at IS NULL"
        };
        let mapper = |row: &rusqlite::Row<'_>| {
            Ok(ScheduledTaskDlqEntry {
                id: row.get(0)?,
                task_id: row.get(1)?,
                chat_id: row.get(2)?,
                failed_at: row.get(3)?,
                started_at: row.get(4)?,
                finished_at: row.get(5)?,
                duration_ms: row.get(6)?,
                error_summary: row.get(7)?,
                replayed_at: row.get(8)?,
                replay_note: row.get(9)?,
            })
        };
        let query = match (chat_id, task_id) {
            (Some(_), Some(_)) => format!(
                "SELECT id, task_id, chat_id, failed_at, started_at, finished_at, duration_ms,
                        error_summary, replayed_at, replay_note
                 FROM scheduled_task_dlq
                 WHERE chat_id = ?1 AND task_id = ?2{replay_filter}
                 ORDER BY failed_at DESC LIMIT ?3"
            ),
            (Some(_), None) => format!(
                "SELECT id, task_id, chat_id, failed_at, started_at, finished_at, duration_ms,
                        error_summary, replayed_at, replay_note
                 FROM scheduled_task_dlq
                 WHERE chat_id = ?1{replay_filter}
                 ORDER BY failed_at DESC LIMIT ?2"
            ),
            (None, Some(_)) => format!(
                "SELECT id, task_id, chat_id, failed_at, started_at, finished_at, duration_ms,
                        error_summary, replayed_at, replay_note
                 FROM scheduled_task_dlq
                 WHERE task_id = ?1{replay_filter}
                 ORDER BY failed_at DESC LIMIT ?2"
            ),
            (None, None) => format!(
                "SELECT id, task_id, chat_id, failed_at, started_at, finished_at, duration_ms,
                        error_summary, replayed_at, replay_note
                 FROM scheduled_task_dlq
                 WHERE 1=1{replay_filter}
                 ORDER BY failed_at DESC LIMIT ?1"
            ),
        };
        let mut stmt = conn.prepare(&query)?;
        match (chat_id, task_id) {
            (Some(c), Some(t)) => stmt
                .query_map(params![c, t, limit as i64], mapper)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(Into::into),
            (Some(c), None) => stmt
                .query_map(params![c, limit as i64], mapper)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(Into::into),
            (None, Some(t)) => stmt
                .query_map(params![t, limit as i64], mapper)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(Into::into),
            (None, None) => stmt
                .query_map(params![limit as i64], mapper)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(Into::into),
        }
    }

    pub fn mark_scheduled_task_dlq_replayed(
        &self,
        dlq_id: i64,
        note: Option<&str>,
    ) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let replayed_at = chrono::Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE scheduled_task_dlq
             SET replayed_at = ?1, replay_note = ?2
             WHERE id = ?3",
            params![replayed_at, note, dlq_id],
        )?;
        Ok(rows > 0)
    }

    pub fn delete_task(&self, task_id: i64) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let rows = conn.execute(
            "DELETE FROM scheduled_tasks WHERE id = ?1",
            params![task_id],
        )?;
        Ok(rows > 0)
    }

    // --- Sessions ---

    /// Exact depth of the scheduled-task dead-letter queue (unlike
    /// `list_scheduled_task_dlq`, this is not clamped by a LIMIT).
    pub fn count_scheduled_task_dlq(&self, include_replayed: bool) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let replay_filter = if include_replayed {
            ""
        } else {
            " WHERE replayed_at IS NULL"
        };
        let count: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM scheduled_task_dlq{replay_filter}"),
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }
}

impl Database {
    pub fn claim_due_tasks(
        &self,
        now: &str,
        limit: usize,
    ) -> Result<Vec<ScheduledTask>, MicroClawError> {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;

        let mut stmt = tx.prepare(
            "SELECT id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, exit_criteria, run_count, max_runs, not_after, kind, consecutive_failures
             FROM scheduled_tasks
             WHERE status = 'active' AND next_run <= ?1
             ORDER BY next_run ASC, id ASC
             LIMIT ?2",
        )?;
        let candidates = stmt
            .query_map(params![now, limit as i64], |row| {
                Ok(ScheduledTask {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    prompt: row.get(2)?,
                    schedule_type: row.get(3)?,
                    schedule_value: row.get(4)?,
                    timezone: row.get(5)?,
                    next_run: row.get(6)?,
                    last_run: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                    exit_criteria: row.get(10)?,
                    run_count: row.get(11)?,
                    max_runs: row.get(12)?,
                    not_after: row.get(13)?,
                    kind: row.get(14)?,
                    consecutive_failures: row.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut claimed = Vec::new();
        for task in candidates {
            let rows = tx.execute(
                "UPDATE scheduled_tasks
                 SET status = 'running'
                 WHERE id = ?1 AND status = 'active' AND next_run <= ?2",
                params![task.id, now],
            )?;
            if rows > 0 {
                let mut claimed_task = task;
                claimed_task.status = "running".to_string();
                claimed.push(claimed_task);
            }
        }

        tx.commit()?;
        Ok(claimed)
    }
}

/// Minimum quiet time between two failure notices for one task.
pub const FAILURE_NOTICE_INTERVAL_SECS: i64 = 3600;

impl Database {
    /// Open a run record in state `running`. Every scheduled run starts here
    /// so a crash mid-run leaves a row that startup recovery can close.
    pub fn start_task_run(
        &self,
        task_id: i64,
        chat_id: i64,
        kind: &str,
        started_at: &str,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO task_run_logs
                (task_id, chat_id, started_at, finished_at, duration_ms, success, status, kind)
             VALUES (?1, ?2, ?3, ?3, 0, 0, 'running', ?4)",
            params![task_id, chat_id, started_at, kind],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Close a run with its one final state. Only a `running` row is
    /// updated, so a run can never be finished twice.
    pub fn finish_task_run(
        &self,
        run_id: i64,
        finished_at: &str,
        duration_ms: i64,
        outcome: &TaskRunOutcome,
    ) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let delivery_status = if outcome.delivery_status.is_empty() {
            "none"
        } else {
            outcome.delivery_status.as_str()
        };
        let changed = conn.execute(
            "UPDATE task_run_logs
                SET finished_at = ?2, duration_ms = ?3, success = ?4, result_summary = ?5,
                    status = ?6, error = ?7, delivery_status = ?8, delivery_id = ?9,
                    input_tokens = ?10, output_tokens = ?11, llm_requests = ?12
              WHERE id = ?1 AND status = 'running'",
            params![
                run_id,
                finished_at,
                duration_ms,
                outcome.success as i32,
                outcome.result_summary,
                if outcome.success {
                    "succeeded"
                } else {
                    "failed"
                },
                outcome.error,
                delivery_status,
                outcome.delivery_id,
                outcome.input_tokens,
                outcome.output_tokens,
                outcome.llm_requests,
            ],
        )?;
        Ok(changed == 1)
    }

    pub fn get_task_run(&self, run_id: i64) -> Result<Option<TaskRunLog>, MicroClawError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, task_id, chat_id, started_at, finished_at, duration_ms, success, result_summary,
                    status, delivery_status, delivery_id, error, kind, input_tokens, output_tokens, llm_requests
             FROM task_run_logs WHERE id = ?1",
            params![run_id],
            |row| {
                Ok(TaskRunLog {
                    id: row.get(0)?,
                    task_id: row.get(1)?,
                    chat_id: row.get(2)?,
                    started_at: row.get(3)?,
                    finished_at: row.get(4)?,
                    duration_ms: row.get(5)?,
                    success: row.get::<_, i32>(6)? != 0,
                    result_summary: row.get(7)?,
                    status: row.get(8)?,
                    delivery_status: row.get(9)?,
                    delivery_id: row.get(10)?,
                    error: row.get(11)?,
                    kind: row.get(12)?,
                    input_tokens: row.get(13)?,
                    output_tokens: row.get(14)?,
                    llm_requests: row.get(15)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// Close runs a previous process left `running` (crash or restart
    /// mid-run) as `failed`, and return them so the caller can notify.
    pub fn recover_interrupted_task_runs(
        &self,
        now: &str,
    ) -> Result<Vec<TaskRunLog>, MicroClawError> {
        let ids: Vec<i64> = {
            let conn = self.lock_conn();
            let mut stmt =
                conn.prepare("SELECT id FROM task_run_logs WHERE status = 'running' ORDER BY id")?;
            let ids = stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            conn.execute(
                "UPDATE task_run_logs
                    SET status = 'failed', success = 0, finished_at = ?1,
                        error = 'interrupted: the server stopped while this run was in progress',
                        result_summary = 'Interrupted by a restart'
                  WHERE status = 'running'",
                params![now],
            )?;
            ids
        };
        let mut runs = Vec::new();
        for id in ids {
            if let Some(run) = self.get_task_run(id)? {
                runs.push(run);
            }
        }
        Ok(runs)
    }

    /// Highest `llm_usage_logs.id`, taken before a run so the run's usage can
    /// be summed afterwards.
    pub fn llm_usage_watermark(&self) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        Ok(conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM llm_usage_logs",
            [],
            |row| row.get(0),
        )?)
    }

    /// `(input_tokens, output_tokens, requests)` logged for `chat_id` after
    /// `watermark`.
    pub fn llm_usage_since_watermark(
        &self,
        chat_id: i64,
        watermark: i64,
    ) -> Result<(i64, i64, i64), MicroClawError> {
        let conn = self.lock_conn();
        Ok(conn.query_row(
            "SELECT COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COUNT(*)
               FROM llm_usage_logs WHERE chat_id = ?1 AND id > ?2",
            params![chat_id, watermark],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }

    /// Count a failed run and decide whether the chat should hear about it:
    /// the first failure always, then at most one notice per
    /// [`FAILURE_NOTICE_INTERVAL_SECS`] carrying the number of failures since
    /// the previous notice.
    pub fn record_task_failure(
        &self,
        task_id: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<FailureNotice, MicroClawError> {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let row: Option<(i64, i64, Option<String>)> = tx
            .query_row(
                "SELECT consecutive_failures, failures_since_notice, last_failure_notice_at
                   FROM scheduled_tasks WHERE id = ?1",
                params![task_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((consecutive, since_notice, last_notice)) = row else {
            // Task row is gone (deleted mid-run): still worth one notice.
            return Ok(FailureNotice::First);
        };
        let pending = since_notice + 1;
        let last_notice = last_notice
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc));
        let notice = if consecutive == 0 {
            FailureNotice::First
        } else {
            match last_notice {
                Some(at) if (now - at).num_seconds() < FAILURE_NOTICE_INTERVAL_SECS => {
                    FailureNotice::Suppressed
                }
                _ => FailureNotice::Repeat { failures: pending },
            }
        };
        if notice == FailureNotice::Suppressed {
            tx.execute(
                "UPDATE scheduled_tasks
                    SET consecutive_failures = consecutive_failures + 1,
                        failures_since_notice = ?2
                  WHERE id = ?1",
                params![task_id, pending],
            )?;
        } else {
            tx.execute(
                "UPDATE scheduled_tasks
                    SET consecutive_failures = consecutive_failures + 1,
                        failures_since_notice = 0, last_failure_notice_at = ?2
                  WHERE id = ?1",
                params![task_id, now.to_rfc3339()],
            )?;
        }
        tx.commit()?;
        Ok(notice)
    }

    /// Reset the failure counters after a successful run. Returns how many
    /// runs had failed in a row (0 = the task was healthy; no notice needed).
    pub fn record_task_recovery(&self, task_id: i64) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let previous: i64 = conn
            .query_row(
                "SELECT consecutive_failures FROM scheduled_tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if previous > 0 {
            conn.execute(
                "UPDATE scheduled_tasks
                    SET consecutive_failures = 0, failures_since_notice = 0,
                        last_failure_notice_at = NULL
                  WHERE id = ?1",
                params![task_id],
            )?;
        }
        Ok(previous)
    }

    /// Whether a scheduled run is waiting on this outbox delivery (its
    /// outcome is then reported as a task notice).
    pub fn delivery_belongs_to_task_run(&self, delivery_id: &str) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM task_run_logs WHERE delivery_id = ?1",
            params![delivery_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Move runs whose queued reply reached a final outbox state from
    /// `pending` to `delivered` / `delivery_failed`, and return them.
    pub fn sync_task_run_deliveries(&self) -> Result<Vec<TaskRunDeliveryChange>, MicroClawError> {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let changes: Vec<TaskRunDeliveryChange> = {
            let mut stmt = tx.prepare(
                "SELECT r.id, r.task_id, r.chat_id, d.status,
                        (SELECT c.last_error FROM outbound_delivery_chunks c
                          WHERE c.delivery_id = d.delivery_id AND c.last_error IS NOT NULL
                          ORDER BY c.id DESC LIMIT 1)
                   FROM task_run_logs r
                   JOIN outbound_deliveries d ON d.delivery_id = r.delivery_id
                  WHERE r.delivery_status = 'pending' AND d.status IN ('delivered', 'failed')",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(TaskRunDeliveryChange {
                        run_id: row.get(0)?,
                        task_id: row.get(1)?,
                        chat_id: row.get(2)?,
                        delivered: row.get::<_, String>(3)? == "delivered",
                        last_error: row.get(4)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for change in &changes {
            tx.execute(
                "UPDATE task_run_logs SET delivery_status = ?2 WHERE id = ?1",
                params![
                    change.run_id,
                    if change.delivered {
                        "delivered"
                    } else {
                        "delivery_failed"
                    }
                ],
            )?;
        }
        tx.commit()?;
        Ok(changes)
    }

    /// Change a task's prompt/command, schedule or limits. `None` leaves a
    /// field as it is. Returns `false` when the task does not exist.
    #[allow(clippy::too_many_arguments)]
    pub fn update_scheduled_task(
        &self,
        task_id: i64,
        prompt: Option<&str>,
        schedule: Option<(&str, &str, &str)>,
        timezone: Option<&str>,
        max_runs: Option<Option<i64>>,
        not_after: Option<Option<&str>>,
    ) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT id FROM scheduled_tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Ok(false);
        }
        if let Some(prompt) = prompt {
            tx.execute(
                "UPDATE scheduled_tasks SET prompt = ?2 WHERE id = ?1",
                params![task_id, prompt],
            )?;
        }
        if let Some((schedule_type, schedule_value, next_run)) = schedule {
            tx.execute(
                "UPDATE scheduled_tasks
                    SET schedule_type = ?2, schedule_value = ?3, next_run = ?4
                  WHERE id = ?1",
                params![task_id, schedule_type, schedule_value, next_run],
            )?;
        }
        if let Some(timezone) = timezone {
            tx.execute(
                "UPDATE scheduled_tasks SET timezone = ?2 WHERE id = ?1",
                params![task_id, timezone],
            )?;
        }
        if let Some(max_runs) = max_runs {
            tx.execute(
                "UPDATE scheduled_tasks SET max_runs = ?2 WHERE id = ?1",
                params![task_id, max_runs],
            )?;
        }
        if let Some(not_after) = not_after {
            tx.execute(
                "UPDATE scheduled_tasks SET not_after = ?2 WHERE id = ?1",
                params![task_id, not_after],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }
}

/// Who created a scheduled task, for the per-sender tool policy of its
/// unattended runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskCreator {
    /// Platform sender id, when the task came from a chat message.
    pub sender_id: Option<String>,
    /// `Some(false)`: created by a non-operator, so its runs may not use
    /// high-risk tools. `None`: unknown (created before 1.1, or by the
    /// operator console).
    pub operator: Option<bool>,
}

impl Database {
    /// Record who created a task (see [`TaskCreator`]).
    pub fn set_task_creator(
        &self,
        task_id: i64,
        creator: &TaskCreator,
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE scheduled_tasks SET created_by = ?2, created_by_operator = ?3 WHERE id = ?1",
            params![task_id, creator.sender_id, creator.operator.map(i64::from)],
        )?;
        Ok(())
    }

    /// Who created a task; the default (all unknown) when nothing was
    /// recorded or the task does not exist.
    pub fn get_task_creator(&self, task_id: i64) -> Result<TaskCreator, MicroClawError> {
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT created_by, created_by_operator FROM scheduled_tasks WHERE id = ?1",
                params![task_id],
                |row| {
                    Ok(TaskCreator {
                        sender_id: row.get::<_, Option<String>>(0)?,
                        operator: row.get::<_, Option<i64>>(1)?.map(|v| v != 0),
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::*;

    #[test]
    fn task_creator_round_trips() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(
                1,
                "p",
                "once",
                "2030-01-01T00:00:00Z",
                "2030-01-01T00:00:00Z",
            )
            .unwrap();
        assert_eq!(db.get_task_creator(id).unwrap(), TaskCreator::default());
        let creator = TaskCreator {
            sender_id: Some("u-2".into()),
            operator: Some(false),
        };
        db.set_task_creator(id, &creator).unwrap();
        assert_eq!(db.get_task_creator(id).unwrap(), creator);
        cleanup(&dir);
    }

    #[test]
    fn test_create_and_get_scheduled_task() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(
                100,
                "say hello",
                "cron",
                "0 */5 * * * *",
                "2024-06-01T00:05:00Z",
            )
            .unwrap();
        assert!(id > 0);

        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].prompt, "say hello");
        assert_eq!(tasks[0].schedule_type, "cron");
        assert_eq!(tasks[0].status, "active");
        cleanup(&dir);
    }

    #[test]
    fn test_get_due_tasks() {
        let (db, dir) = test_db();
        db.create_scheduled_task(100, "task1", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        db.create_scheduled_task(
            100,
            "task2",
            "once",
            "2099-12-31T00:00:00Z",
            "2099-12-31T00:00:00Z",
        )
        .unwrap();

        // Only task1 is due
        let due = db.get_due_tasks("2024-06-01T00:00:00Z").unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].prompt, "task1");

        // Both are due in the far future
        let due = db.get_due_tasks("2100-01-01T00:00:00Z").unwrap();
        assert_eq!(due.len(), 2);
        cleanup(&dir);
    }

    #[test]
    fn test_get_tasks_for_chat_filters_status() {
        let (db, dir) = test_db();
        let id1 = db
            .create_scheduled_task(
                100,
                "active task",
                "cron",
                "0 * * * * *",
                "2024-01-01T00:00:00Z",
            )
            .unwrap();
        let id2 = db
            .create_scheduled_task(
                100,
                "to cancel",
                "once",
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:00Z",
            )
            .unwrap();
        db.update_task_status(id2, "cancelled").unwrap();

        // Only active/paused tasks should be returned
        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].id, id1);

        // Pause the active one
        db.update_task_status(id1, "paused").unwrap();
        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].status, "paused");
        cleanup(&dir);
    }

    /// 1.8.5: a task disappeared from its chat's list for the length of its
    /// own run, so the run saw "no tasks" and scheduled a second copy.
    #[test]
    fn a_running_task_is_listed_and_keeps_a_pause_or_cancel_made_during_its_run() {
        let (db, dir) = test_db();
        let due = "2024-01-01T00:00:00Z";
        let cron = db
            .create_scheduled_task(100, "daily", "cron", "0 0 8 * * *", due)
            .unwrap();
        let once = db
            .create_scheduled_task(100, "one shot", "once", due, due)
            .unwrap();
        let claimed = db.claim_due_tasks("2024-01-01T00:01:00Z", 10).unwrap();
        assert_eq!(claimed.len(), 2);

        let listed = db.get_tasks_for_chat(100).unwrap();
        assert_eq!(listed.len(), 2, "running tasks are still the chat's tasks");
        assert!(listed.iter().all(|t| t.status == "running"));

        // "Resume" must not re-arm a task whose run is still going.
        assert!(!db.update_task_status(cron, "active").unwrap());
        assert_eq!(db.get_task_by_id(cron).unwrap().unwrap().status, "running");
        assert!(db
            .claim_due_tasks("2024-01-01T00:02:00Z", 10)
            .unwrap()
            .is_empty());

        // Paused and cancelled during the run: the end of the run keeps that.
        assert!(db.update_task_status(cron, "paused").unwrap());
        assert!(db.update_task_status(once, "cancelled").unwrap());
        db.update_task_after_run(
            cron,
            "2024-01-01T00:03:00Z",
            Some("2024-01-02T08:00:00Z"),
            true,
        )
        .unwrap();
        db.update_task_after_run(once, "2024-01-01T00:03:00Z", None, true)
            .unwrap();
        let cron_task = db.get_task_by_id(cron).unwrap().unwrap();
        assert_eq!(cron_task.status, "paused");
        assert_eq!(cron_task.next_run, "2024-01-02T08:00:00Z");
        assert_eq!(cron_task.run_count, 1);
        assert_eq!(
            db.get_task_by_id(once).unwrap().unwrap().status,
            "cancelled"
        );
        cleanup(&dir);
    }

    #[test]
    fn test_update_task_status() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        assert!(db.update_task_status(id, "paused").unwrap());
        assert!(db.update_task_status(id, "active").unwrap());
        assert!(db.update_task_status(id, "cancelled").unwrap());

        // Non-existent task
        assert!(!db.update_task_status(9999, "paused").unwrap());
        cleanup(&dir);
    }

    #[test]
    fn test_requeue_scheduled_task() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        db.update_task_status(id, "paused").unwrap();

        assert!(db
            .requeue_scheduled_task(id, "2099-01-01T00:00:00Z")
            .unwrap());
        let task = db.get_task_by_id(id).unwrap().unwrap();
        assert_eq!(task.status, "active");
        assert_eq!(task.next_run, "2099-01-01T00:00:00Z");

        assert!(!db
            .requeue_scheduled_task(9999, "2099-01-01T00:00:00Z")
            .unwrap());
        cleanup(&dir);
    }

    #[test]
    fn test_update_task_after_run_cron() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        db.update_task_after_run(
            id,
            "2024-01-01T00:01:00Z",
            Some("2024-01-01T00:02:00Z"),
            true,
        )
        .unwrap();

        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert_eq!(tasks[0].last_run.as_deref(), Some("2024-01-01T00:01:00Z"));
        assert_eq!(tasks[0].next_run, "2024-01-01T00:02:00Z");
        assert_eq!(tasks[0].status, "active");
        cleanup(&dir);
    }

    #[test]
    fn test_recover_running_tasks() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(
            db.claim_due_tasks("2024-01-01T00:00:00Z", 10)
                .unwrap()
                .len(),
            1
        );

        let recovered = db.recover_running_tasks().unwrap();
        assert_eq!(recovered, 1);
        let task = db.get_task_by_id(id).unwrap().unwrap();
        assert_eq!(task.status, "active");
        cleanup(&dir);
    }

    #[test]
    fn test_update_task_after_run_one_shot() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(
                100,
                "test",
                "once",
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:00Z",
            )
            .unwrap();

        // One-shot success: no next_run, should mark as completed
        db.update_task_after_run(id, "2024-01-01T00:00:00Z", None, true)
            .unwrap();

        // Should not appear in active/paused list
        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert!(tasks.is_empty());
        assert_eq!(db.get_task_by_id(id).unwrap().unwrap().status, "completed");
        cleanup(&dir);
    }

    #[test]
    fn test_update_task_after_run_one_shot_failure_marked_failed() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(
                100,
                "test",
                "once",
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:00Z",
            )
            .unwrap();

        // A failed one-shot must be recorded as 'failed', not 'completed'.
        db.update_task_after_run(id, "2024-01-01T00:00:00Z", None, false)
            .unwrap();

        assert_eq!(db.get_task_by_id(id).unwrap().unwrap().status, "failed");
        cleanup(&dir);
    }

    #[test]
    fn test_delete_task() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        assert!(db.delete_task(id).unwrap());
        assert!(!db.delete_task(id).unwrap()); // already deleted

        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert!(tasks.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn test_log_task_run() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        let log_id = db
            .log_task_run(
                task_id,
                100,
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:05Z",
                5000,
                true,
                Some("Success"),
            )
            .unwrap();
        assert!(log_id > 0);

        let logs = db.get_task_run_logs(task_id, 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].task_id, task_id);
        assert_eq!(logs[0].duration_ms, 5000);
        assert!(logs[0].success);
        assert_eq!(logs[0].result_summary.as_deref(), Some("Success"));
        cleanup(&dir);
    }

    #[test]
    fn test_get_task_run_logs_ordering_and_limit() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        for i in 0..5 {
            db.log_task_run(
                task_id,
                100,
                &format!("2024-01-01T00:0{i}:00Z"),
                &format!("2024-01-01T00:0{i}:05Z"),
                5000,
                true,
                Some(&format!("Run {i}")),
            )
            .unwrap();
        }

        // Limit to 3, most recent first
        let logs = db.get_task_run_logs(task_id, 3).unwrap();
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].result_summary.as_deref(), Some("Run 4")); // most recent
        assert_eq!(logs[2].result_summary.as_deref(), Some("Run 2"));
        cleanup(&dir);
    }

    #[test]
    fn test_get_task_run_summary_since() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        db.log_task_run(
            task_id,
            100,
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:05Z",
            5000,
            true,
            Some("ok"),
        )
        .unwrap();
        db.log_task_run(
            task_id,
            100,
            "2024-01-01T00:10:00Z",
            "2024-01-01T00:10:05Z",
            5000,
            false,
            Some("fail"),
        )
        .unwrap();

        let (total_all, success_all) = db.get_task_run_summary_since(None).unwrap();
        assert_eq!(total_all, 2);
        assert_eq!(success_all, 1);

        let (total_since, success_since) = db
            .get_task_run_summary_since(Some("2024-01-01T00:05:00Z"))
            .unwrap();
        assert_eq!(total_since, 1);
        assert_eq!(success_since, 0);
        cleanup(&dir);
    }

    #[test]
    fn test_count_scheduled_task_dlq_is_not_limit_clamped() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(db.count_scheduled_task_dlq(false).unwrap(), 0);
        for i in 0..3 {
            db.insert_scheduled_task_dlq(
                task_id,
                100,
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:05Z",
                5000 + i,
                Some("Error: timeout"),
            )
            .unwrap();
        }
        assert_eq!(db.count_scheduled_task_dlq(false).unwrap(), 3);
        assert_eq!(db.count_scheduled_task_dlq(true).unwrap(), 3);
        cleanup(&dir);
    }

    #[test]
    fn test_scheduled_task_dlq_insert_list_and_mark_replayed() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        let dlq_id = db
            .insert_scheduled_task_dlq(
                task_id,
                100,
                "2024-01-01T00:00:00Z",
                "2024-01-01T00:00:05Z",
                5000,
                Some("Error: timeout"),
            )
            .unwrap();
        assert!(dlq_id > 0);

        let pending = db
            .list_scheduled_task_dlq(Some(100), Some(task_id), false, 10)
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].task_id, task_id);
        assert_eq!(pending[0].replayed_at, None);

        assert!(db
            .mark_scheduled_task_dlq_replayed(dlq_id, Some("queued replay"))
            .unwrap());

        let pending_after = db
            .list_scheduled_task_dlq(Some(100), Some(task_id), false, 10)
            .unwrap();
        assert!(pending_after.is_empty());

        let all = db
            .list_scheduled_task_dlq(Some(100), Some(task_id), true, 10)
            .unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].replayed_at.is_some());
        assert_eq!(all[0].replay_note.as_deref(), Some("queued replay"));
        cleanup(&dir);
    }

    #[test]
    fn test_clear_chat_context_removes_session_messages_and_scheduled_tasks() {
        let (db, dir) = test_db();
        db.upsert_chat(100, Some("chat-100"), "private").unwrap();
        db.save_session(100, r#"[{"role":"user","content":"hi"}]"#)
            .unwrap();
        db.store_message(&StoredMessage {
            id: "m1".into(),
            chat_id: 100,
            sender_name: "alice".into(),
            content: "hello".into(),
            is_from_bot: false,
            timestamp: "2024-01-01T00:00:01Z".into(),
        })
        .unwrap();
        db.insert_memory(Some(100), "User likes Rust", "PROFILE")
            .unwrap();
        let task_id = db
            .create_scheduled_task(
                100,
                "daily summary",
                "cron",
                "0 0 8 * * *",
                "2099-01-01T08:00:00Z",
            )
            .unwrap();
        db.log_task_run(
            task_id,
            100,
            "2024-01-01T08:00:00Z",
            "2024-01-01T08:00:01Z",
            1000,
            true,
            Some("ok"),
        )
        .unwrap();
        db.insert_scheduled_task_dlq(
            task_id,
            100,
            "2024-01-01T09:00:00Z",
            "2024-01-01T09:00:01Z",
            1000,
            Some("failure"),
        )
        .unwrap();

        assert!(db.clear_chat_context(100).unwrap());
        assert!(db.load_session(100).unwrap().is_none());
        assert!(db.get_recent_messages(100, 10).unwrap().is_empty());
        assert!(db.get_tasks_for_chat(100).unwrap().is_empty());
        assert!(db.get_task_run_logs(task_id, 10).unwrap().is_empty());
        assert!(db
            .list_scheduled_task_dlq(Some(100), Some(task_id), true, 10)
            .unwrap()
            .is_empty());
        assert!(!db.search_memories(100, "Rust", 10).unwrap().is_empty());
        assert!(db.get_chat_type(100).unwrap().is_some());

        cleanup(&dir);
    }

    #[test]
    fn test_clear_chat_conversation_keeps_scheduled_tasks() {
        let (db, dir) = test_db();
        db.upsert_chat(100, Some("chat-100"), "private").unwrap();
        db.save_session(100, r#"[{"role":"user","content":"hi"}]"#)
            .unwrap();
        db.store_message(&StoredMessage {
            id: "m1".into(),
            chat_id: 100,
            sender_name: "alice".into(),
            content: "hello".into(),
            is_from_bot: false,
            timestamp: "2024-01-01T00:00:01Z".into(),
        })
        .unwrap();
        db.insert_memory(Some(100), "User likes Rust", "PROFILE")
            .unwrap();
        let task_id = db
            .create_scheduled_task(
                100,
                "daily summary",
                "cron",
                "0 0 8 * * *",
                "2099-01-01T08:00:00Z",
            )
            .unwrap();
        db.log_task_run(
            task_id,
            100,
            "2024-01-01T08:00:00Z",
            "2024-01-01T08:00:01Z",
            1000,
            true,
            Some("ok"),
        )
        .unwrap();
        db.insert_scheduled_task_dlq(
            task_id,
            100,
            "2024-01-01T09:00:00Z",
            "2024-01-01T09:00:01Z",
            1000,
            Some("failure"),
        )
        .unwrap();

        assert!(db.clear_chat_conversation(100).unwrap());
        assert!(db.load_session(100).unwrap().is_none());
        assert!(db.get_recent_messages(100, 10).unwrap().is_empty());
        assert_eq!(db.get_tasks_for_chat(100).unwrap().len(), 1);
        assert_eq!(db.get_task_run_logs(task_id, 10).unwrap().len(), 1);
        assert_eq!(
            db.list_scheduled_task_dlq(Some(100), Some(task_id), true, 10)
                .unwrap()
                .len(),
            1
        );
        assert!(!db.search_memories(100, "Rust", 10).unwrap().is_empty());
        assert!(db.get_chat_type(100).unwrap().is_some());

        cleanup(&dir);
    }
}
