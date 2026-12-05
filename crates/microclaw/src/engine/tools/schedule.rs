use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{NaiveDateTime, TimeZone, Utc};
use serde_json::json;

use super::{authorize_chat_access, schema_object, Tool, ToolResult};
use crate::engine::internal::channels::channel::enforce_channel_policy;
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::{call_blocking, Database};
use crate::protocol::llm_types::ToolDefinition;

fn compute_next_run(cron_expr: &str, tz_name: &str) -> Result<String, String> {
    let tz: chrono_tz::Tz = tz_name
        .parse()
        .map_err(|_| format!("Invalid timezone: {tz_name}"))?;
    let schedule =
        cron::Schedule::from_str(cron_expr).map_err(|e| format!("Invalid cron expression: {e}"))?;
    let next = schedule
        .upcoming(tz)
        .next()
        .ok_or_else(|| "No upcoming run found for this cron expression".to_string())?;
    Ok(next.with_timezone(&chrono::Utc).to_rfc3339())
}

fn parse_once_schedule_value(
    schedule_value: &str,
    tz_name: &str,
) -> Result<chrono::DateTime<Utc>, String> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(schedule_value) {
        return Ok(dt.with_timezone(&Utc));
    }

    // Be tolerant to common model outputs without explicit timezone.
    let tz: chrono_tz::Tz = tz_name
        .parse()
        .map_err(|_| format!("Invalid timezone: {tz_name}"))?;
    let candidate_formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
    ];
    for fmt in candidate_formats {
        if let Ok(naive) = NaiveDateTime::parse_from_str(schedule_value, fmt) {
            let local = tz.from_local_datetime(&naive).single().ok_or_else(|| {
                format!(
                    "Ambiguous/non-existent local time for timezone {tz_name}: {schedule_value}"
                )
            })?;
            return Ok(local.with_timezone(&Utc));
        }
    }

    Err(
        "Invalid ISO 8601 timestamp for one-time schedule. Use RFC3339, e.g. 2026-02-27T14:25:00+08:00 or 2026-02-27T06:25:00Z."
            .to_string(),
    )
}

/// Models write the day-of-week field the standard cron way (0 or 7 = Sunday,
/// 1 = Monday … 6 = Saturday), but the `cron` crate counts 1 = Sunday … 7 =
/// Saturday, so `* * 1` silently meant Sunday and `* * 0` was refused. Numbers in
/// that field are read the standard way and rewritten as day names, which both
/// agree on. Steps after `/` stay numbers; anything unusual is left as it is.
fn standard_cron_dow(cron_expr: &str) -> String {
    const NAMES: [&str; 8] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];
    let mut fields: Vec<String> = cron_expr.split_whitespace().map(str::to_string).collect();
    if fields.len() < 6 {
        return cron_expr.to_string();
    }
    let dow = &fields[5];
    if !dow.chars().any(|c| c.is_ascii_digit()) {
        return cron_expr.to_string();
    }
    let rewrite = |token: &str| -> Option<String> {
        let (range, step) = match token.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (token, None),
        };
        let range = if range == "*" {
            range.to_string()
        } else {
            range
                .split('-')
                .map(|d| match d.parse::<usize>() {
                    Ok(n) if n <= 7 => Some(NAMES[n].to_string()),
                    Ok(_) => None,
                    Err(_) => Some(d.to_string()),
                })
                .collect::<Option<Vec<_>>>()?
                .join("-")
        };
        Some(match step {
            Some(s) => format!("{range}/{s}"),
            None => range,
        })
    };
    match dow.split(',').map(rewrite).collect::<Option<Vec<_>>>() {
        Some(parts) => {
            fields[5] = parts.join(",");
            fields.join(" ")
        }
        None => cron_expr.to_string(),
    }
}

fn parse_cron_fields(cron_expr: &str) -> Vec<&str> {
    cron_expr.split_whitespace().collect()
}

fn cron_human_hint(cron_expr: &str) -> Option<String> {
    let fields = parse_cron_fields(cron_expr);
    if fields.len() != 6 {
        return None;
    }
    let sec = fields[0];
    let min = fields[1];
    let hour = fields[2];
    let dom = fields[3];
    let month = fields[4];
    let dow = fields[5];

    if sec == "0" && min == "*" && hour == "*" && dom == "*" && month == "*" && dow == "*" {
        return Some("every minute".to_string());
    }

    if sec == "0"
        && min.starts_with("*/")
        && hour == "*"
        && dom == "*"
        && month == "*"
        && dow == "*"
    {
        if let Some(step) = min.strip_prefix("*/") {
            return Some(format!("every {step} minutes"));
        }
    }

    if sec == "0"
        && min.parse::<u32>().is_ok()
        && hour == "*"
        && dom == "*"
        && month == "*"
        && dow == "*"
    {
        return Some(format!("every hour at minute {:0>2}", min));
    }

    if sec == "0"
        && min.parse::<u32>().is_ok()
        && hour.starts_with("*/")
        && dom == "*"
        && month == "*"
        && dow == "*"
    {
        if let Some(step) = hour.strip_prefix("*/") {
            return Some(format!("every {step} hours"));
        }
    }

    if sec == "0"
        && min.parse::<u32>().is_ok()
        && hour.parse::<u32>().is_ok()
        && dom == "*"
        && month == "*"
        && dow == "*"
    {
        return Some(format!("daily at {:0>2}:{:0>2}", hour, min));
    }

    None
}

/// Validate a schedule and compute its first run (UTC, RFC 3339). Shared by
/// the `schedule_task` tool and the task HTTP API so both accept exactly the
/// same schedules.
pub fn first_run_for_schedule(
    schedule_type: &str,
    schedule_value: &str,
    tz_name: &str,
) -> Result<String, String> {
    let next_run = match schedule_type {
        "cron" => compute_next_run(schedule_value, tz_name)?,
        "once" => {
            // Validate and normalize to UTC for consistent SQLite string comparison.
            let mut dt_utc = parse_once_schedule_value(schedule_value, tz_name)?;
            let now = Utc::now();
            if dt_utc <= now {
                let lag = now - dt_utc;
                // Tolerate small scheduling races (e.g. model picks current minute :00 and
                // tool executes a few seconds later) by shifting to the next minute.
                if lag <= chrono::Duration::seconds(59) {
                    dt_utc += chrono::Duration::minutes(1);
                } else {
                    return Err("One-time schedule timestamp must be in the future".into());
                }
            }
            dt_utc.to_rfc3339()
        }
        "random" => match crate::engine::schedule_lifecycle::parse_duration_range(schedule_value) {
            Ok((min, max)) => crate::engine::schedule_lifecycle::sample_random_next(
                Utc::now(),
                min,
                max,
                crate::engine::schedule_lifecycle::random_unit(),
            )
            .to_rfc3339(),
            Err(e) => return Err(e),
        },
        _ => return Err("schedule_type must be 'cron', 'once', or 'random'".into()),
    };
    Ok(next_run)
}

// --- schedule_task ---

/// Whether a `schedule_task` input asks for a direct-exec task (a shell
/// command run on schedule without an LLM call). Such a request is gated
/// like an interactive `bash` call: see `ToolRegistry::execute_with_auth`.
pub fn exec_command_of(input: &serde_json::Value) -> Option<&str> {
    let kind = input.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let command = input
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty());
    match kind {
        "exec" => Some(command.unwrap_or("")),
        "" => command,
        _ => None,
    }
}

pub struct ScheduleTaskTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
    default_timezone: String,
}

impl ScheduleTaskTool {
    pub fn new(
        registry: Arc<ChannelRegistry>,
        db: Arc<Database>,
        default_timezone: String,
    ) -> Self {
        ScheduleTaskTool {
            registry,
            db,
            default_timezone,
        }
    }
}

#[async_trait]
impl Tool for ScheduleTaskTool {
    fn name(&self) -> &str {
        "schedule_task"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "schedule_task".into(),
            description: "Schedule a recurring or one-time task. For recurring tasks, provide a 6-field cron expression (sec min hour dom month dow). For one-time tasks, provide an ISO 8601 timestamp. The bot will execute the prompt at the scheduled time and send the result to this chat. Set kind='exec' with a `command` to run a shell command on schedule instead and post its output without any LLM call (0 tokens); that is approved like a bash call when the task is created.".into(),
            input_schema: schema_object(
                json!({
                    "chat_id": {
                        "type": "integer",
                        "description": "The chat ID where results will be sent"
                    },
                    "prompt": {
                        "type": "string",
                        "description": "The prompt/instruction to execute at the scheduled time (kind 'agent', the default)"
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["agent", "exec"],
                        "description": "'agent' (default): run `prompt` through the model. 'exec': run `command` in the sandboxed shell and post its output, without calling the model."
                    },
                    "command": {
                        "type": "string",
                        "description": "Shell command for kind 'exec' (e.g. 'df -h /'). Runs in the chat working directory under the same sandbox and policies as the bash tool."
                    },
                    "schedule_type": {
                        "type": "string",
                        "enum": ["cron", "once", "random"],
                        "description": "Type of schedule: 'cron' for recurring (6-field: sec min hour dom month dow), 'once' for one-time, 'random' for spontaneous firing at a uniformly random moment inside a duration window after each run (feels like the bot 'just thought of it')"
                    },
                    "schedule_value": {
                        "type": "string",
                        "description": "cron: 6-field expression (e.g. '0 */5 * * * *'; day of week as in standard cron, 0 or 7 = Sunday, 1 = Monday, or names like MON-FRI); once: ISO 8601 timestamp; random: a duration window like '2h..3d', '30m..4h', or '1d..2mo' (units s/m/h/d/w/mo; window between 1 minute and 366 days)"
                    },
                    "timezone": {
                        "type": "string",
                        "description": "Optional IANA timezone name (e.g. 'Asia/Shanghai', 'Europe/London'). Defaults to the chat's timezone (configured_timezone in the turn context). When the user says they live somewhere else, pass their timezone; it is then remembered for this chat."
                    },
                    "max_runs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional: retire the task as completed after it has run this many times (e.g. 'remind me 3 times'). Works with any schedule_type."
                    },
                    "not_after": {
                        "type": "string",
                        "description": "Optional ISO 8601 deadline: the task retires as completed once the next firing would pass this instant (e.g. 'until the end of the month'). Works with any schedule_type."
                    },
                    "exit_criteria": {
                        "type": "array",
                        "maxItems": 8,
                        "description": "Optional completion contract verified after each run: {type:'file_exists', path} | {type:'file_contains', path, needle} | {type:'file_min_bytes', path, min_bytes} | {type:'result_contains', needle} | {type:'command', run, expect_contains?}. Paths are relative to the chat working dir. A run whose contract fails is recorded as failed (one-shot tasks then go to the DLQ and are auto-replayed).",
                        "items": {"type": "object"}
                    }
                }),
                &["chat_id", "schedule_type", "schedule_value"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let chat_id = match input.get("chat_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: chat_id".into()),
        };
        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, chat_id).await
        {
            return ToolResult::error(e);
        }
        let kind = match input.get("kind").and_then(|v| v.as_str()) {
            None | Some("") if exec_command_of(&input).is_some() => {
                crate::engine::internal::storage::db::TASK_KIND_EXEC
            }
            None | Some("") | Some("agent") => {
                crate::engine::internal::storage::db::TASK_KIND_AGENT
            }
            Some("exec") => crate::engine::internal::storage::db::TASK_KIND_EXEC,
            Some(other) => {
                return ToolResult::error(format!("kind must be 'agent' or 'exec', got '{other}'"))
            }
        };
        let is_exec = kind == crate::engine::internal::storage::db::TASK_KIND_EXEC;
        let prompt = if is_exec {
            match exec_command_of(&input).filter(|c| !c.is_empty()) {
                Some(command) => command,
                None => {
                    return ToolResult::error(
                        "Missing required parameter: command (kind 'exec')".into(),
                    )
                }
            }
        } else {
            match input.get("prompt").and_then(|v| v.as_str()) {
                Some(p) if !p.trim().is_empty() => p,
                _ => return ToolResult::error("Missing required parameter: prompt".into()),
            }
        };
        if is_exec && input.get("exit_criteria").is_some_and(|v| !v.is_null()) {
            return ToolResult::error(
                "exit_criteria applies to agent tasks; an exec task succeeds when its command exits 0"
                    .into(),
            );
        }
        let schedule_type = match input.get("schedule_type").and_then(|v| v.as_str()) {
            Some(t) => t,
            None => return ToolResult::error("Missing required parameter: schedule_type".into()),
        };
        let schedule_value = match input.get("schedule_value").and_then(|v| v.as_str()) {
            Some(v) => v,
            None => return ToolResult::error("Missing required parameter: schedule_value".into()),
        };
        let cron_value;
        let schedule_value = if schedule_type == "cron" {
            cron_value = standard_cron_dow(schedule_value);
            cron_value.as_str()
        } else {
            schedule_value
        };
        // Default: the chat's own timezone, else the server's. An explicit
        // timezone in a chat without one is remembered for the chat, so the
        // next reminder and the turn clock use it too.
        let chat_tz = crate::engine::chat_timezone::chat_timezone(&self.db, chat_id);
        let explicit_tz = input
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let mut saved_chat_tz = None;
        if let (Some(tz), None) = (explicit_tz, chat_tz.as_deref()) {
            if let Some(canonical) = crate::engine::chat_timezone::normalize_timezone(tz) {
                if canonical != self.default_timezone
                    && crate::engine::chat_timezone::set_chat_timezone(
                        &self.db,
                        chat_id,
                        Some(&canonical),
                    )
                    .is_ok()
                {
                    saved_chat_tz = Some(canonical);
                }
            }
        }
        let tz_name = explicit_tz
            .or(chat_tz.as_deref())
            .unwrap_or(&self.default_timezone);

        let next_run = match first_run_for_schedule(schedule_type, schedule_value, tz_name) {
            Ok(next_run) => next_run,
            Err(e) => return ToolResult::error(e),
        };

        let max_runs = match input.get("max_runs") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => match v.as_i64() {
                Some(n) if n >= 1 => Some(n),
                _ => return ToolResult::error("max_runs must be a positive integer".into()),
            },
        };
        let not_after = match input.get("not_after").and_then(|v| v.as_str()) {
            None => None,
            Some(raw) => match chrono::DateTime::parse_from_rfc3339(raw) {
                Ok(dt) => {
                    let dt_utc = dt.with_timezone(&Utc);
                    if dt_utc <= Utc::now() {
                        return ToolResult::error("not_after must be in the future".into());
                    }
                    Some(dt_utc.to_rfc3339())
                }
                Err(e) => {
                    return ToolResult::error(format!(
                        "not_after must be an ISO 8601 timestamp (e.g. 2026-08-01T00:00:00Z): {e}"
                    ))
                }
            },
        };

        let exit_criteria = match crate::engine::completion_contract::parse_exit_criteria(
            input.get("exit_criteria"),
        ) {
            Ok(v) => v,
            Err(e) => return ToolResult::error(e),
        };
        let exit_criteria_json = if exit_criteria.is_empty() {
            None
        } else {
            match serde_json::to_string(&exit_criteria) {
                Ok(v) => Some(v),
                Err(e) => return ToolResult::error(format!("Invalid exit_criteria: {e}")),
            }
        };

        let prompt_owned = prompt.to_string();
        let schedule_type_owned = schedule_type.to_string();
        let schedule_value_owned = schedule_value.to_string();
        let tz_name_owned = tz_name.to_string();
        let next_run_owned = next_run.clone();
        let not_after_owned = not_after.clone();
        // Who asked for it: the unattended runs keep the creator's
        // per-sender tool policy (`operators`).
        let creator =
            crate::engine::internal::tool_runtime::runtime::auth_context_from_input(&input)
                .and_then(|auth| {
                    if auth.restricted {
                        Some(crate::engine::internal::storage::db::TaskCreator {
                            sender_id: auth.sender_id,
                            operator: Some(false),
                        })
                    } else {
                        auth.sender_id.map(|sender| {
                            crate::engine::internal::storage::db::TaskCreator {
                                sender_id: Some(sender),
                                operator: Some(true),
                            }
                        })
                    }
                });
        match call_blocking(self.db.clone(), move |db| {
            let id = db.create_scheduled_task_of_kind(
                kind,
                chat_id,
                &prompt_owned,
                &schedule_type_owned,
                &schedule_value_owned,
                &tz_name_owned,
                &next_run_owned,
                exit_criteria_json.as_deref(),
                max_runs,
                not_after_owned.as_deref(),
            )?;
            if let Some(creator) = &creator {
                db.set_task_creator(id, creator)?;
            }
            Ok(id)
        })
        .await
        {
            Ok(id) => {
                let cadence = if schedule_type == "cron" {
                    cron_human_hint(schedule_value)
                } else {
                    None
                };
                let mut message =
                    format!("Task #{id} scheduled (tz: {tz_name}). Next run: {next_run}");
                // The model tells the user when it fires; give it the local
                // date and weekday so it does not convert from UTC itself
                // (late in the evening the UTC date is already tomorrow).
                if let Some(local) = local_time_label(&next_run, tz_name) {
                    message.push_str(&format!(" ({local} local time)"));
                }
                if let Some(tz) = &saved_chat_tz {
                    message.push_str(&format!(
                        "\n{tz} is now this chat's timezone (the user can change it with /timezone)."
                    ));
                }
                if is_exec {
                    message.push_str(
                        "\nKind: exec — the command runs in the sandboxed shell and its output is posted without an LLM call.",
                    );
                }
                if schedule_type == "random" {
                    message.push_str(&format!(
                        "\nSpontaneous cadence: fires at a random moment within {schedule_value} after each run."
                    ));
                }
                if let Some(n) = max_runs {
                    message.push_str(&format!("\nLifecycle: retires after {n} run(s)."));
                }
                if let Some(deadline) = &not_after {
                    message.push_str(&format!("\nLifecycle: retires after {deadline}."));
                }
                if let Some(c) = cadence {
                    message.push_str(&format!("\nCron interpretation: {c}."));
                }
                ToolResult::success(message)
            }
            Err(e) => ToolResult::error(format!("Failed to create task: {e}")),
        }
    }
}

// --- list_tasks ---

pub struct ListTasksTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl ListTasksTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        ListTasksTool { registry, db }
    }
}

#[async_trait]
impl Tool for ListTasksTool {
    fn name(&self) -> &str {
        "list_scheduled_tasks"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_scheduled_tasks".into(),
            description: "List all active and paused scheduled tasks for a chat.".into(),
            input_schema: schema_object(
                json!({
                    "chat_id": {
                        "type": "integer",
                        "description": "The chat ID to list tasks for"
                    }
                }),
                &["chat_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let chat_id = match input.get("chat_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: chat_id".into()),
        };
        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, chat_id).await
        {
            return ToolResult::error(e);
        }

        match call_blocking(self.db.clone(), move |db| db.get_tasks_for_chat(chat_id)).await {
            Ok(tasks) => {
                if tasks.is_empty() {
                    return ToolResult::success("No scheduled tasks found for this chat.".into());
                }
                let now = Utc::now();
                let mut output = String::new();
                for t in &tasks {
                    let tz_label = if t.timezone.trim().is_empty() {
                        "(default)".to_string()
                    } else {
                        t.timezone.clone()
                    };
                    let cadence = if t.schedule_type == "cron" {
                        cron_human_hint(&t.schedule_value)
                            .map(|s| format!(" | cadence: {s}"))
                            .unwrap_or_default()
                    } else if t.schedule_type == "random" {
                        format!(" | cadence: random within {}", t.schedule_value)
                    } else {
                        String::new()
                    };
                    let countdown = if t.status == "active" {
                        crate::engine::schedule_lifecycle::humanize_until(now, &t.next_run)
                            .map(|h| format!(" ({h})"))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    // The run that is listing its own task must not take it
                    // for missing or broken and schedule a replacement.
                    let countdown = if t.status == "running" {
                        " (a run of this task is in progress right now; \
                         it stays scheduled, do not create it again)"
                            .to_string()
                    } else {
                        countdown
                    };
                    let mut lifecycle = String::new();
                    match t.max_runs {
                        Some(max) => lifecycle.push_str(&format!(" | runs: {}/{max}", t.run_count)),
                        None if t.run_count > 0 => {
                            lifecycle.push_str(&format!(" | runs: {}", t.run_count))
                        }
                        None => {}
                    }
                    if let Some(deadline) = &t.not_after {
                        lifecycle.push_str(&format!(" | until: {deadline}"));
                    }
                    if t.exit_criteria.is_some() {
                        lifecycle.push_str(" | contract: yes");
                    }
                    output.push_str(&format!(
                        "#{} [{}] {} | {} '{}'{}{} | tz: {} | next: {}{}\n",
                        t.id,
                        t.status,
                        t.prompt,
                        t.schedule_type,
                        t.schedule_value,
                        cadence,
                        lifecycle,
                        tz_label,
                        t.next_run,
                        countdown
                    ));
                }
                ToolResult::success(output)
            }
            Err(e) => ToolResult::error(format!("Failed to list tasks: {e}")),
        }
    }
}

// --- pause_task ---

pub struct PauseTaskTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl PauseTaskTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        PauseTaskTool { registry, db }
    }
}

#[async_trait]
impl Tool for PauseTaskTool {
    fn name(&self) -> &str {
        "pause_scheduled_task"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "pause_scheduled_task".into(),
            description: "Pause a scheduled task. It will not run until resumed.".into(),
            input_schema: schema_object(
                json!({
                    "task_id": {
                        "type": "integer",
                        "description": "The task ID to pause"
                    }
                }),
                &["task_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let task_id = match input.get("task_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: task_id".into()),
        };
        let task = match call_blocking(self.db.clone(), move |db| db.get_task_by_id(task_id)).await
        {
            Ok(Some(t)) => t,
            Ok(None) => return ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => return ToolResult::error(format!("Failed to load task: {e}")),
        };
        if let Err(e) = authorize_chat_access(&input, task.chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, task.chat_id).await
        {
            return ToolResult::error(e);
        }

        match call_blocking(self.db.clone(), move |db| {
            db.update_task_status(task_id, "paused")
        })
        .await
        {
            Ok(true) => ToolResult::success(format!("Task #{task_id} paused.")),
            Ok(false) => ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => ToolResult::error(format!("Failed to pause task: {e}")),
        }
    }
}

// --- resume_task ---

pub struct ResumeTaskTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl ResumeTaskTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        ResumeTaskTool { registry, db }
    }
}

#[async_trait]
impl Tool for ResumeTaskTool {
    fn name(&self) -> &str {
        "resume_scheduled_task"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "resume_scheduled_task".into(),
            description: "Resume a paused scheduled task.".into(),
            input_schema: schema_object(
                json!({
                    "task_id": {
                        "type": "integer",
                        "description": "The task ID to resume"
                    }
                }),
                &["task_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let task_id = match input.get("task_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: task_id".into()),
        };
        let task = match call_blocking(self.db.clone(), move |db| db.get_task_by_id(task_id)).await
        {
            Ok(Some(t)) => t,
            Ok(None) => return ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => return ToolResult::error(format!("Failed to load task: {e}")),
        };
        if let Err(e) = authorize_chat_access(&input, task.chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, task.chat_id).await
        {
            return ToolResult::error(e);
        }

        if task.status == "running" {
            return ToolResult::success(format!(
                "Task #{task_id} is running right now and stays scheduled; nothing to resume."
            ));
        }
        match call_blocking(self.db.clone(), move |db| {
            db.update_task_status(task_id, "active")
        })
        .await
        {
            Ok(true) => ToolResult::success(format!("Task #{task_id} resumed.")),
            Ok(false) => ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => ToolResult::error(format!("Failed to resume task: {e}")),
        }
    }
}

// --- cancel_task ---

pub struct CancelTaskTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl CancelTaskTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        CancelTaskTool { registry, db }
    }
}

#[async_trait]
impl Tool for CancelTaskTool {
    fn name(&self) -> &str {
        "cancel_scheduled_task"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "cancel_scheduled_task".into(),
            description: "Cancel (delete) a scheduled task permanently.".into(),
            input_schema: schema_object(
                json!({
                    "task_id": {
                        "type": "integer",
                        "description": "The task ID to cancel"
                    }
                }),
                &["task_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let task_id = match input.get("task_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: task_id".into()),
        };
        let task = match call_blocking(self.db.clone(), move |db| db.get_task_by_id(task_id)).await
        {
            Ok(Some(t)) => t,
            Ok(None) => return ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => return ToolResult::error(format!("Failed to load task: {e}")),
        };
        if let Err(e) = authorize_chat_access(&input, task.chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, task.chat_id).await
        {
            return ToolResult::error(e);
        }

        match call_blocking(self.db.clone(), move |db| {
            db.update_task_status(task_id, "cancelled")
        })
        .await
        {
            Ok(true) => ToolResult::success(format!("Task #{task_id} cancelled.")),
            Ok(false) => ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => ToolResult::error(format!("Failed to cancel task: {e}")),
        }
    }
}

// --- get_task_history ---

pub struct GetTaskHistoryTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

// --- list_task_dlq ---

pub struct ListTaskDlqTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl ListTaskDlqTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        ListTaskDlqTool { registry, db }
    }
}

#[async_trait]
impl Tool for ListTaskDlqTool {
    fn name(&self) -> &str {
        "list_scheduled_task_dlq"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_scheduled_task_dlq".into(),
            description: "List failed scheduler runs in DLQ for a chat. Use include_replayed=true to inspect replayed entries.".into(),
            input_schema: schema_object(
                json!({
                    "chat_id": {
                        "type": "integer",
                        "description": "The chat ID to inspect DLQ entries for"
                    },
                    "task_id": {
                        "type": "integer",
                        "description": "Optional task ID filter"
                    },
                    "include_replayed": {
                        "type": "boolean",
                        "description": "Whether to include already replayed entries"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum entries to return (default: 20, max: 200)"
                    }
                }),
                &["chat_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let chat_id = match input.get("chat_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: chat_id".into()),
        };
        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, chat_id).await
        {
            return ToolResult::error(e);
        }
        let task_id = input.get("task_id").and_then(|v| v.as_i64());
        let include_replayed = input
            .get("include_replayed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let limit = input.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
        let limit = limit.clamp(1, 200);

        match call_blocking(self.db.clone(), move |db| {
            db.list_scheduled_task_dlq(Some(chat_id), task_id, include_replayed, limit)
        })
        .await
        {
            Ok(entries) => {
                if entries.is_empty() {
                    return ToolResult::success("No DLQ entries found.".into());
                }
                let mut out = String::new();
                out.push_str("Scheduled task DLQ entries (most recent first):\n\n");
                for e in entries {
                    let replay_state = if e.replayed_at.is_some() {
                        "REPLAYED"
                    } else {
                        "PENDING"
                    };
                    out.push_str(&format!(
                        "- #{id} task={task} [{state}] failed_at={failed} duration={dur}ms error={err}\n",
                        id = e.id,
                        task = e.task_id,
                        state = replay_state,
                        failed = e.failed_at,
                        dur = e.duration_ms,
                        err = e.error_summary.as_deref().unwrap_or("(no summary)")
                    ));
                }
                ToolResult::success(out)
            }
            Err(e) => ToolResult::error(format!("Failed to list DLQ entries: {e}")),
        }
    }
}

// --- replay_task_dlq ---

pub struct ReplayTaskDlqTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
}

impl ReplayTaskDlqTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        ReplayTaskDlqTool { registry, db }
    }
}

#[async_trait]
impl Tool for ReplayTaskDlqTool {
    fn name(&self) -> &str {
        "replay_scheduled_task_dlq"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "replay_scheduled_task_dlq".into(),
            description: "Replay failed scheduler runs from DLQ by re-queueing their tasks for immediate execution.".into(),
            input_schema: schema_object(
                json!({
                    "chat_id": {
                        "type": "integer",
                        "description": "The chat ID to replay DLQ entries for"
                    },
                    "task_id": {
                        "type": "integer",
                        "description": "Optional task ID filter"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum DLQ entries to replay (default: 5, max: 50)"
                    }
                }),
                &["chat_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let chat_id = match input.get("chat_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: chat_id".into()),
        };
        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, chat_id).await
        {
            return ToolResult::error(e);
        }
        let task_id_filter = input.get("task_id").and_then(|v| v.as_i64());
        let limit = input.get("limit").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
        let limit = limit.clamp(1, 50);
        let now = Utc::now().to_rfc3339();

        let entries = match call_blocking(self.db.clone(), move |db| {
            db.list_scheduled_task_dlq(Some(chat_id), task_id_filter, false, limit)
        })
        .await
        {
            Ok(e) => e,
            Err(e) => return ToolResult::error(format!("Failed to load DLQ entries: {e}")),
        };
        if entries.is_empty() {
            return ToolResult::success("No pending DLQ entries to replay.".into());
        }

        let mut queued = 0usize;
        let mut skipped = 0usize;
        let mut notes = Vec::new();
        for entry in entries {
            let db = self.db.clone();
            let now_for_requeue = now.clone();
            let res = call_blocking(db, move |db| {
                let task = db.get_task_by_id(entry.task_id)?;
                let (queued_this, note) = match task {
                    Some(t) => {
                        if t.status == "cancelled" || t.status == "completed" {
                            (
                                false,
                                format!("dlq #{} skipped: task status={}", entry.id, t.status),
                            )
                        } else {
                            db.requeue_scheduled_task(entry.task_id, &now_for_requeue)?;
                            (
                                true,
                                format!("dlq #{} queued task #{}", entry.id, entry.task_id),
                            )
                        }
                    }
                    None => (
                        false,
                        format!("dlq #{} skipped: task #{} missing", entry.id, entry.task_id),
                    ),
                };
                db.mark_scheduled_task_dlq_replayed(entry.id, Some(&note))?;
                Ok((queued_this, note))
            })
            .await;

            match res {
                Ok((true, note)) => {
                    queued += 1;
                    notes.push(note);
                }
                Ok((false, note)) => {
                    skipped += 1;
                    notes.push(note);
                }
                Err(e) => {
                    skipped += 1;
                    notes.push(format!("dlq #{} replay failed: {e}", entry.id));
                }
            }
        }

        ToolResult::success(format!(
            "DLQ replay complete: queued={queued}, skipped={skipped}\n{}",
            notes.join("\n")
        ))
    }
}

impl GetTaskHistoryTool {
    pub fn new(registry: Arc<ChannelRegistry>, db: Arc<Database>) -> Self {
        GetTaskHistoryTool { registry, db }
    }
}

#[async_trait]
impl Tool for GetTaskHistoryTool {
    fn name(&self) -> &str {
        "get_task_history"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_task_history".into(),
            description: "Get the execution history/run logs for a scheduled task.".into(),
            input_schema: schema_object(
                json!({
                    "task_id": {
                        "type": "integer",
                        "description": "The task ID to get history for"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of log entries to return (default: 10)"
                    }
                }),
                &["task_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let task_id = match input.get("task_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: task_id".into()),
        };
        let task = match call_blocking(self.db.clone(), move |db| db.get_task_by_id(task_id)).await
        {
            Ok(Some(t)) => t,
            Ok(None) => return ToolResult::error(format!("Task #{task_id} not found.")),
            Err(e) => return ToolResult::error(format!("Failed to load task: {e}")),
        };
        if let Err(e) = authorize_chat_access(&input, task.chat_id) {
            return ToolResult::error(e);
        }
        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, task.chat_id).await
        {
            return ToolResult::error(e);
        }
        let limit = input.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;

        match call_blocking(self.db.clone(), move |db| {
            db.get_task_run_logs(task_id, limit)
        })
        .await
        {
            Ok(logs) => {
                if logs.is_empty() {
                    return ToolResult::success(format!(
                        "No run history found for task #{task_id}."
                    ));
                }
                let mut output =
                    format!("Run history for task #{task_id} (most recent first):\n\n");
                for log in &logs {
                    let status = if log.success { "OK" } else { "FAIL" };
                    output.push_str(&format!(
                        "- [{}] {} | duration: {}ms | {}\n",
                        status,
                        log.started_at,
                        log.duration_ms,
                        log.result_summary.as_deref().unwrap_or("(no summary)"),
                    ));
                }
                ToolResult::success(output)
            }
            Err(e) => ToolResult::error(format!("Failed to get task history: {e}")),
        }
    }
}

/// `2026-12-03 12:00 Thursday` for an RFC 3339 instant in `tz`, or `None`
/// when either does not parse.
fn local_time_label(instant: &str, tz: &str) -> Option<String> {
    let tz: chrono_tz::Tz = tz.parse().ok()?;
    let at = chrono::DateTime::parse_from_rfc3339(instant).ok()?;
    Some(
        at.with_timezone(&tz)
            .format("%Y-%m-%d %H:%M %A")
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_time_label_uses_the_task_timezone_date() {
        // 20:00 UTC on Dec 3 is noon on Dec 3 in Los Angeles; at 23:45 local
        // on Dec 2 the UTC date already reads Dec 3, which misled a model
        // into calling it "12/4".
        assert_eq!(
            local_time_label("2026-12-03T20:00:00+00:00", "America/Los_Angeles").as_deref(),
            Some("2026-12-03 12:00 Thursday")
        );
        assert_eq!(local_time_label("not a time", "UTC"), None);
        assert_eq!(
            local_time_label("2026-12-03T20:00:00+00:00", "Mars/Base"),
            None
        );
    }
    use crate::engine::internal::channels::channel::ConversationKind;
    use crate::engine::internal::channels::channel_adapter::ChannelAdapter;
    use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
    use crate::engine::internal::storage::db::Database;
    use serde_json::json;

    fn test_registry() -> Arc<ChannelRegistry> {
        let mut registry = ChannelRegistry::new();
        registry.register(Arc::new(WebPolicyAdapter));
        Arc::new(registry)
    }

    struct WebPolicyAdapter;
    const TEST_WEB_CHANNEL: &str = "web";

    #[async_trait::async_trait]
    impl ChannelAdapter for WebPolicyAdapter {
        fn name(&self) -> &str {
            TEST_WEB_CHANNEL
        }

        fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
            vec![("web", ConversationKind::Private)]
        }

        fn is_local_only(&self) -> bool {
            true
        }

        fn allows_cross_chat(&self) -> bool {
            false
        }

        async fn send_text(&self, _external_chat_id: &str, _text: &str) -> Result<(), String> {
            Ok(())
        }
    }

    fn test_db() -> (Arc<Database>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("microclaw_sched_{}", uuid::Uuid::new_v4()));
        let db = Arc::new(Database::new(dir.to_str().unwrap()).unwrap());
        (db, dir)
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_compute_next_run_valid() {
        let result = compute_next_run("0 */5 * * * *", "UTC");
        assert!(result.is_ok());
        let ts = result.unwrap();
        // Should be a valid RFC3339 timestamp
        assert!(chrono::DateTime::parse_from_rfc3339(&ts).is_ok());
    }

    #[test]
    fn test_compute_next_run_with_timezone() {
        let result = compute_next_run("0 */5 * * * *", "US/Eastern");
        assert!(result.is_ok());
    }

    #[test]
    fn standard_cron_dow_reads_numbers_the_standard_way() {
        assert_eq!(standard_cron_dow("0 0 21 * * 0"), "0 0 21 * * SUN");
        assert_eq!(standard_cron_dow("0 0 21 * * 7"), "0 0 21 * * SUN");
        assert_eq!(standard_cron_dow("0 0 9 * * 1-5"), "0 0 9 * * MON-FRI");
        assert_eq!(
            standard_cron_dow("0 0 9 * * 1,3,5"),
            "0 0 9 * * MON,WED,FRI"
        );
        assert_eq!(standard_cron_dow("0 0 9 * * */2"), "0 0 9 * * */2");
        assert_eq!(standard_cron_dow("0 0 9 * * MON"), "0 0 9 * * MON");
        assert_eq!(standard_cron_dow("0 30 19 * * *"), "0 30 19 * * *");
        // Sunday 2026-12-06 is the next Sunday after Saturday 2026-12-05.
        let next = compute_next_run(&standard_cron_dow("0 0 21 * * 0"), "UTC").unwrap();
        let day = chrono::DateTime::parse_from_rfc3339(&next).unwrap();
        assert_eq!(chrono::Datelike::weekday(&day), chrono::Weekday::Sun);
        let next = compute_next_run(&standard_cron_dow("0 0 21 * * 1"), "UTC").unwrap();
        let day = chrono::DateTime::parse_from_rfc3339(&next).unwrap();
        assert_eq!(chrono::Datelike::weekday(&day), chrono::Weekday::Mon);
    }

    #[test]
    fn test_compute_next_run_invalid_cron() {
        let result = compute_next_run("not a cron", "UTC");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid cron"));
    }

    #[test]
    fn test_compute_next_run_invalid_timezone() {
        let result = compute_next_run("0 */5 * * * *", "Not/A/Zone");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid timezone"));
    }

    #[test]
    fn test_cron_human_hint_every_minutes() {
        let hint = cron_human_hint("0 */2 * * * *");
        assert_eq!(hint.as_deref(), Some("every 2 minutes"));
    }

    #[test]
    fn test_cron_human_hint_every_hours() {
        let hint = cron_human_hint("0 0 */2 * * *");
        assert_eq!(hint.as_deref(), Some("every 2 hours"));
    }

    #[tokio::test]
    async fn test_schedule_task_cron() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "say hi",
                "schedule_type": "cron",
                "schedule_value": "0 0 * * * *"
            }))
            .await;
        assert!(!result.is_error, "Error: {}", result.content);
        assert!(result.content.contains("scheduled"));
        assert!(result.content.contains("Next run"));
        assert!(result.content.contains("Cron interpretation"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_once() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "one time thing",
                "schedule_type": "once",
                "schedule_value": "2099-12-31T23:59:59+00:00"
            }))
            .await;
        assert!(!result.is_error, "Error: {}", result.content);
        assert!(result.content.contains("scheduled"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_once_accepts_naive_datetime_with_timezone() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "one time thing",
                "schedule_type": "once",
                "schedule_value": "2099-12-31 23:59:59",
                "timezone": "Asia/Shanghai"
            }))
            .await;
        assert!(!result.is_error, "Error: {}", result.content);
        assert!(result.content.contains("scheduled"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_invalid_once_timestamp() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "test",
                "schedule_type": "once",
                "schedule_value": "not-a-timestamp"
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("Invalid ISO 8601"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_rejects_past_once_timestamp() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let past = (Utc::now() - chrono::Duration::minutes(2)).to_rfc3339();
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "test",
                "schedule_type": "once",
                "schedule_value": past
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("must be in the future"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_once_small_past_is_shifted_to_next_minute() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db.clone(), "UTC".into());
        let slightly_past = (Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "test",
                "schedule_type": "once",
                "schedule_value": slightly_past
            }))
            .await;
        assert!(!result.is_error, "Error: {}", result.content);

        let tasks = call_blocking(db.clone(), move |conn| conn.get_tasks_for_chat(100))
            .await
            .unwrap();
        assert_eq!(tasks.len(), 1);
        let next = chrono::DateTime::parse_from_rfc3339(&tasks[0].next_run)
            .unwrap()
            .with_timezone(&Utc);
        assert!(next > Utc::now());
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_invalid_type() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "test",
                "schedule_type": "weekly",
                "schedule_value": "Monday"
            }))
            .await;
        assert!(result.is_error);
        assert!(result
            .content
            .contains("must be 'cron', 'once', or 'random'"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_missing_params() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool.execute(json!({})).await;
        assert!(result.is_error);
        assert!(result.content.contains("Missing"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_list_tasks_empty() {
        let (db, dir) = test_db();
        let tool = ListTasksTool::new(test_registry(), db);
        let result = tool.execute(json!({"chat_id": 100})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("No scheduled tasks"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_list_tasks_with_tasks() {
        let (db, dir) = test_db();
        db.create_scheduled_task(100, "task A", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        db.create_scheduled_task(
            100,
            "task B",
            "once",
            "2024-06-01T00:00:00Z",
            "2024-06-01T00:00:00Z",
        )
        .unwrap();

        let tool = ListTasksTool::new(test_registry(), db);
        let result = tool.execute(json!({"chat_id": 100})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("task A"));
        assert!(result.content.contains("task B"));
        assert!(result.content.contains("[active]"));
        assert!(result.content.contains("cadence:"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_pause_and_resume_task() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        let pause_tool = PauseTaskTool::new(test_registry(), db.clone());
        let result = pause_tool.execute(json!({"task_id": id})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("paused"));

        let resume_tool = ResumeTaskTool::new(test_registry(), db.clone());
        let result = resume_tool.execute(json!({"task_id": id})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("resumed"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_pause_nonexistent_task() {
        let (db, dir) = test_db();
        let tool = PauseTaskTool::new(test_registry(), db);
        let result = tool.execute(json!({"task_id": 9999})).await;
        assert!(result.is_error);
        assert!(result.content.contains("not found"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_cancel_task() {
        let (db, dir) = test_db();
        let id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();

        let tool = CancelTaskTool::new(test_registry(), db.clone());
        let result = tool.execute(json!({"task_id": id})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("cancelled"));

        // Task should no longer appear in list
        let tasks = db.get_tasks_for_chat(100).unwrap();
        assert!(tasks.is_empty());
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_with_timezone() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "tz test",
                "schedule_type": "cron",
                "schedule_value": "0 0 * * * *",
                "timezone": "US/Eastern"
            }))
            .await;
        assert!(!result.is_error, "Error: {}", result.content);
        assert!(result.content.contains("scheduled"));
        assert!(result.content.contains("US/Eastern"));
        cleanup(&dir);
    }

    /// Server in UTC, user in Beijing: once the chat has said where it is,
    /// "8 every morning" means 08:00 in Beijing, now and for later reminders.
    #[tokio::test]
    async fn a_chat_timezone_is_remembered_and_used_by_later_tasks() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db.clone(), "UTC".into());
        let first = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "drink water",
                "schedule_type": "cron",
                "schedule_value": "0 0 8 * * *",
                "timezone": "Asia/Shanghai"
            }))
            .await;
        assert!(!first.is_error, "{}", first.content);
        assert!(
            first.content.contains("now this chat's timezone"),
            "{}",
            first.content
        );
        assert_eq!(
            crate::engine::chat_timezone::chat_timezone(&db, 100).as_deref(),
            Some("Asia/Shanghai")
        );
        // No timezone given: the chat's is used, not the server's.
        let second = tool
            .execute(json!({
                "chat_id": 100,
                "prompt": "stretch",
                "schedule_type": "cron",
                "schedule_value": "0 0 9 * * *"
            }))
            .await;
        assert!(
            second.content.contains("tz: Asia/Shanghai"),
            "{}",
            second.content
        );
        let next = db
            .get_tasks_for_chat(100)
            .unwrap()
            .into_iter()
            .find(|t| t.prompt == "stretch")
            .unwrap()
            .next_run;
        // 09:00 in Shanghai is 01:00 UTC.
        assert!(next.contains("T01:00:00"), "{next}");
        // Another chat still follows the server.
        assert_eq!(crate::engine::chat_timezone::chat_timezone(&db, 101), None);
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_get_task_history_empty() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        let tool = GetTaskHistoryTool::new(test_registry(), db);
        let result = tool.execute(json!({"task_id": task_id})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("No run history"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_get_task_history_with_logs() {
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
            Some("All good"),
        )
        .unwrap();
        db.log_task_run(
            task_id,
            100,
            "2024-01-01T00:01:00Z",
            "2024-01-01T00:01:02Z",
            2000,
            false,
            Some("Error: timeout"),
        )
        .unwrap();

        let tool = GetTaskHistoryTool::new(test_registry(), db);
        let result = tool.execute(json!({"task_id": task_id})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("OK"));
        assert!(result.content.contains("FAIL"));
        assert!(result.content.contains("All good"));
        assert!(result.content.contains("Error: timeout"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_list_task_dlq_with_entries() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        db.insert_scheduled_task_dlq(
            task_id,
            100,
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:05Z",
            5000,
            Some("Error: timeout"),
        )
        .unwrap();

        let tool = ListTaskDlqTool::new(test_registry(), db);
        let result = tool.execute(json!({"chat_id": 100})).await;
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("PENDING"));
        assert!(result.content.contains("task="));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_replay_task_dlq_requeues_task_and_marks_replayed() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(100, "test", "cron", "0 * * * * *", "2099-01-01T00:00:00Z")
            .unwrap();
        db.update_task_status(task_id, "paused").unwrap();
        db.insert_scheduled_task_dlq(
            task_id,
            100,
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:05Z",
            5000,
            Some("Error: timeout"),
        )
        .unwrap();

        let tool = ReplayTaskDlqTool::new(test_registry(), db.clone());
        let result = tool
            .execute(json!({"chat_id": 100, "task_id": task_id, "limit": 5}))
            .await;
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("queued=1"));

        let task = db.get_task_by_id(task_id).unwrap().unwrap();
        assert_eq!(task.status, "active");
        let pending = db
            .list_scheduled_task_dlq(Some(100), Some(task_id), false, 10)
            .unwrap();
        assert!(pending.is_empty());
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_replay_task_dlq_permission_denied_cross_chat() {
        let (db, dir) = test_db();
        let tool = ReplayTaskDlqTool::new(test_registry(), db);
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "limit": 1,
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("Permission denied"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_permission_denied_cross_chat() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "prompt": "say hi",
                "schedule_type": "once",
                "schedule_value": "2099-12-31T23:59:59+00:00",
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("Permission denied"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_pause_task_permission_denied_cross_chat() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(200, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        let tool = PauseTaskTool::new(test_registry(), db);
        let result = tool
            .execute(json!({
                "task_id": task_id,
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("Permission denied"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_web_caller_schedule_cross_chat_denied_even_for_control_chat() {
        let (db, dir) = test_db();
        db.upsert_chat(100, Some("web-main"), "web").unwrap();
        db.upsert_chat(200, Some("other"), "private").unwrap();
        let tool = ScheduleTaskTool::new(test_registry(), db, "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "prompt": "say hi",
                "schedule_type": "once",
                "schedule_value": "2099-12-31T23:59:59+00:00",
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": [100]
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result
            .content
            .contains("web chats cannot operate on other chats"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_schedule_task_allowed_for_control_chat_cross_chat() {
        let (db, dir) = test_db();
        let tool = ScheduleTaskTool::new(test_registry(), db.clone(), "UTC".into());
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "prompt": "say hi",
                "schedule_type": "once",
                "schedule_value": "2099-12-31T23:59:59+00:00",
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": [100]
                }
            }))
            .await;
        assert!(!result.is_error, "{}", result.content);
        let tasks = db.get_tasks_for_chat(200).unwrap();
        assert_eq!(tasks.len(), 1);
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_pause_task_allowed_for_control_chat_cross_chat() {
        let (db, dir) = test_db();
        let task_id = db
            .create_scheduled_task(200, "test", "cron", "0 * * * * *", "2024-01-01T00:00:00Z")
            .unwrap();
        let tool = PauseTaskTool::new(test_registry(), db.clone());
        let result = tool
            .execute(json!({
                "task_id": task_id,
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": [100]
                }
            }))
            .await;
        assert!(!result.is_error, "{}", result.content);
        let task = db.get_task_by_id(task_id).unwrap().unwrap();
        assert_eq!(task.status, "paused");
        cleanup(&dir);
    }
}
