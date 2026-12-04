---
id: scheduler
title: Scheduler
sidebar_position: 8
---

MicroClaw includes a background scheduler that runs every 60 seconds and executes due tasks.

## Task types

- Recurring tasks via cron expressions (`schedule_type: cron`)
- One-time tasks at a specific timestamp (`once`)
- Tasks that fire at a random moment inside a window after each run (`random`, for example `2h..3d`)

Any task can also carry `max_runs` (retire after that many runs) or `not_after`
(retire once the next firing would pass that time). A task uses the chat's
timezone unless `timezone` is given.

## Cron format

MicroClaw uses 6-field cron expressions:

```
sec min hour dom month dow
```

Example: every 5 minutes

```
0 */5 * * * *
```

## How it runs

1. Poll `scheduled_tasks` where `status = 'active'` and `next_run <= now`
2. For each due task, call the agent loop with the stored prompt
3. Send the response to the original chat
4. Update `next_run` (cron, random) or mark as `completed` (one-time, or a task that reached `max_runs` / `not_after`)

Tasks of different chats run side by side; a run that takes longer than 10 minutes is stopped and recorded as failed.

`next_run` is normalized and stored as UTC RFC3339 timestamps for both cron and one-time tasks.

## Manage tasks

```
"List my scheduled tasks"
"Pause task #3"
"Resume task #3"
"Cancel task #3"
```

## Run states and failure notices

Every run is recorded with one final `status` — `succeeded` or `failed` — and
a `delivery_status`: `none` (nothing to send), `pending` (queued for retry),
`delivered` or `delivery_failed`. `GET /api/v1/tasks/:id/runs` lists them with
the error and the tokens the run used.

A failed run is never silent. The task's chat gets a short notice at the
first failure, then at most one per hour with the number of failures since
the last notice, then one "recovered" notice when it works again. The same
happens when a reply cannot be delivered after all retries, and when the
server restarted in the middle of a run. If the task's chat cannot be
reached, the notice goes to `task_failure_fallback_chat_id` (default: the
first entry of `control_chat_ids`).

Failed runs also go to a dead-letter queue. `list_scheduled_task_dlq` shows
them and `replay_scheduled_task_dlq` queues them to run again; with
`dlq_replay_enabled` (default on) failed one-time tasks are replayed
automatically every `dlq_replay_interval_secs` (300), up to
`dlq_max_replay_attempts` (3) times.

After downtime an overdue task runs once at startup, not once per missed
firing; its next run is computed from that moment.

## Direct-exec tasks (no LLM)

A task can run a shell command instead of a prompt:

```
"Every day at 8, run `df -h /` and post the output — as an exec task"
```

The `schedule_task` tool takes `kind: "exec"` and `command`. The command runs
through the same sandboxed shell path as the `bash` tool (tool policy, egress
policy, OS sandbox) and its output is posted to the chat. No model is called,
so the run costs 0 tokens. Creating such a task is approved like running the
command interactively; over HTTP (`POST /api/v1/tasks`) it needs the
`operator.approvals` scope. The run fails when the command exits non-zero.
