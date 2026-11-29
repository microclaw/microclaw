-- Rows a 0.31.0 installation would hold: two chats, their messages, a resumable
-- session, memories, a scheduled task with two finished runs. No secrets.
INSERT INTO chats (chat_id, chat_title, chat_type, last_message_time, channel, external_chat_id)
VALUES (1001, 'ops', 'web', '2026-11-20T08:00:05+00:00', 'web', 'ops'),
       (1002, 'notes', 'web', '2026-11-21T09:30:00+00:00', 'web', 'notes');

INSERT INTO messages (id, chat_id, sender_name, content, is_from_bot, timestamp)
VALUES ('m-1', 1001, 'web-user', 'what is the deploy checklist?', 0, '2026-11-20T08:00:00+00:00'),
       ('m-2', 1001, 'bot', 'Checklist from 0.31: build, smoke test, tag.', 1, '2026-11-20T08:00:05+00:00'),
       ('m-3', 1002, 'web-user', 'remember that the staging host is stg-1', 0, '2026-11-21T09:30:00+00:00');

INSERT INTO sessions (chat_id, messages_json, updated_at, label)
VALUES (1001,
        '[{"role":"user","content":"what is the deploy checklist?"},{"role":"assistant","content":"Checklist from 0.31: build, smoke test, tag."}]',
        '2026-11-20T08:00:05+00:00',
        'Ops');

INSERT INTO memories (chat_id, content, category, created_at, updated_at, confidence, source, last_seen_at, is_archived, chat_channel, external_chat_id)
VALUES (1002, 'The staging host is stg-1.', 'KNOWLEDGE', '2026-11-21T09:30:10+00:00', '2026-11-21T09:30:10+00:00', 0.9, 'explicit', '2026-11-21T09:30:10+00:00', 0, 'web', 'notes'),
       (NULL, 'Deploys happen on Tuesdays.', 'KNOWLEDGE', '2026-11-22T10:00:00+00:00', '2026-11-22T10:00:00+00:00', 0.7, 'reflector', '2026-11-22T10:00:00+00:00', 0, NULL, NULL);

INSERT INTO scheduled_tasks (id, chat_id, prompt, schedule_type, schedule_value, timezone, next_run, last_run, status, created_at, run_count)
VALUES (7, 1001, 'Post the weekly deploy summary', 'cron', '0 0 9 * * 1', 'UTC', '2099-01-05T09:00:00+00:00', '2026-11-23T09:00:00+00:00', 'active', '2026-11-01T00:00:00+00:00', 3);

INSERT INTO task_run_logs (task_id, chat_id, started_at, finished_at, duration_ms, success, result_summary)
VALUES (7, 1001, '2026-11-16T09:00:00+00:00', '2026-11-16T09:00:09+00:00', 9000, 0, 'Error: provider timeout'),
       (7, 1001, '2026-11-23T09:00:00+00:00', '2026-11-23T09:00:04+00:00', 4000, 1, 'Weekly summary posted');
