---
id: sdk-sessions
title: Sessions, context, and images
description: Resume, fork, rewind, compact and hand off MicroClaw sessions from a Rust application, and attach images to a prompt.
---

# Sessions, context, and images

A session is a named conversation. Runs with the same session id share
history; the engine stores it in the data directory, so a session survives a
restart of your process. Session methods need the Agent Engine (the default
`standard` feature) and return `microclaw::Error`.

## Resume a conversation

```rust
let agent = microclaw.agent("planner").build()?;
agent.run_in_session("trip", "I am planning three days in Lisbon.").result().await?;
// Later, even after a restart with the same data directory:
agent.run_in_session("trip", "Suggest a plan for day one.").result().await?;
```

`agent.run(prompt)` uses the session `default`. `RunRequest::new(prompt).session(id)`
does the same as `run_in_session` when you also need metadata.

To redraw a conversation in a UI, read its stored messages (user prompts and
the agent's final replies, oldest first):

```rust
for message in microclaw.session_messages("trip", 50)? {
    println!("{:?}: {}", message.role, message.content);
}
```

`session_usage(session)` returns the requests and tokens recorded for the
session, in total and per model. `set_session_model(session, Some("model"))`
switches one session to another model for the life of the
runtime; `None` returns to the configured model.

## Fork

`fork_session(from, to)` copies a conversation into a new session. The
original is untouched, and the fork continues on its own. It fails with
`Error::InvalidRequest` when `from` never ran or `to` already exists.

```rust
microclaw.fork_session("trip", "trip-porto").await?;
agent.run_in_session("trip-porto", "What if I went to Porto instead?").result().await?;
```

## Rewind

Take a mark, and later drop everything that was said after it:

```rust
let mark = microclaw.session_mark("trip").await?;
agent.run_in_session("trip", "A detour I will regret.").result().await?;
let removed = microclaw.rewind_session("trip", &mark).await?;
```

The whole conversation is archived before it is cut. A mark is valid within
the process that took it, and `rewind_session` fails when the conversation was
compacted since the mark. Rewinding the conversation does not touch files;
use [checkpoints](./sdk-workspace#checkpoints) for that.

## Context usage and compaction

`context_usage(session)` reports how full the model's context window is:

```rust
let usage = microclaw.context_usage("trip").await?;
println!("{} of {} tokens ({}%)", usage.used_tokens, usage.window, usage.percent_used());
```

It also breaks the stored conversation down by kind (`user_tokens`,
`assistant_tokens`, `tool_call_tokens`, `tool_result_tokens`, `image_tokens`,
`summary_tokens`) and gives the threshold at which the engine compacts on its
own (`auto_compact_threshold`). Counts are estimates except
`last_request_tokens`, which the provider reported.

The engine compacts automatically: by default after 40 stored messages, or by
tokens when `max_session_messages(0)` is set (as the `workspace` preset does).
Each automatic compaction emits `RuntimeEvent::ContextCompacted`.

`compact_session(session, keep_recent, focus)` compacts on demand. It keeps the
last `keep_recent` messages verbatim, summarizes the rest with the summary
model, and re-injects the user's own earlier words next to the summary:

```rust
let outcome = microclaw
    .compact_session("trip", 4, Some("the travel dates and the city"))
    .await?;
println!("{} -> {} messages ({:?})", outcome.messages_before, outcome.messages_after, outcome.method);
```

`method` is a `CompactionMethod`: `None` (the session was already small),
`Pruned` (old tool outputs cleared), `Summarized`, or `Fallback` (the
summarizer failed and a mechanical digest was used; history is never dropped).

## Hand off to a new session

`handoff_session(from, to, goal)` starts session `to` from a summary of `from`
that is focused on the next goal. Use it when a long session should continue
with a clean context. `from` is unchanged and `to` must not exist yet. It
returns the estimated tokens of the seeded context.

```rust
let seeded = microclaw
    .handoff_session("trip", "trip-booking", "book the hotel for the chosen dates")
    .await?;
agent.run_in_session("trip-booking", "Go ahead.").result().await?;
```

## Attach an image to a prompt

Put the image into the request metadata under `IMAGE_METADATA`. The value is
the media type and the base64-encoded bytes; `image_metadata` builds it:

```rust
use microclaw::{image_metadata, RunRequest, IMAGE_METADATA};

let request = RunRequest::new("What is in this picture?")
    .session("vision")
    .with_metadata(IMAGE_METADATA, image_metadata("image/png", base64_png));
let result = agent.run_request(request).result().await?;
```

The media type must start with `image/`, and the configured model must accept
images. The image is sent with that one prompt.

## Two runtimes in one process

Run control and approvals are keyed by caller channel and session. If you
build more than one runtime in the same process (tests do this often), give
each its own `caller_channel`, or cancelling a session in one runtime can
reach a session of the same name in another.

A complete tour is in
[`examples/sessions.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/sessions.rs).
