# Metrics and Tracing Guide

For architecture and extension design, see [architecture.md](./architecture.md).

## Endpoints

- `GET /api/v1/metrics`: current counters/gauges snapshot.
- `GET /api/v1/metrics/summary`: SLO-oriented summary contract plus derived reliability summary.
- `GET /api/v1/metrics/history?minutes=1440&limit=2000`: persisted timeline from SQLite.

## Fields

- `http_requests`
- `request_ok`
- `request_error`
- `llm_completions`
- `llm_input_tokens`
- `llm_output_tokens`
- `tool_executions`
- `tool_success`
- `tool_error`
- `tool_policy_blocks` (excluded from tool reliability denominator)
- `mcp_calls`
- `mcp_rate_limited_rejections`
- `mcp_bulkhead_rejections`
- `mcp_circuit_open_rejections`
- `active_sessions`

## SLO Contract (`/api/v1/metrics/summary`)

`/api/v1/metrics/summary` returns an explicit SLO block:

- `slo.request_success_rate`:
  - `value` from `request_ok / (request_ok + request_error)` over current process lifetime
  - `target: 0.995`
  - `burn_alert: 0.99`
- `slo.e2e_latency_p95_ms`:
  - `value` is runtime p95 from sampled successful request latencies
  - `target: 6000`
  - `burn_alert: 10000`
- `slo.tool_reliability`:
  - `value` from `tool_success / (tool_success + tool_error)`
  - excludes `tool_policy_blocks` (`approval_required`, `execution_policy_blocked`)
  - `target: 0.985`
  - `burn_alert: 0.97`
- `slo.scheduler_recoverability_7d`:
  - `value` from successful scheduler runs / total scheduler runs in recent 7 days
  - `target: 1.0`
  - `burn_alert: 0.999`

## Persistence

Metrics snapshots are persisted to SQLite `metrics_history` by minute bucket:

- `timestamp_ms` (primary key)
- `llm_completions`
- `llm_input_tokens`
- `llm_output_tokens`
- `http_requests`
- `tool_executions`
- `mcp_calls`
- `mcp_rate_limited_rejections`
- `mcp_bulkhead_rejections`
- `mcp_circuit_open_rejections`
- `active_sessions`

Retention can be configured via:

```yaml
channels:
  web:
    metrics_history_retention_days: 30
```

## Typical Queries

- Traffic last 24h: `/api/v1/metrics/history?minutes=1440`
- High-load short window: `/api/v1/metrics/history?minutes=60&limit=3600`

`/api/v1/metrics/summary` derived fields:
- `summary.mcp_rejections_total`
- `summary.mcp_rejection_ratio`

OTLP export includes corresponding counters:
- `microclaw_mcp_rate_limited_rejections`
- `microclaw_mcp_bulkhead_rejections`
- `microclaw_mcp_circuit_open_rejections`

## OTLP Exporter (Metrics & Tracing)

MicroClaw supports exporting both Metrics and Traces via OTLP/HTTP protobuf.

### Metrics Export

Configure metrics export in `microclaw.config.yaml`:

```yaml
observability:
  otlp_enabled: true
  otlp_endpoint: "http://127.0.0.1:4318/v1/metrics"
  service_name: "microclaw"
  otlp_export_interval_seconds: 15
```

Snapshots are recorded as deltas into OpenTelemetry SDK instruments; a periodic reader exports them every `otlp_export_interval_seconds` (1-300, default 15). Extra request headers go in `otlp_headers`.

### Tracing Export (Langfuse)

MicroClaw provides first-class support for [Langfuse](https://langfuse.com) tracing.

```yaml
observability:
  otlp_tracing_enabled: true
  langfuse_host: "https://cloud.langfuse.com" # or your self-hosted instance
  langfuse_public_key: "pk-lf-..."
  langfuse_secret_key: "sk-lf-..."
```

When enabled, the following spans are generated:
- `agent_run`: The root span for a complete agent request/turn.
  - Attributes: `chat_id`, `channel`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `microclaw.tool_calls`, `microclaw.tool_errors`, etc.
- `llm_generation`: Represents a call to the LLM provider.
  - Attributes: `input` (system prompt and messages, truncated), `output` (response), token usage.
- `tool_execution`: Represents a tool call.
  - Attributes: `tool.name`, `input`, `output`.

This integration automatically handles authentication and OTLP endpoint construction for Langfuse.

Without Langfuse keys, set `otlp_tracing_endpoint` to send the same spans to any OTLP/HTTP collector. The span batch queue is tuned with `otlp_tracing_max_queue_size` (default 8192), `otlp_tracing_max_export_batch_size` (default 512) and `otlp_tracing_scheduled_delay_ms` (default 5000).
