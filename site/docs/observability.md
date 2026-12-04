---
id: observability
title: Observability
sidebar_position: 22
---

MicroClaw observability surfaces:

- `/api/v1/metrics`
- `/api/v1/metrics/history`
- `/api/v1/usage`
- `/api/v1/memory/observability`
- `/api/v1/metrics/summary`
- `/api/v1/subagents/observability`
- `/api/v1/audit/tool-calls` (the tool-call audit trail)
- `/api/v1/alerts` (watchdog alerts)

Export:

- OTLP over HTTP/protobuf for metrics, traces and logs, configured in the
  top-level `observability` section of the config (`otlp_enabled` +
  `otlp_endpoint`, `otlp_tracing_enabled` + `otlp_tracing_endpoint`,
  `otlp_logs_enabled` + `otlp_logs_endpoint`, shared `service_name` and
  `otlp_headers`); see [Web Operator API](./web-operator-api#otlp-export)
- Langfuse and AgentOps trace adapters (`langfuse_*`, `agentops_*` keys in
  the same section)

Primary reference: [`docs/observability/metrics.md`](https://github.com/microclaw/microclaw/blob/main/docs/observability/metrics.md).
