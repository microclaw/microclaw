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

Export:

- OTLP exporter over HTTP/protobuf
- bounded queue + retry backoff + batched export

Primary reference: `docs/observability/metrics.md`.
