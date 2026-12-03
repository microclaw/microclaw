---
id: architecture-mcp
title: Architecture - MCP Integration
sidebar_position: 12
---

MCP extends tool surface area without baking all integrations into MicroClaw itself.


## Transport model

Supported transports:

- `stdio`
- `streamable_http`

Protocol version is negotiated during initialize (default currently `2024-11-05`, configurable per server/global).

Config sources are merged from:

- `<data_dir>/mcp.json`
- `<data_dir>/mcp.d/*.json` (filename order; later files override earlier definitions for the same server key)

## Reliability model

- request timeout (`request_timeout_secs`)
- retry + reconnect for stdio (`max_retries`)
- tools cache with TTL + forced refresh
- periodic health probe (`health_interval_secs`, `0` disables)

## Tool exposure

MCP tools are registered into the same runtime tool registry with namespaced identifiers.
This keeps planner behavior consistent between built-in tools and MCP tools.

MCP is not a memory backend. Long-term memory lives in the memory store
(SQLite or Postgres, see [Memory](memory.md#memory-store)); an MCP server
that exposes tools named `memory_query` / `memory_upsert` is treated like any
other MCP server and its tools are offered to the model as plain tools.

## Operational guidance

- Start with minimal local MCP config.
- Add remote servers one-by-one.
- Monitor tool list refresh and probe failures in logs.
- Treat endpoint auth and command dependencies as first-class operational dependencies.
