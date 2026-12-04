---
id: architecture-mcp
title: Architecture - MCP Integration
sidebar_position: 12
---

MCP extends tool surface area without baking all integrations into MicroClaw itself.

```mermaid
flowchart TB
  files["DATA_DIR/mcp.json + DATA_DIR/mcp.d/*.json"]
  mgr["McpManager: one client per server"]
  stdio["stdio: child process (command + args)"]
  http["streamable_http: remote endpoint"]
  tools["List tools (cached)<br/>each tool wrapped as mcp_SERVER_TOOL"]
  reg["ToolRegistry: same risk, approval and<br/>audit path as built-in tools"]
  files -- "merged at startup (engine/mcp.rs)" --> mgr
  mgr --> stdio
  mgr --> http
  stdio --> tools
  http --> tools
  tools --> reg
```

## Transport model

Supported transports:

- `stdio`
- `streamable_http` (`http` is accepted as an alias)

The protocol version is negotiated during initialize. It can be set per server (`protocol_version`) or for all servers (`defaultProtocolVersion`); when unset, the MCP client library's default is used.

Config sources are merged from:

- `<data_dir>/mcp.json`
- `<data_dir>/mcp.d/*.json` (filename order; later files override earlier definitions for the same server key)

An embedding application can also pass servers in code (`MicroClawBuilder::mcp_server`).

## Reliability model

- request timeout (`request_timeout_secs`)
- retry with backoff on transient errors such as timeouts and closed connections (`max_retries`, default `0`)
- tools cache (5 minutes), refreshed early when a tool is unknown
- periodic health probe (`health_interval_secs`, `0` disables)
- per-server circuit breaker, concurrency limit and rate limit
- a server that fails to connect (30 s limit) is skipped with a warning; the others still load

## Tool exposure

MCP tools are registered into the same tool registry under the name `mcp_<server>_<tool>` (characters outside `[a-zA-Z0-9_-]` become `_`, at most 64 characters).
Each server has a trust tier (`trust`: `trusted`, `limited` (default), `sandboxed`) that sets the risk level of its tools.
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
