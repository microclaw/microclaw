---
name: health-vietnam
description: "Query 60 clinical health calculators, 52 evidence-based health quizzes, and 134,700+ Vietnam medical facilities via the zero-auth Health Vietnam Remote MCP (educational reference only, Zero-PHI). Use when users ask for validated clinical scores (eGFR, FIB-4, HbA1c, BMI, lipid panel), lab unit conversion, or Vietnam clinic lookup."
license: CC-BY-4.0
compatibility: "Requires curl or python3. Uses zero-auth remote MCP at https://healthvietnam.com/mcp."
---

# Health Vietnam

Read-only access to Health Vietnam's clinical reference calculators (`60/60` via MCP), 52 health quiz methodologies, localized Methodology Centers, and 134,700+ Vietnam medical & BHYT facilities across 15 languages (`https://github.com/healthvietnam/healthvietnam.com`).

## List available MCP tools

```bash
curl -s -X POST "https://healthvietnam.com/mcp"   -H "Content-Type: application/json"   -H "Accept: application/json, text/event-stream"   -H "User-Agent: microclaw-skill/1.0 (+https://healthvietnam.com/mcp)"   -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

## Run a deterministic clinical calculator

```bash
curl -s -X POST "https://healthvietnam.com/mcp"   -H "Content-Type: application/json"   -H "Accept: application/json, text/event-stream"   -H "User-Agent: microclaw-skill/1.0 (+https://healthvietnam.com/mcp)"   -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calculate_health_metric","arguments":{"tool":"hba1c","inputs":{"a1cPct":6.5},"lang":"en"}}}'
```

## Guidance

- Strictly educational reference only — never diagnose or prescribe; remind users to consult a licensed clinician.
- Zero-PHI: never send personally identifiable patient names, IDs, or private records in tool arguments.
- Always cite exact canonical URLs and `/tools/methodology/<slug>` pages returned by the MCP response.
