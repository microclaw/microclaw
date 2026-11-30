// Activity: the tool-call audit trail, newest first, filterable by sender,
// tool and outcome. Data: GET /api/v1/audit/tool-calls (admin scope).
import { useCallback, useEffect, useState } from 'react'
import { api, errorText, isStatus } from '../api/client'
import { paths } from '../api/paths'
import type { ToolCallAudit, ToolCallAuditResponse } from '../api/types'
import { formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Notice, SelectField, TextField } from '../ui'
import { OUTCOME_TONE } from './usage-budget'

const OUTCOMES = [
  { value: '', label: 'Any outcome' },
  { value: 'allowed', label: 'Allowed' },
  { value: 'approved', label: 'Approved' },
  { value: 'approval_required', label: 'Waiting for approval' },
  { value: 'denied_operator', label: 'Denied: not an operator' },
  { value: 'denied_policy', label: 'Denied by policy' },
  { value: 'denied_user', label: 'Denied by user' },
  { value: 'budget', label: 'Stopped by budget' },
]

const PAGE = 50

export function ActivityCard() {
  const [rows, setRows] = useState<ToolCallAudit[]>([])
  const [next, setNext] = useState<number | null>(null)
  const [error, setError] = useState('')
  const [sender, setSender] = useState('')
  const [tool, setTool] = useState('')
  const [outcome, setOutcome] = useState('')
  const [retention, setRetention] = useState<number | null>(null)

  const load = useCallback(
    async (beforeId?: number) => {
      try {
        const data = await api<ToolCallAuditResponse>(
          paths.auditToolCalls({ sender: sender.trim(), tool: tool.trim(), outcome, before_id: beforeId, limit: PAGE }),
        )
        const calls = Array.isArray(data.calls) ? data.calls : []
        setRows((prev) => (beforeId ? [...prev, ...calls] : calls))
        setNext(data.next_before_id ?? null)
        setRetention(typeof data.retention_days === 'number' ? data.retention_days : null)
        setError('')
      } catch (err) {
        setError(isStatus(err, 403) ? 'Activity needs an operator session.' : errorText(err))
      }
    },
    [sender, tool, outcome],
  )

  useEffect(() => {
    void load()
  }, [outcome]) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Card
      title="Activity"
      description={`Every tool call: who, where, and what happened.${retention ? ` Kept ${retention} days.` : ''}`}
      actions={<Button small onClick={() => void load()}>Refresh</Button>}
      testId="activity"
    >
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault()
          void load()
        }}
      >
        <TextField label="Sender" value={sender} onChange={setSender} placeholder="sender id" />
        <TextField label="Tool" value={tool} onChange={setTool} placeholder="bash" />
        <SelectField label="Outcome" value={outcome} options={OUTCOMES} onChange={setOutcome} />
        <div className="row end">
          <Button type="submit" small>Filter</Button>
        </div>
      </form>
      {error ? <Notice tone="danger">{error}</Notice> : null}
      <ul className="list" data-testid="activity-list">
        {rows.length === 0 && !error ? <li className="muted small">No tool calls recorded yet.</li> : null}
        {rows.map((row) => (
          <li key={row.id} className="item" data-testid="activity-row">
            <div className="row wrap">
              <code>{row.tool}</code>
              <Badge tone={OUTCOME_TONE[row.outcome] ?? 'neutral'}>{row.outcome.replace(/_/g, ' ')}</Badge>
              <Badge tone={row.risk === 'high' ? 'danger' : row.risk === 'medium' ? 'warn' : 'neutral'}>{row.risk}</Badge>
            </div>
            <p className="muted small">
              {formatTimestamp(row.created_at)} · {row.channel} · chat {row.chat_id}
              {row.sender_id ? <> · sender <span className="mono">{row.sender_id}</span></> : null}
              {row.principal && row.principal !== 'main' ? ` · ${row.principal}` : ''}
              {row.duration_ms ? ` · ${row.duration_ms} ms` : ''}
            </p>
            {row.detail ? <p className="small mono wrap-anywhere">{row.detail}</p> : null}
          </li>
        ))}
      </ul>
      {next ? (
        <div className="row end">
          <Button small onClick={() => void load(next)}>Load more</Button>
        </div>
      ) : null}
    </Card>
  )
}
