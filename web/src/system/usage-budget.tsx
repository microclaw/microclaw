// Usage and budgets: today's tokens and estimated cost across all chats,
// what is left of every configured limit, the busiest chats and today's
// tool calls by outcome. Data: GET /api/v1/usage/summary.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText } from '../api/client'
import { paths } from '../api/paths'
import type { BudgetLine, UsageSummaryResponse, UsageTotals } from '../api/types'
import { Badge, Button, Card, KeyValues, Notice, type Tone } from '../ui'

const SCOPE_LABEL: Record<string, string> = {
  daily: 'Daily (all chats)',
  chat_daily: 'Daily (per chat)',
  session: 'Per session',
  task_run: 'Per task run',
}

export const OUTCOME_TONE: Record<string, Tone> = {
  allowed: 'ok',
  approved: 'accent',
  approval_required: 'warn',
  denied_operator: 'danger',
  denied_policy: 'danger',
  denied_user: 'warn',
  budget: 'danger',
}

const tokens = (n?: number | null) => Number(n || 0).toLocaleString('en-US')

export function usd(n?: number | null): string {
  const v = Number(n || 0)
  if (v >= 1) return `$${v.toFixed(2)}`
  if (v >= 0.01) return `$${v.toFixed(3)}`
  return `$${v.toFixed(4)}`
}

function totalsText(t?: UsageTotals | null): string {
  if (!t) return '—'
  const cached = t.cached_tokens ? ` · ${tokens(t.cached_tokens)} cached` : ''
  const cost = t.cost_usd === null || t.cost_usd === undefined ? '' : ` · ${t.fully_priced ? '≈' : '≥'} ${usd(t.cost_usd)}`
  return `${tokens(t.total_tokens)} tokens (${tokens(t.input_tokens)} in · ${tokens(t.output_tokens)} out${cached})${cost}`
}

function amount(line: BudgetLine, value: number): string {
  return line.unit === 'tokens' ? tokens(value) : usd(value)
}

function Meter({ line }: { line: BudgetLine }) {
  const pct = line.limit > 0 ? Math.min(100, (line.used / line.limit) * 100) : 0
  const tone = line.exceeded ? 'danger' : pct >= 80 ? 'warn' : 'ok'
  return (
    <li className="item" data-testid="budget-line">
      <div className="row between wrap">
        <strong>{SCOPE_LABEL[line.scope] ?? line.scope}</strong>
        <Badge tone={tone}>{line.exceeded ? 'reached' : `${amount(line, line.remaining)} left`}</Badge>
      </div>
      <div
        className={`meter tone-${tone}`}
        role="meter"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
        aria-label={`${SCOPE_LABEL[line.scope] ?? line.scope}: ${Math.round(pct)}% used`}
      >
        <span style={{ width: `${pct}%` }} />
      </div>
      <p className="muted small">
        {amount(line, line.used)} of {amount(line, line.limit)} {line.unit === 'tokens' ? 'tokens' : ''} used
      </p>
    </li>
  )
}

export function UsageBudgetCard({ sessionKey }: { sessionKey?: string }) {
  const [data, setData] = useState<UsageSummaryResponse | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      setData(await api<UsageSummaryResponse>(paths.usageSummary(sessionKey)))
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
  }, [sessionKey])

  useEffect(() => {
    void load()
  }, [load])

  const lines = data?.budgets?.lines ?? []
  const top = data?.top_chats ?? []
  const outcomes = data?.tool_calls_today ?? []
  return (
    <Card
      title="Usage and budgets"
      description={<>Today since midnight ({data?.timezone || 'UTC'}). Footer: <code>{data?.usage_footer || 'off'}</code></>}
      actions={<Button small onClick={() => void load()}>Refresh</Button>}
      testId="usage-budgets"
    >
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {data ? (
        <KeyValues
          rows={[
            ['All chats', <span data-testid="usage-today">{totalsText(data.today)}</span>],
            ...(data.chat ? [['This session', totalsText(data.chat.today)] as [string, string]] : []),
          ]}
        />
      ) : null}
      {data && !data.budgets?.configured ? (
        <p className="muted small" data-testid="budgets-none">
          No budgets configured. Set <code>budgets.daily_tokens</code>, <code>budgets.per_chat_daily_tokens</code> and the
          other limits in the config file.
        </p>
      ) : null}
      {lines.length > 0 ? <ul className="list">{lines.map((line, i) => <Meter key={`${line.scope}-${line.unit}-${i}`} line={line} />)}</ul> : null}
      {top.length > 0 ? (
        <div className="subcard">
          <strong className="small">Busiest chats today</strong>
          <ul className="plain-list small">
            {top.map((chat) => (
              <li key={chat.chat_id} className="row between">
                <span className="truncate">
                  {chat.title || `chat ${chat.chat_id}`}
                  {chat.channel ? <span className="muted"> · {chat.channel}</span> : null}
                </span>
                <span className="mono">{tokens(chat.total_tokens)}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {outcomes.length > 0 ? (
        <div className="row wrap" data-testid="tool-outcomes">
          {outcomes.map((o) => (
            <Badge key={o.outcome} tone={OUTCOME_TONE[o.outcome] ?? 'neutral'}>
              {o.outcome.replace(/_/g, ' ')}: {o.count}
            </Badge>
          ))}
        </div>
      ) : null}
    </Card>
  )
}
