// Inner life (1.2): what dreaming changed (with undo), the bot's agenda in
// each chat, and its proactive decisions, silent ones included. Backed by
// /api/v1/memory/dreams, /api/v1/agenda and /api/v1/proactive/logs.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText, post, send } from '../api/client'
import { paths } from '../api/paths'
import { formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Disclosure, Notice, type Tone } from '../ui'

type Dream = {
  id: number
  chat_id: number
  started_at: string
  status: string
  model?: string | null
  input_tokens: number
  output_tokens: number
  memories_seen: number
  summary?: string | null
  error?: string | null
  undone_at?: string | null
  described: string[]
}

type AgendaItem = {
  id: number
  chat_id: number
  kind: string
  content: string
  watch_pattern?: string | null
  due_at?: string | null
  status: string
  origin: string
}

type ProactiveLog = {
  id: number
  chat_id: number
  created_at: string
  trigger: string
  decision: string
  motive?: number | null
  reason?: string | null
  tokens: number
}

function dreamTone(status: string): Tone {
  if (status === 'applied') return 'ok'
  if (status === 'refused' || status === 'failed') return 'danger'
  if (status === 'skipped_budget') return 'warn'
  return 'neutral'
}

function decisionTone(decision: string): Tone {
  if (decision === 'spoke') return 'accent'
  if (decision === 'failed') return 'danger'
  if (decision.startsWith('skipped')) return 'warn'
  return 'neutral'
}

export function InnerLifeSection() {
  const [dreams, setDreams] = useState<Dream[]>([])
  const [agenda, setAgenda] = useState<AgendaItem[]>([])
  const [logs, setLogs] = useState<ProactiveLog[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [d, a, l] = await Promise.all([
        api<{ dreams: Dream[] }>(paths.dreams(10)),
        api<{ items: AgendaItem[] }>(paths.agenda()),
        api<{ logs: ProactiveLog[] }>(paths.proactiveLogs(20)),
      ])
      setDreams(d.dreams ?? [])
      setAgenda(a.items ?? [])
      setLogs(l.logs ?? [])
      setError('')
    } catch (err) {
      setError(errorText(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const undo = async (id: number) => {
    try {
      const res = await post<{ reversed: number }>(paths.dreamUndo(id))
      setNotice(`Dream #${id} undone (${res.reversed} change(s) reversed).`)
      void load()
    } catch (err) {
      setError(errorText(err))
    }
  }

  const close = async (id: number, status: 'done' | 'dropped') => {
    try {
      await send('PATCH', paths.agendaItem(id), { status })
      setNotice(`Agenda item #${id} marked ${status}.`)
      void load()
    } catch (err) {
      setError(errorText(err))
    }
  }

  return (
    <Card
      title="Dreams, agenda and proactive turns"
      description="What dreaming changed in memory (every change can be undone), what the bot means to do in each chat, and why it spoke first or stayed quiet. All of it is off unless dreaming / proactive is enabled."
      actions={<Button small onClick={() => void load()} disabled={loading}>Refresh</Button>}
      testId="inner-life"
    >
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {notice ? <Notice tone="ok">{notice}</Notice> : null}

      <Disclosure title="Dream log" meta={`${dreams.length}`} open={dreams.length > 0} testId="dream-log">
        {dreams.length === 0 ? <p className="muted">No dreams yet.</p> : null}
        <ul className="list">
          {dreams.map((d) => (
            <li key={d.id} className="list-row">
              <div className="row">
                <strong>#{d.id}</strong>
                <Badge tone={dreamTone(d.status)}>{d.status}</Badge>
                {d.undone_at ? <Badge>undone</Badge> : null}
                <span className="muted small">
                  chat {d.chat_id} · {formatTimestamp(d.started_at)} · {d.input_tokens + d.output_tokens} tokens
                </span>
                {d.status === 'applied' && !d.undone_at ? (
                  <Button small onClick={() => void undo(d.id)}>Undo</Button>
                ) : null}
              </div>
              <p className="small">{d.summary || d.error || ''}</p>
              {d.described.length > 0 ? (
                <ul className="small muted">
                  {d.described.map((line, i) => <li key={i}>{line}</li>)}
                </ul>
              ) : null}
            </li>
          ))}
        </ul>
      </Disclosure>

      <Disclosure title="Agenda" meta={`${agenda.length} open`} open={agenda.length > 0} testId="agenda">
        {agenda.length === 0 ? <p className="muted">Nothing on the agenda.</p> : null}
        <ul className="list">
          {agenda.map((item) => (
            <li key={item.id} className="list-row">
              <div className="row">
                <strong>#{item.id}</strong>
                <Badge>{item.kind}</Badge>
                <span>{item.content}</span>
              </div>
              <div className="row">
                <span className="muted small">
                  chat {item.chat_id}
                  {item.watch_pattern ? ` · when "${item.watch_pattern}" comes up` : ''}
                  {item.due_at ? ` · due ${formatTimestamp(item.due_at)}` : ''}
                  {` · from ${item.origin}`}
                </span>
                <Button small onClick={() => void close(item.id, 'done')}>Done</Button>
                <Button small onClick={() => void close(item.id, 'dropped')}>Drop</Button>
              </div>
            </li>
          ))}
        </ul>
      </Disclosure>

      <Disclosure title="Proactive decisions" meta={`${logs.length}`} testId="proactive-log">
        {logs.length === 0 ? <p className="muted">No proactive decisions yet.</p> : null}
        <ul className="list">
          {logs.map((l) => (
            <li key={l.id} className="list-row">
              <div className="row">
                <Badge tone={decisionTone(l.decision)}>{l.decision}</Badge>
                <span className="muted small">
                  {formatTimestamp(l.created_at)} · chat {l.chat_id} · {l.trigger}
                  {l.motive != null ? ` · motive ${l.motive.toFixed(2)}` : ''} · {l.tokens} tokens
                </span>
              </div>
              {l.reason ? <p className="small">{l.reason}</p> : null}
            </li>
          ))}
        </ul>
      </Disclosure>
    </Card>
  )
}
