// Memory: every memory the bot keeps, where it came from and when it was
// last used, with search, edit and delete; plus what recent context
// compactions summarized. Backed by /api/v1/memory.
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, errorText, send } from '../api/client'
import { paths } from '../api/paths'
import { formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Disclosure, KeyValues, Notice, SelectField, Switch, TextField, type Tone } from '../ui'
import './memory-section.css'

type MemoryItem = {
  id: number
  content: string
  category: string
  scope: 'global' | 'chat' | 'sender'
  chat_id?: number | null
  chat_title?: string | null
  channel?: string | null
  sender?: string | null
  sender_name?: string | null
  source: string
  origin_message_id?: string | null
  origin_detail?: string | null
  confidence: number
  created_at: string
  updated_at: string
  last_recalled_at?: string | null
  recall_count: number
  is_archived: boolean
  expires_at?: string | null
}

type Provenance = {
  origin_message?: { id: string; sender_name: string; content: string; timestamp: string } | null
  reflector_run?: { id: number; started_at: string; inserted_count: number; updated_count: number } | null
  last_recall?: {
    created_at: string
    message_id?: string | null
    sender?: string | null
    sender_name?: string | null
    selected_count: number
    candidate_count: number
  } | null
  supersedes: { memory_id: number; reason?: string | null; created_at: string }[]
  superseded_by: { memory_id: number; reason?: string | null; created_at: string }[]
}

type Compaction = {
  id: number
  chat_id: number
  channel: string
  created_at: string
  method: string
  messages_summarized: number
  messages_kept: number
  tokens_before: number
  tokens_after: number
  summary: string
  reinjected?: { user_messages?: string[]; files?: string[] }
}

const PAGE = 20

const KIND_OPTIONS = [
  { value: '', label: 'All kinds' },
  { value: 'PROFILE', label: 'Profile' },
  { value: 'KNOWLEDGE', label: 'Knowledge' },
  { value: 'EVENT', label: 'Event' },
  { value: 'RAPPORT', label: 'Running joke' },
]

const SOURCE_LABELS: Record<string, string> = {
  reflector: 'reflector',
  reflector_conflict: 'reflector',
  explicit: '“remember” request',
  explicit_conflict: '“remember” request',
  write_memory_tool: 'write_memory tool',
  tool: 'memory tool',
  user_fix: 'user correction',
  legacy: 'older version',
  mcp_memory: 'external provider',
}

// The origin detail is the more specific; reflector runs keep both.
function writtenBy(item: MemoryItem): string {
  const label = SOURCE_LABELS[item.source] || item.source
  const detail = item.origin_detail?.trim()
  if (!detail) return label
  return item.source.startsWith('reflector') ? `${label} (${detail})` : detail
}

function scopeBadge(item: MemoryItem): { label: string; tone: Tone; title: string } {
  if (item.scope === 'global') return { label: 'global', tone: 'warn', title: 'Shared by every chat' }
  if (item.scope === 'sender' && item.sender) {
    const who = item.sender_name || item.sender
    return { label: who, tone: 'accent', title: `Only recalled when ${who} (${item.sender}) is answered` }
  }
  return { label: 'chat-wide', tone: 'neutral', title: 'Recalled for everyone in this chat' }
}

function chatLabel(item: MemoryItem): string {
  if (item.chat_id == null) return 'all chats'
  const title = item.chat_title?.trim()
  return title ? `${title} (${item.channel || 'chat'} ${item.chat_id})` : `${item.channel || 'chat'} ${item.chat_id}`
}

function MemoryWhy({ item }: { item: MemoryItem }) {
  const [data, setData] = useState<Provenance | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api<{ provenance: Provenance }>(paths.memory(item.id))
      .then((res) => setData(res.provenance))
      .catch((err) => setError(errorText(err)))
  }, [item.id, item.updated_at])

  if (error) return <Notice tone="danger">{error}</Notice>
  if (!data) return <p className="muted small">Loading…</p>
  const origin = data.origin_message
  const recall = data.last_recall
  const rows: [string, ReactNode][] = [
    ['Written by', writtenBy(item)],
    [
      'From message',
      origin ? (
        <>
          <strong>{origin.sender_name}</strong>, {formatTimestamp(origin.timestamp)}: <q>{origin.content}</q>
        </>
      ) : item.origin_message_id ? (
        `${item.origin_message_id} (no longer stored)`
      ) : (
        'not recorded'
      ),
    ],
    ['Chat', chatLabel(item)],
    [
      'Last recalled',
      recall
        ? `${formatTimestamp(recall.created_at)} · answering ${recall.sender_name || recall.sender || (recall.message_id ? `message ${recall.message_id}` : 'a scheduled run')} · ${recall.selected_count} of ${recall.candidate_count} memories used`
        : 'never',
    ],
    ['Recalled', `${item.recall_count} time${item.recall_count === 1 ? '' : 's'}`],
    ['Confidence', item.confidence.toFixed(2)],
    ['Created', formatTimestamp(item.created_at)],
    ['Updated', formatTimestamp(item.updated_at)],
  ]
  if (data.reflector_run) {
    rows.splice(1, 0, [
      'Reflector run',
      `#${data.reflector_run.id} at ${formatTimestamp(data.reflector_run.started_at)} (${data.reflector_run.inserted_count} new, ${data.reflector_run.updated_count} updated)`,
    ])
  }
  for (const edge of data.supersedes) rows.push(['Replaces', `#${edge.memory_id} (${edge.reason || 'update'})`])
  for (const edge of data.superseded_by) rows.push(['Replaced by', `#${edge.memory_id} (${edge.reason || 'update'})`])
  if (item.expires_at) rows.push(['Expires', formatTimestamp(item.expires_at)])
  return (
    <div className="subcard" data-testid="memory-why">
      <KeyValues rows={rows} />
    </div>
  )
}

function MemoryEditor({ item, onSaved, onCancel }: {
  item: MemoryItem
  onSaved: (message: string) => void
  onCancel: () => void
}) {
  const [content, setContent] = useState(item.content)
  const [category, setCategory] = useState(item.category)
  const [chatWide, setChatWide] = useState(item.scope !== 'sender')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const save = async (event: FormEvent) => {
    event.preventDefault()
    if (!content.trim()) return setError('The memory text cannot be empty.')
    setBusy(true)
    setError('')
    try {
      const body: Record<string, unknown> = { content, category }
      if (item.scope === 'sender' && chatWide) body.chat_wide = true
      await send('PATCH', paths.memory(item.id), body)
      onSaved(`Memory #${item.id} saved.`)
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="subcard" onSubmit={(e) => void save(e)} data-testid="memory-edit-form">
      <div className="field">
        <label htmlFor={`memory-text-${item.id}`}>Memory text</label>
        <textarea
          id={`memory-text-${item.id}`}
          className="input"
          rows={3}
          maxLength={300}
          value={content}
          onChange={(e) => setContent(e.target.value)}
        />
      </div>
      <SelectField label="Kind" value={category} options={KIND_OPTIONS.slice(1)} onChange={setCategory} />
      {item.scope === 'sender' ? (
        <Switch
          label="Visible to everyone in the chat"
          help={`Off: only recalled when ${item.sender_name || item.sender} is answered.`}
          checked={chatWide}
          onChange={setChatWide}
        />
      ) : null}
      {error ? <Notice tone="danger">{error}</Notice> : null}
      <div className="row end">
        <Button onClick={onCancel} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Saving…' : 'Save'}</Button>
      </div>
    </form>
  )
}

function MemoryRow({ item, onChanged, onError }: {
  item: MemoryItem
  onChanged: (message: string) => void
  onError: (message: string) => void
}) {
  const [open, setOpen] = useState<'why' | 'edit' | null>(null)
  const [busy, setBusy] = useState(false)
  const scope = scopeBadge(item)

  const remove = async () => {
    if (!window.confirm(`Delete memory #${item.id}? It is removed for good and no longer recalled.`)) return
    setBusy(true)
    try {
      await send('DELETE', paths.memory(item.id))
      onChanged(`Memory #${item.id} deleted.`)
    } catch (err) {
      onError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <li className="item" data-testid="memory-item" data-memory-id={item.id}>
      <div className="row wrap">
        <Badge>{item.category.toLowerCase()}</Badge>
        <Badge tone={scope.tone} title={scope.title}>{scope.label}</Badge>
        <Badge title="How it was written">{SOURCE_LABELS[item.source] || item.source}</Badge>
        {item.is_archived ? <Badge tone="warn">archived</Badge> : null}
      </div>
      <p className="memory-text">{item.content}</p>
      <p className="muted small">
        #{item.id} · {chatLabel(item)} · saved {formatTimestamp(item.created_at)} ·{' '}
        {item.last_recalled_at
          ? `recalled ${item.recall_count}× (last ${formatTimestamp(item.last_recalled_at)})`
          : 'never recalled'}
      </p>
      <div className="row wrap">
        <Button small onClick={() => setOpen(open === 'why' ? null : 'why')} aria-expanded={open === 'why'}>
          {open === 'why' ? 'Hide details' : 'Why'}
        </Button>
        <Button small onClick={() => setOpen(open === 'edit' ? null : 'edit')}>Edit</Button>
        <Button small variant="danger" disabled={busy} onClick={() => void remove()}>Delete</Button>
      </div>
      {open === 'why' ? <MemoryWhy item={item} /> : null}
      {open === 'edit' ? (
        <MemoryEditor
          item={item}
          onCancel={() => setOpen(null)}
          onSaved={(message) => {
            setOpen(null)
            onChanged(message)
          }}
        />
      ) : null}
    </li>
  )
}

function CompactionList() {
  const [items, setItems] = useState<Compaction[]>([])
  const [total, setTotal] = useState(0)
  const [error, setError] = useState('')

  useEffect(() => {
    api<{ compactions?: Compaction[]; total?: number }>(paths.memoryCompactions(10))
      .then((res) => {
        setItems(Array.isArray(res.compactions) ? res.compactions : [])
        setTotal(Number(res.total || 0))
      })
      .catch((err) => setError(errorText(err)))
  }, [])

  return (
    <Disclosure
      title="Recent compactions"
      meta={total > 0 ? <Badge>{total}</Badge> : null}
      testId="memory-compactions"
    >
      <p className="muted small">
        When a conversation grows too long, older messages are summarized. Each summary and what was kept verbatim is recorded here.
      </p>
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {items.length === 0 && !error ? <p className="muted" data-testid="compactions-empty">No compactions yet.</p> : null}
      <ul className="list">
        {items.map((c) => {
          const words = c.reinjected?.user_messages?.length || 0
          const files = c.reinjected?.files || []
          return (
            <li key={c.id} className="item" data-testid="compaction-item">
              <div className="row wrap">
                <strong>{formatTimestamp(c.created_at)}</strong>
                <Badge tone={c.method === 'fallback' ? 'warn' : 'neutral'}>{c.method}</Badge>
                <span className="muted small">{c.channel} {c.chat_id}</span>
              </div>
              <p className="muted small">
                {c.messages_summarized} messages summarized, {c.messages_kept} kept · ~{c.tokens_before} → ~{c.tokens_after} tokens
                {words > 0 ? ` · ${words} of your messages re-injected` : ''}
                {files.length > 0 ? ` · ${files.length} changed file${files.length === 1 ? '' : 's'} listed` : ''}
              </p>
              <details className="disclosure">
                <summary><span className="disclosure-title">Summary</span></summary>
                <div className="disclosure-body">
                  <pre className="report memory-summary">{c.summary}</pre>
                  {files.length > 0 ? <p className="muted small">Files: {files.join(', ')}</p> : null}
                </div>
              </details>
            </li>
          )
        })}
      </ul>
    </Disclosure>
  )
}

export function MemorySection() {
  const [items, setItems] = useState<MemoryItem[]>([])
  const [total, setTotal] = useState(0)
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('')
  const [archived, setArchived] = useState(false)
  const [applied, setApplied] = useState({ q: '', kind: '', archived: false })
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(
    async (offset = 0) => {
      setLoading(true)
      try {
        const res = await api<{ memories?: MemoryItem[]; total?: number }>(
          paths.memories({
            q: applied.q || undefined,
            category: applied.kind || undefined,
            include_archived: applied.archived,
            limit: PAGE,
            offset,
          }),
        )
        const page = Array.isArray(res.memories) ? res.memories : []
        setItems((prev) => (offset === 0 ? page : [...prev, ...page]))
        setTotal(Number(res.total || 0))
        setError('')
      } catch (err) {
        setError(errorText(err))
      } finally {
        setLoading(false)
      }
    },
    [applied],
  )

  useEffect(() => {
    void load(0)
  }, [load])

  const submit = (event: FormEvent) => {
    event.preventDefault()
    setNotice('')
    setApplied({ q: search.trim(), kind, archived })
  }

  const filtered = Boolean(applied.q || applied.kind || applied.archived)

  return (
    <Card
      title="Memory"
      description="What the bot remembers, where each memory came from and when it was last used. In group chats a memory about one person is only recalled when that person is answered."
      actions={<Button small onClick={() => void load(0)} disabled={loading}>Refresh</Button>}
      testId="memory"
    >
      <form className="memory-search" onSubmit={submit} data-testid="memory-search" role="search">
        <TextField
          label="Search memories"
          type="search"
          placeholder="e.g. coffee"
          value={search}
          onChange={setSearch}
          enterKeyHint="search"
        />
        <SelectField label="Kind" value={kind} options={KIND_OPTIONS} onChange={setKind} />
        <Switch label="Include archived" checked={archived} onChange={setArchived} />
        <div className="row end">
          <Button type="submit" variant="primary">Search</Button>
        </div>
      </form>

      {error ? <Notice tone="danger">{error}</Notice> : null}
      {notice ? <Notice tone="ok" testId="memory-notice">{notice}</Notice> : null}
      <p className="muted small" data-testid="memory-count">
        {total === 0
          ? ''
          : `${items.length} of ${total} memor${total === 1 ? 'y' : 'ies'}${filtered ? ' matching' : ''}, newest first`}
      </p>
      {items.length === 0 && !loading && !error ? (
        <p className="muted" data-testid="memory-empty">
          {filtered ? 'No memories match.' : 'No memories yet. The bot saves them as you talk to it.'}
        </p>
      ) : null}
      <ul className="list">
        {items.map((item) => (
          <MemoryRow
            key={`${item.id}:${item.updated_at}`}
            item={item}
            onError={(message) => setError(message)}
            onChanged={(message) => {
              setNotice(message)
              setError('')
              void load(0)
            }}
          />
        ))}
      </ul>
      {items.length < total ? (
        <div className="row">
          <Button onClick={() => void load(items.length)} disabled={loading}>
            {loading ? 'Loading…' : 'Load more'}
          </Button>
        </div>
      ) : null}

      <CompactionList />
    </Card>
  )
}
