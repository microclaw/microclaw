// Session list: a column beside the thread on desktop, a sheet on phones.
// Per-session actions (refresh, clear context, delete) sit behind a "more"
// button so they are reachable by touch.
import { useState } from 'react'
import type { SessionItem } from '../api/types'
import { cx } from '../lib/format'
import { Button } from '../ui'
import { MoreIcon, PlusIcon } from '../ui/icons'

function sessionMeta(item: SessionItem): string {
  const ms = Date.parse(item.last_message_time || '')
  const when = Number.isFinite(ms)
    ? new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
    : 'new'
  return `${item.chat_type} · ${when}`
}

export function SessionList({ sessions, selectedKey, onSelect, onNew, onRefresh, onReset, onDelete }: {
  sessions: SessionItem[]
  selectedKey: string
  onSelect: (key: string) => void
  onNew: () => void
  onRefresh: (key: string) => void
  onReset: (key: string) => void
  onDelete: (key: string) => void
}) {
  const [menuKey, setMenuKey] = useState<string | null>(null)
  const act = (fn: (key: string) => void, key: string) => {
    setMenuKey(null)
    fn(key)
  }

  return (
    <div className="sessions" data-testid="session-list">
      <div className="sessions-head">
        <span className="muted small">Sessions · {sessions.length}</span>
        <Button small onClick={onNew}>
          <PlusIcon /> New session
        </Button>
      </div>
      <ul>
        {sessions.map((item) => {
          const key = item.session_key
          return (
            <li key={key} className={cx(key === selectedKey && 'is-active')}>
              <div className="session-row">
                <button
                  type="button"
                  className="session-item"
                  aria-current={key === selectedKey ? 'true' : undefined}
                  onClick={() => onSelect(key)}
                >
                  <span className="session-label">{item.label}</span>
                  <span className="session-meta">{sessionMeta(item)}</span>
                </button>
                <Button
                  variant="ghost"
                  icon
                  aria-label={`Actions for ${item.label}`}
                  aria-expanded={menuKey === key}
                  onClick={() => setMenuKey(menuKey === key ? null : key)}
                >
                  <MoreIcon />
                </Button>
              </div>
              {menuKey === key ? (
                <div className="session-actions">
                  <Button small onClick={() => act(onRefresh, key)}>Refresh</Button>
                  <Button small onClick={() => act(onReset, key)}>Clear context</Button>
                  <Button
                    small
                    variant="danger"
                    onClick={() => {
                      if (window.confirm(`Delete session "${item.label}"? This cannot be undone.`)) act(onDelete, key)
                    }}
                  >
                    Delete
                  </Button>
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>
    </div>
  )
}
