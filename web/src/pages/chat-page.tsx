// Chat page: session list beside the thread on desktop, a sheet on phones.
import { useState } from 'react'
import { Composer } from '../chat/composer'
import { SessionList } from '../chat/session-list'
import { Thread } from '../chat/thread'
import type { ChatState } from '../chat/use-chat'
import { Button, Notice } from '../ui'
import { CloseIcon, ListIcon, PlusIcon } from '../ui/icons'
import { ThemeToggle } from '../ui/theme-toggle'

export function ChatPage({ chat }: { chat: ChatState }) {
  const [sheetOpen, setSheetOpen] = useState(false)
  const close = () => setSheetOpen(false)

  const list = (
    <SessionList
      sessions={chat.sessions}
      selectedKey={chat.sessionKey}
      onSelect={(key) => {
        chat.selectSession(key)
        close()
      }}
      onNew={() => {
        chat.newSession()
        close()
      }}
      onRefresh={(key) => void chat.refreshSession(key)}
      onReset={(key) => void chat.resetSession(key)}
      onDelete={(key) => void chat.deleteSession(key)}
    />
  )

  return (
    <div className="chat">
      <aside className="chat-side">{list}</aside>

      {sheetOpen ? (
        <div className="sheet" role="dialog" aria-modal="true" aria-label="Sessions">
          <button type="button" className="sheet-backdrop" aria-label="Close sessions" onClick={close} />
          <div className="sheet-panel">
            <div className="sheet-head">
              <strong>Sessions</strong>
              <Button variant="ghost" icon onClick={close} aria-label="Close sessions">
                <CloseIcon />
              </Button>
            </div>
            {list}
          </div>
        </div>
      ) : null}

      <section className="chat-main">
        <header className="page-head">
          <Button variant="ghost" icon className="only-narrow" onClick={() => setSheetOpen(true)} aria-label="Open sessions">
            <ListIcon />
          </Button>
          <div className="chat-title">
            <h1 data-testid="session-title">{chat.selectedLabel}</h1>
            <span className="muted small" data-testid="run-status">
              {chat.sending ? <span className="dot" aria-hidden="true" /> : null}
              {chat.statusText}
            </span>
          </div>
          <div className="row">
            <Button variant="ghost" icon className="only-narrow" onClick={chat.newSession} aria-label="New session">
              <PlusIcon />
            </Button>
            <ThemeToggle />
          </div>
        </header>

        {chat.notice || chat.error ? (
          <div className="chat-notices">
            {chat.notice ? <Notice tone="warn">{chat.notice}</Notice> : null}
            {chat.error ? <Notice tone="danger">{chat.error}</Notice> : null}
          </div>
        ) : null}

        <Thread
          messages={chat.messages}
          approval={chat.pendingApproval}
          onAnswer={(reply) => void chat.send(reply)}
          busy={chat.sending}
        />

        <Composer
          running={chat.sending}
          disabled={chat.readOnly}
          disabledReason="Read-only: reply from the original channel."
          onSend={chat.send}
          onCancel={chat.cancel}
        />
      </section>
    </div>
  )
}
