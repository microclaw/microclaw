// App shell: auth gate, the four pages, and the navigation (a bottom bar on
// phones, a left rail on wide screens).
import { useEffect, useState, type ReactNode } from 'react'
import { api } from './api/client'
import { paths } from './api/paths'
import type { ApprovalDecision, HealthResponse } from './api/types'
import { BootstrapScreen, DefaultPasswordPrompt, LoginScreen } from './auth/auth-screens'
import { useAuth } from './auth/use-auth'
import { DECISIONS } from './chat/approval-card'
import { approvalFromItem } from './chat/run-events'
import type { PendingApproval } from './chat/types'
import { useApprovals } from './chat/use-approvals'
import { useChat } from './chat/use-chat'
import { useTheme } from './lib/theme'
import { ChannelsPage } from './pages/channels-page'
import { ChatPage } from './pages/chat-page'
import { SystemPage } from './pages/system-page'
import { TasksPage } from './pages/tasks-page'
import { ChannelsIcon, ChatIcon, SystemIcon, TasksIcon } from './ui/icons'
import { ThemeContext } from './ui/theme-toggle'

type PageId = 'chat' | 'tasks' | 'channels' | 'system'

const PAGES: { id: PageId; label: string; short?: string; icon: ReactNode }[] = [
  { id: 'chat', label: 'Chat', icon: <ChatIcon /> },
  { id: 'tasks', label: 'Tasks', icon: <TasksIcon /> },
  { id: 'channels', label: 'Channels & Model', short: 'Channels', icon: <ChannelsIcon /> },
  { id: 'system', label: 'System', icon: <SystemIcon /> },
]

function pageFromHash(): PageId {
  const id = window.location.hash.replace(/^#\/?/, '')
  return PAGES.some((page) => page.id === id) ? (id as PageId) : 'chat'
}

function usePage(): [PageId, (page: PageId) => void] {
  const [page, setPage] = useState<PageId>(pageFromHash)
  useEffect(() => {
    const onChange = () => setPage(pageFromHash())
    window.addEventListener('hashchange', onChange)
    return () => window.removeEventListener('hashchange', onChange)
  }, [])
  return [page, (next) => {
    window.location.hash = `#/${next}`
  }]
}

export function App() {
  const theme = useTheme()
  const auth = useAuth()
  const inbox = useApprovals(auth.authenticated)
  const chat = useChat(auth.authenticated, auth.lock, inbox.refresh)
  const [page, navigate] = usePage()
  const [version, setVersion] = useState('')

  useEffect(() => {
    if (!auth.authenticated) {
      setVersion('')
      return
    }
    api<HealthResponse>(paths.health())
      .then((data) => setVersion(String(data.version || '').trim()))
      .catch(() => {})
  }, [auth.authenticated])

  let content: ReactNode
  if (!auth.ready) {
    content = <main className="auth" aria-busy="true" />
  } else if (!auth.hasPassword) {
    content = <BootstrapScreen auth={auth} />
  } else if (!auth.authenticated) {
    content = <LoginScreen auth={auth} />
  } else {
    // Every approval waiting for this operator: the inbox (runs that wait
    // on the Server, from any session) plus, when a run ended with a text
    // prompt instead, the one this tab saw.
    const textApproval = chat.approvalIsText ? chat.pendingApproval : null
    const pending: PendingApproval[] = [
      ...(textApproval ? [textApproval] : []),
      ...inbox.items.map(approvalFromItem),
    ]
    if (chat.pendingApproval && !pending.some((item) => item.approvalId === chat.pendingApproval!.approvalId)) {
      // Raised a moment ago; the inbox has not listed it yet.
      pending.unshift(chat.pendingApproval)
    }
    const threadApproval = chat.pendingApproval
      ?? pending.find((item) => item.sessionKey === chat.sessionKey)
      ?? null
    const answer = (approval: PendingApproval, decision: ApprovalDecision) => {
      if (textApproval?.approvalId === approval.approvalId) {
        // Text path: the option number is the next message of that session.
        void chat.send(String(DECISIONS.indexOf(decision) + 1))
        return
      }
      void inbox.resolve(approval.approvalId, decision).then((done) => {
        if (done) chat.dismissApproval(approval.approvalId)
      })
    }
    const approvals = pending.length
    content = (
      <div className="app">
        <main className="app-main">
          {page === 'chat' ? <ChatPage chat={chat} approval={threadApproval} onAnswer={answer} /> : null}
          {page === 'tasks' ? (
            <TasksPage
              approvals={pending}
              approvalsError={inbox.error}
              onAnswer={answer}
              sessions={chat.sessions}
              sessionKey={chat.sessionKey}
              onOpenSession={(key) => {
                chat.selectSession(key)
                navigate('chat')
              }}
            />
          ) : null}
          {page === 'channels' ? <ChannelsPage /> : null}
          {page === 'system' ? (
            <SystemPage
              auth={auth}
              version={version}
              sessionKey={chat.sessionKey}
              hasSession={chat.messages.length > 0}
            />
          ) : null}
        </main>
        <nav className="nav" aria-label="Pages">
          {PAGES.map((item) => (
            <a key={item.id} href={`#/${item.id}`} aria-current={page === item.id ? 'page' : undefined} aria-label={item.label}>
              {item.icon}
              <span>{item.short ?? item.label}</span>
              {item.id === 'tasks' && approvals > 0 ? <span className="nav-dot" aria-label="approval pending" /> : null}
            </a>
          ))}
        </nav>
        {auth.promptOpen ? <DefaultPasswordPrompt auth={auth} /> : null}
      </div>
    )
  }

  return <ThemeContext.Provider value={theme}>{content}</ThemeContext.Provider>
}
