// Scrolling message list. Sticks to the bottom while new content streams in,
// unless the operator has scrolled up to read.
import { useEffect, useLayoutEffect, useRef } from 'react'
import type { ApprovalDecision } from '../api/types'
import { ApprovalCard } from './approval-card'
import { Message } from './message'
import type { ChatMessage, PendingApproval } from './types'

export function Thread({ messages, approval, onAnswer, busy }: {
  messages: ChatMessage[]
  approval: PendingApproval | null
  onAnswer: (approval: PendingApproval, decision: ApprovalDecision) => void
  busy?: boolean
}) {
  const scroller = useRef<HTMLDivElement | null>(null)
  const pinned = useRef(true)

  useEffect(() => {
    const el = scroller.current
    if (!el) return
    const onScroll = () => {
      pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80
    }
    el.addEventListener('scroll', onScroll, { passive: true })
    return () => el.removeEventListener('scroll', onScroll)
  }, [])

  useLayoutEffect(() => {
    const el = scroller.current
    if (el && pinned.current) el.scrollTop = el.scrollHeight
  }, [messages, approval])

  return (
    <div className="thread" ref={scroller} data-testid="thread">
      <div className="thread-inner">
        {messages.length === 0 ? (
          <div className="empty">
            <p>How can I help you today?</p>
          </div>
        ) : (
          messages.map((message) => <Message key={message.id} message={message} />)
        )}
        {approval ? <ApprovalCard approval={approval} onAnswer={(decision) => onAnswer(approval, decision)} disabled={busy} /> : null}
      </div>
    </div>
  )
}
