// One chat message: user bubble, or assistant text with tool-call cards,
// file diffs and the collapsed thinking segment.
import { Suspense, lazy, memo } from 'react'
import { formatTime, formatUnknown } from '../lib/format'
import { extractThinkSegments } from '../lib/think'
import { Badge } from '../ui'
import type { ChatMessage, DiffPart, ToolPart } from './types'

const Markdown = lazy(() => import('./markdown'))

function AssistantText({ text }: { text: string }) {
  return (
    <div className="md">
      <Suspense fallback={<p className="plain">{text}</p>}>
        <Markdown text={text} />
      </Suspense>
    </div>
  )
}

function argsPreview(args: unknown): string {
  if (args && typeof args === 'object') {
    const record = args as Record<string, unknown>
    const first = record.command ?? record.path ?? record.file_path ?? record.query ?? record.url ?? record.pattern
    if (typeof first === 'string') return first
    if (Object.keys(record).length === 0) return ''
  }
  return formatUnknown(args).replace(/\s+/g, ' ')
}

function ToolCard({ part }: { part: ToolPart }) {
  const state = !part.done ? 'running' : part.isError ? 'error' : 'done'
  const hasArgs = part.args && typeof part.args === 'object' ? Object.keys(part.args).length > 0 : Boolean(part.args)
  return (
    <details className="tool-card" data-testid="tool-card" data-state={state}>
      <summary>
        <span className="tool-name">{part.name}</span>
        <span className="tool-args">{argsPreview(part.args)}</span>
        <Badge tone={state === 'error' ? 'danger' : state === 'done' ? 'ok' : 'accent'}>{state}</Badge>
      </summary>
      <div className="tool-body">
        {hasArgs ? (
          <>
            <div className="tool-label">Arguments</div>
            <pre>{formatUnknown(part.args)}</pre>
          </>
        ) : null}
        {part.done ? (
          <>
            <div className="tool-label">
              Result
              {typeof part.durationMs === 'number' ? ` · ${part.durationMs}ms` : ''}
              {typeof part.bytes === 'number' ? ` · ${part.bytes}b` : ''}
              {typeof part.statusCode === 'number' ? ` · status ${part.statusCode}` : ''}
              {part.errorType ? ` · ${part.errorType}` : ''}
            </div>
            {part.output !== undefined && part.output !== '' ? <pre>{formatUnknown(part.output)}</pre> : null}
          </>
        ) : null}
      </div>
    </details>
  )
}

function DiffCard({ part }: { part: DiffPart }) {
  return (
    <details className="tool-card diff-card" data-testid="file-diff" open>
      <summary>
        <span className="tool-name">{part.path}</span>
        <span className="tool-args" />
        <span className="diff-stat">
          <span className="diff-add">+{part.added}</span> <span className="diff-del">−{part.removed}</span>
        </span>
      </summary>
      <pre className="diff">
        {part.diff.split('\n').map((line, index) => (
          <span
            key={index}
            className={
              line.startsWith('+') && !line.startsWith('+++')
                ? 'diff-add'
                : line.startsWith('-') && !line.startsWith('---')
                  ? 'diff-del'
                  : line.startsWith('@@')
                    ? 'diff-hunk'
                    : undefined
            }
          >
            {line}
            {'\n'}
          </span>
        ))}
      </pre>
      {part.truncated ? <div className="tool-label">Diff truncated.</div> : null}
    </details>
  )
}

export const Message = memo(function Message({ message }: { message: ChatMessage }) {
  if (message.role === 'user') {
    return (
      <div className="msg msg-user" data-testid="message-user">
        <div className="bubble">{message.parts.map((part) => (part.kind === 'text' ? part.text : '')).join('')}</div>
        <time>{formatTime(message.createdAt)}</time>
      </div>
    )
  }

  const think: string[] = []
  const rendered = message.parts.map((part, index) => {
    if (part.kind === 'tool') return <ToolCard key={part.id} part={part} />
    if (part.kind === 'diff') return <DiffCard key={`diff-${index}`} part={part} />
    const extracted = extractThinkSegments(part.text)
    think.push(...extracted.thinkSegments)
    return extracted.visibleText.trim() ? <AssistantText key={`text-${index}`} text={extracted.visibleText} /> : null
  })
  const hasContent = rendered.some(Boolean)

  return (
    <div className="msg msg-assistant" data-testid="message-assistant" data-status={message.status}>
      {think.length > 0 ? (
        <details className="think">
          <summary>Thinking</summary>
          <pre>{think.join('\n\n')}</pre>
        </details>
      ) : null}
      {rendered}
      {message.status === 'running' && !hasContent ? (
        <div className="typing" aria-live="polite">
          <span /> <span /> <span /> <em>Thinking</em>
        </div>
      ) : null}
      {message.status === 'error' ? (
        <div className="notice tone-danger" role="alert" data-testid="message-error">
          {message.error || 'The run failed.'}
        </div>
      ) : null}
      {message.status === 'stopped' ? <div className="muted small">Stopped.</div> : null}
      {message.status !== 'running' ? (
        <div className="msg-meta">
          <time>{formatTime(message.createdAt)}</time>
          {message.usageFooter ? (
            <span className="usage-footer" data-testid="usage-footer" title="Tokens (and estimated cost) of this reply">
              {message.usageFooter}
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  )
})
