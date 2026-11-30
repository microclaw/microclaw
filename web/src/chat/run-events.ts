// Pure reducer from Server run events (SSE frames of the stream route) to the
// parts of the assistant message being built.
import type { StreamEvent } from '../api/sse'
import type { ApprovalItem } from '../api/types'
import type { ChatMessage, MessagePart, PendingApproval, ToolPart } from './types'

const str = (value: unknown, fallback = ''): string => (typeof value === 'string' ? value : fallback)
const num = (value: unknown): number | undefined => (typeof value === 'number' ? value : undefined)

function appendText(parts: MessagePart[], text: string): MessagePart[] {
  if (!text) return parts
  const last = parts[parts.length - 1]
  if (last?.kind === 'text') return [...parts.slice(0, -1), { kind: 'text', text: last.text + text }]
  return [...parts, { kind: 'text', text }]
}

export function visibleText(parts: MessagePart[]): string {
  return parts.map((part) => (part.kind === 'text' ? part.text : '')).join('')
}

// Tool events carry `call_id` (`tool_use_id` is the pre-0.10 name).
function callId(data: Record<string, unknown>): string {
  return str(data.call_id) || str(data.tool_use_id)
}

export function applyRunEvent(message: ChatMessage, event: StreamEvent): ChatMessage {
  const data = event.payload
  switch (event.event) {
    case 'delta':
      return { ...message, parts: appendText(message.parts, str(data.delta)) }

    case 'tool_start': {
      const id = callId(data)
      const name = str(data.name)
      if (!id || !name) return message
      const part: ToolPart = { kind: 'tool', id, name, args: data.input ?? {}, done: false, isError: false }
      return { ...message, parts: [...message.parts.filter((p) => !(p.kind === 'tool' && p.id === id)), part] }
    }

    case 'tool_result': {
      const id = callId(data)
      const name = str(data.name)
      if (!id || !name) return message
      const result = {
        done: true,
        isError: Boolean(data.is_error),
        // The Server sends a truncated `preview` of the tool output.
        output: data.output ?? data.preview ?? '',
        durationMs: num(data.duration_ms),
        bytes: num(data.bytes),
        statusCode: num(data.status_code),
        errorType: str(data.error_type) || undefined,
      }
      const known = message.parts.some((p) => p.kind === 'tool' && p.id === id)
      const parts: MessagePart[] = known
        ? message.parts.map((p) => (p.kind === 'tool' && p.id === id ? { ...p, ...result } : p))
        : [...message.parts, { kind: 'tool', id, name, args: {}, ...result }]
      return { ...message, parts }
    }

    case 'file_diff':
      return {
        ...message,
        parts: [
          ...message.parts,
          {
            kind: 'diff',
            path: str(data.path, '(file)'),
            diff: str(data.diff),
            added: num(data.added) ?? 0,
            removed: num(data.removed) ?? 0,
            truncated: Boolean(data.truncated),
          },
        ],
      }

    case 'done': {
      // Non-streaming replies (and the approval option card) arrive only in
      // the final `response`; streamed replies already contain it.
      const response = str(data.response).trim()
      const seen = visibleText(message.parts)
      const parts = response && !seen.includes(response)
        ? appendText(message.parts, seen.trim() ? `\n\n${response}` : response)
        : message.parts
      const usage = data.usage && typeof data.usage === 'object' ? (data.usage as Record<string, unknown>) : null
      const usageFooter = usage && typeof usage.footer === 'string' ? usage.footer : undefined
      return { ...message, parts, status: 'done', ...(usageFooter ? { usageFooter } : {}) }
    }

    case 'aborted': {
      const partial = str(data.text).trim()
      const parts = partial && !visibleText(message.parts).trim() ? appendText(message.parts, partial) : message.parts
      return { ...message, parts, status: 'stopped' }
    }

    case 'error':
      return { ...message, status: 'error', error: str(data.error, 'stream error') }

    default:
      return message
  }
}

// Option labels arrive as `{value, label}` objects (plain strings in older
// event shapes).
function optionLabels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  return raw
    .map((option) => (typeof option === 'string' ? option : str((option as Record<string, unknown> | null)?.label)))
    .filter((label) => label !== '')
}

export function approvalFromEvent(sessionKey: string, data: Record<string, unknown>): PendingApproval {
  return {
    sessionKey,
    approvalId: str(data.approval_id),
    tool: str(data.tool, 'tool'),
    preview: typeof data.preview === 'string' ? data.preview : null,
    options: optionLabels(data.options),
    advisory: typeof data.advisory === 'string' ? data.advisory : null,
  }
}

export function approvalFromItem(item: ApprovalItem): PendingApproval {
  return {
    sessionKey: item.session_key,
    approvalId: item.id,
    tool: item.tool || 'tool',
    preview: typeof item.preview === 'string' ? item.preview : null,
    options: optionLabels(item.options),
    advisory: null,
    channel: item.channel,
    createdAt: item.created_at,
  }
}

export function statusFromEvent(event: StreamEvent): string | null {
  const data = event.payload
  switch (event.event) {
    case 'status':
      return str(data.message) || null
    case 'tool_start':
      return `tool: ${str(data.name)}…`
    case 'tool_result':
      return `tool: ${str(data.name)} ${data.is_error ? 'error' : 'ok'}`
    case 'approval_required':
      return `approval required: ${str(data.tool, 'tool')}`
    case 'context_compacted':
      return 'context compacted'
    case 'subagent_started':
      return `sub-agent started${str(data.label) ? `: ${str(data.label)}` : ''}`
    case 'done':
      return 'Done'
    case 'aborted':
      return 'Stopped'
    default:
      return null
  }
}

export function replayNotice(data: Record<string, unknown>): string {
  if (data.replay_truncated !== true) return ''
  return typeof data.oldest_event_id === 'number'
    ? `Stream history was truncated. Recovery resumed from event #${data.oldest_event_id}.`
    : 'Stream history was truncated. Recovery resumed from the earliest available event.'
}
