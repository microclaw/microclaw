// In-memory model of a chat thread. An assistant message is an ordered list
// of parts so text, tool calls and file diffs render in the order the run
// produced them.

export type TextPart = { kind: 'text'; text: string }

export type ToolPart = {
  kind: 'tool'
  id: string
  name: string
  args: unknown
  done: boolean
  isError: boolean
  output?: unknown
  durationMs?: number
  bytes?: number
  statusCode?: number
  errorType?: string
}

export type DiffPart = {
  kind: 'diff'
  path: string
  diff: string
  added: number
  removed: number
  truncated: boolean
}

export type MessagePart = TextPart | ToolPart | DiffPart

export type MessageStatus = 'running' | 'done' | 'error' | 'stopped'

export type ChatMessage = {
  id: string
  role: 'user' | 'assistant'
  parts: MessagePart[]
  createdAt: Date
  status: MessageStatus
  error?: string
}

// A high-risk tool call paused for the operator. Answered by sending the
// option number ("1" approve once, "2" always allow, "3" deny) as the next
// message of the same session; the Server parses numbered replies.
export type PendingApproval = {
  sessionKey: string
  approvalId: string
  tool: string
  preview: string | null
  options: string[]
  advisory: string | null
}
