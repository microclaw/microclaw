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
  /** Usage footer of the finished turn (`usage_footer`), when enabled. */
  usageFooter?: string
}

// A high-risk tool call paused for the operator.
//
// The console starts its runs with `interactive_approvals`, so the run waits
// and the answer goes to the approvals route (`approvalId`). A run started
// without the flag ends with a text prompt instead; that one is answered by
// sending the option number ("1" approve once, "2" always allow, "3" deny) as
// the next message of the same session.
export type PendingApproval = {
  sessionKey: string
  approvalId: string
  tool: string
  preview: string | null
  /** Button labels, in the order approve once / always allow / deny. */
  options: string[]
  advisory: string | null
  channel?: string
  createdAt?: string
}
