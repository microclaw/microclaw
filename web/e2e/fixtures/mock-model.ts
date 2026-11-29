import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

// A scripted OpenAI-compatible model, so the real Server can run real turns
// (tool calls, approvals, queued messages) in the browser tests without a
// provider key. It speaks just enough of `POST /v1/chat/completions`
// (streaming and not) for the Server's OpenAI client.
//
// The reply is decided by the last message of the request:
//   - a tool result           -> "The command printed: <output>"
//   - a user text with `run: <command>` -> one `bash` tool call
//   - a user text with `slow` -> the echo below, after SLOW_MS
//   - anything else           -> "echo: <text>"

export const SLOW_MS = 2_500

export interface MockModel {
  /** Base URL for `llm_base_url` (ends in /v1). */
  baseURL: string
  /** Every chat-completions request body received so far. */
  readonly requests: Record<string, any>[]
  stop(): Promise<void>
}

type Reply = { text: string; delayMs: number } | { command: string }

function textOf(content: unknown): string {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === 'string' ? part : typeof part?.text === 'string' ? part.text : ''))
      .join('\n')
  }
  return ''
}

function decide(body: Record<string, any>): Reply {
  const messages: Record<string, any>[] = Array.isArray(body.messages) ? body.messages : []
  const last = messages[messages.length - 1] ?? {}
  if (last.role === 'tool') {
    return { text: `The command printed: ${textOf(last.content).trim().slice(0, 200)}`, delayMs: 0 }
  }
  const lastUser = [...messages].reverse().find((message) => message.role === 'user')
  // The Server wraps the user's words (sender name, time); match on the
  // text itself wherever it sits.
  const text = textOf(lastUser?.content)
  const run = text.match(/run:\s*([^\n<]+)/)
  if (run) return { command: run[1].trim() }
  const said = (text.match(/say:\s*([^\n<]+)/)?.[1] ?? text).trim().slice(0, 200)
  return { text: `echo: ${said}`, delayMs: /\bslow\b/.test(text) ? SLOW_MS : 0 }
}

function completionMessage(reply: Reply) {
  if ('command' in reply) {
    return {
      role: 'assistant',
      content: null,
      tool_calls: [
        { id: `call_${Date.now()}`, type: 'function', function: { name: 'bash', arguments: JSON.stringify({ command: reply.command }) } },
      ],
    }
  }
  return { role: 'assistant', content: reply.text }
}

const USAGE = { prompt_tokens: 11, completion_tokens: 7, total_tokens: 18 }

async function respond(req: IncomingMessage, res: ServerResponse, requests: Record<string, any>[]) {
  let raw = ''
  for await (const chunk of req) raw += chunk
  let body: Record<string, any> = {}
  try {
    body = JSON.parse(raw || '{}')
  } catch {
    // answered below as an echo of nothing
  }
  if (req.method !== 'POST' || !req.url?.endsWith('/chat/completions')) {
    res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ error: { message: 'not found' } }))
    return
  }
  requests.push(body)
  const reply = decide(body)
  if ('text' in reply && reply.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, reply.delayMs))
  const id = `chatcmpl-mock-${requests.length}`
  const model = String(body.model || 'mock')
  const message = completionMessage(reply)
  const finish = 'command' in reply ? 'tool_calls' : 'stop'

  if (!body.stream) {
    res.writeHead(200, { 'content-type': 'application/json' }).end(
      JSON.stringify({ id, object: 'chat.completion', model, choices: [{ index: 0, message, finish_reason: finish }], usage: USAGE }),
    )
    return
  }

  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
  const chunk = (payload: Record<string, unknown>) =>
    res.write(`data: ${JSON.stringify({ id, object: 'chat.completion.chunk', model, ...payload })}\n\n`)
  if ('command' in reply) {
    chunk({
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          tool_calls: [{ index: 0, ...message.tool_calls![0] }],
        },
        finish_reason: null,
      }],
    })
  } else {
    // Two deltas, so the browser sees the reply arrive as a stream.
    const half = Math.ceil(reply.text.length / 2)
    chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: reply.text.slice(0, half) }, finish_reason: null }] })
    chunk({ choices: [{ index: 0, delta: { content: reply.text.slice(half) }, finish_reason: null }] })
  }
  chunk({ choices: [{ index: 0, delta: {}, finish_reason: finish }] })
  chunk({ choices: [], usage: USAGE })
  res.end('data: [DONE]\n\n')
}

export async function startMockModel(): Promise<MockModel> {
  const requests: Record<string, any>[] = []
  const server: Server = createServer((req, res) => {
    respond(req, res, requests).catch((err) => {
      if (!res.headersSent) res.writeHead(500)
      res.end(String(err))
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    baseURL: `http://127.0.0.1:${port}/v1`,
    requests,
    stop: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}
