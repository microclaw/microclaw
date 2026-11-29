import type { Page, Route } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { apiPath, expectNoHorizontalOverflow, openPage, send, signIn } from '../fixtures/console'

// What the thread does with the Server's run events (src/web/stream.rs),
// replayed through stubbed send/stream routes: a file diff, a provider error
// and a never-ending stream are not something the scripted model of the other
// specs can produce. Real turns, approvals and queued messages are covered
// without stubs in approvals.spec.ts.

type RunEvent = [event: string, data: Record<string, unknown>]

const sse = (events: RunEvent[]) =>
  events.map(([event, data], index) => `id: ${index + 1}\nevent: ${event}\ndata: ${JSON.stringify(data)}\n\n`).join('')

// Each sent message consumes the next scripted run.
async function stubRuns(page: Page, runs: RunEvent[][]) {
  const sent: string[] = []
  const cancelled: string[] = []
  const pending = new Map<string, RunEvent[]>()
  await page.route(`**${apiPath('/chat/stream')}`, (route: Route) => {
    sent.push(route.request().postDataJSON().message)
    const runId = `run-${sent.length}`
    pending.set(runId, runs[sent.length - 1] ?? [['done', { response: '' }]])
    return route.fulfill({ json: { ok: true, run_id: runId } })
  })
  await page.route(new RegExp(`${apiPath('/runs/')}[^/]+/events`), (route: Route) => {
    const runId = new URL(route.request().url()).pathname.split('/').slice(-2)[0]
    return route.fulfill({ contentType: 'text/event-stream', body: sse(pending.get(runId) ?? []) })
  })
  await page.route(new RegExp(`${apiPath('/runs/')}[^/]+/cancel$`), (route: Route) => {
    cancelled.push(route.request().url().split('/').slice(-2)[0])
    return route.fulfill({ json: { ok: true, aborted: true } })
  })
  return { sent, cancelled }
}

test('renders streamed text, a tool call with its arguments, and a file diff', async ({ page, errors }) => {
  await stubRuns(page, [[
    ['status', { message: 'running' }],
    ['delta', { delta: 'Let me **edit** ' }],
    ['delta', { delta: 'the file.' }],
    ['tool_start', { call_id: 'c1', name: 'edit_file', input: { path: 'notes/todo.md', old_string: 'a', new_string: 'b' } }],
    ['file_diff', { path: 'notes/todo.md', diff: '--- a/notes/todo.md\n+++ b/notes/todo.md\n@@ -1 +1 @@\n-buy milk\n+buy oat milk', added: 1, removed: 1, truncated: false }],
    ['tool_result', { call_id: 'c1', name: 'edit_file', is_error: false, preview: 'edited notes/todo.md', duration_ms: 12, bytes: 20 }],
    ['delta', { delta: 'Done — updated `notes/todo.md`.' }],
    ['done', { response: 'Done — updated `notes/todo.md`.' }],
  ]])
  await signIn(page)
  await send(page, 'please update my todo')

  const reply = page.getByTestId('message-assistant')
  await expect(reply).toHaveAttribute('data-status', 'done')
  await expect(reply.locator('strong')).toHaveText('edit')
  await expect(reply).toContainText('Done — updated notes/todo.md.')
  // The final response is already in the stream; it must not be repeated.
  expect((await reply.innerText()).match(/Done — updated/g)).toHaveLength(1)

  const tool = page.getByTestId('tool-card')
  await expect(tool).toHaveAttribute('data-state', 'done')
  await expect(tool.locator('summary')).toContainText('edit_file')
  await expect(tool.locator('summary')).toContainText('notes/todo.md')
  await tool.locator('summary').click()
  await expect(tool).toContainText('"old_string": "a"')
  await expect(tool).toContainText('edited notes/todo.md')
  await expect(tool).toContainText('12ms')

  const diff = page.getByTestId('file-diff')
  await expect(diff.locator('summary')).toContainText('notes/todo.md')
  await expect(diff.locator('summary')).toContainText('+1')
  await expect(diff.locator('.diff-add').filter({ hasText: '+buy oat milk' })).toBeVisible()
  await expect(diff.locator('.diff-del').filter({ hasText: '-buy milk' })).toBeVisible()

  await expectNoHorizontalOverflow(page, 'Chat with tool card and diff')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('a run that ends with a text approval prompt shows the card once and answers with the option number', async ({ page, errors }) => {
  // The text path: a run started without `interactive_approvals` (another
  // client, an older Server) ends on the approval, and its final response is
  // the numbered prompt. The console shows the card instead of that text.
  const prompt = "High-risk tool 'bash' is waiting for your confirmation.\n1. Approve once\n2. Always allow 'bash' in this chat\n3. Deny"
  const approvalRun: RunEvent[] = [
    ['tool_start', { call_id: 'c1', name: 'bash', input: { command: 'rm -rf build' } }],
    ['tool_result', { call_id: 'c1', name: 'bash', is_error: true, preview: 'waiting for confirmation' }],
    ['approval_required', {
      approval_id: 'ap-1',
      tool: 'bash',
      preview: 'rm -rf build',
      options: [
        { value: '1', label: 'Approve once', kind: 'primary', decision: 'approve' },
        { value: '2', label: "Always allow 'bash' in this chat", kind: 'secondary', decision: 'approve' },
        { value: '3', label: 'Deny', kind: 'danger', decision: 'deny' },
      ],
      advisory: 'CAUTION deletes a directory',
    }],
    ['done', { response: prompt }],
  ]
  const { sent } = await stubRuns(page, [
    approvalRun,
    [['delta', { delta: 'Removed the build directory.' }], ['done', { response: 'Removed the build directory.' }]],
    approvalRun,
    [['done', { response: 'Okay, I will not run it.' }]],
  ])
  const resolved: string[] = []
  page.on('request', (req) => {
    if (req.method() === 'POST' && new URL(req.url()).pathname.startsWith(apiPath('/approvals/'))) resolved.push(req.url())
  })
  await signIn(page)
  await send(page, 'clean the build directory')

  const card = page.getByTestId('approval-card')
  await expect(card).toContainText('Approval required: bash')
  await expect(card).toContainText('rm -rf build')
  await expect(card).toContainText('Reviewer: CAUTION deletes a directory')
  await expect(card.getByRole('button')).toHaveText(['Approve once', "Always allow 'bash' in this chat", 'Deny'])
  // The options are shown once: on the card, not again as numbered text.
  await expect(page.getByTestId('message-assistant')).toHaveAttribute('data-status', 'done')
  await expect(page.getByTestId('message-assistant')).not.toContainText('waiting for your confirmation')
  await expect(page.getByTestId('thread').getByText('Approve once')).toHaveCount(1)
  await expectNoHorizontalOverflow(page, 'Chat with approval card')

  // The same approval is offered on the Tasks page, and survives the trip.
  await openPage(page, 'Tasks')
  await expect(page.getByTestId('approvals').getByTestId('approval-card')).toContainText('rm -rf build')
  await expectNoHorizontalOverflow(page, 'Tasks with approval card')
  await openPage(page, 'Chat')

  // Approve: the reply "1" goes through the normal message path.
  await page.getByTestId('approval-card').getByRole('button', { name: 'Approve once' }).click()
  await expect(page.getByTestId('approval-card')).toHaveCount(0)
  await expect(page.getByTestId('message-assistant').last()).toContainText('Removed the build directory.')
  expect(sent).toEqual(['clean the build directory', '1'])

  // Deny, this time from the Tasks page.
  await send(page, 'clean it again')
  await expect(page.getByTestId('approval-card')).toBeVisible()
  await openPage(page, 'Tasks')
  await page.getByTestId('approvals').getByRole('button', { name: 'Deny' }).click()
  await expect(page.getByTestId('approvals-empty')).toBeVisible()
  await openPage(page, 'Chat')
  await expect(page.getByTestId('message-assistant').last()).toContainText('Okay, I will not run it.')
  expect(sent).toEqual(['clean the build directory', '1', 'clean it again', '3'])
  // Nothing was waiting on the Server, so the approvals route was not used.
  expect(resolved).toEqual([])
  expect(errors.pageErrors).toEqual([])
})

test('starts every run with in-run approvals', async ({ page }) => {
  const bodies: Record<string, unknown>[] = []
  await page.route(`**${apiPath('/chat/stream')}`, (route) => {
    bodies.push(route.request().postDataJSON())
    return route.fulfill({ json: { ok: true, run_id: 'run-flag' } })
  })
  await page.route(new RegExp(`${apiPath('/runs/')}[^/]+/events`), (route) =>
    route.fulfill({ contentType: 'text/event-stream', body: sse([['done', { response: 'ok' }]]) }),
  )
  await signIn(page)
  await send(page, 'hello')
  await expect(page.getByTestId('message-assistant')).toHaveAttribute('data-status', 'done')
  expect(bodies).toHaveLength(1)
  expect(bodies[0]).toMatchObject({ message: 'hello', interactive_approvals: true })
})

test('stops a running turn through the cancel route', async ({ page }) => {
  const sent: string[] = []
  const cancelled: string[] = []
  await page.route(`**${apiPath('/chat/stream')}`, (route) => {
    sent.push(route.request().postDataJSON().message)
    return route.fulfill({ json: { ok: true, run_id: 'run-slow' } })
  })
  // A stream that never finishes: the turn stays running until it is stopped.
  await page.route(new RegExp(`${apiPath('/runs/')}[^/]+/events`), () => new Promise(() => {}))
  await page.route(`**${apiPath('/runs/run-slow/cancel')}`, (route) => {
    cancelled.push(route.request().method())
    return route.fulfill({ json: { ok: true, run_id: 'run-slow', aborted: true } })
  })

  await signIn(page)
  await send(page, 'think for a long time')
  await expect(page.getByTestId('message-assistant')).toHaveAttribute('data-status', 'running')
  await expect(page.getByRole('button', { name: 'Send' })).toHaveCount(0)

  await page.getByRole('button', { name: 'Stop' }).click()
  await expect(page.getByTestId('message-assistant')).toHaveAttribute('data-status', 'stopped')
  await expect(page.getByRole('button', { name: 'Send' })).toBeVisible()
  await expect.poll(() => cancelled).toEqual(['POST'])
  expect(sent).toEqual(['think for a long time'])
})

test('shows a provider failure inside the thread', async ({ page, errors }) => {
  await stubRuns(page, [[['error', { error: 'provider returned 401: invalid api key' }]]])
  await signIn(page)
  await send(page, 'hello')
  await expect(page.getByTestId('message-error')).toHaveText('provider returned 401: invalid api key')
  await expect(page.getByTestId('message-user')).toHaveText(/hello/)
  expect(errors.pageErrors).toEqual([])
})
