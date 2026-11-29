import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { COMPOSER_PLACEHOLDER, apiCall, apiPath, expectNoHorizontalOverflow, openPage, send, signIn, skipPasswordPrompt } from '../fixtures/console'

// Real turns against the real Server: the scripted model of
// fixtures/mock-model.ts asks for a `bash` call, the Server holds the run on
// the approval, and the console lists and answers it through
// `GET /api/v1/approvals` and `POST /api/v1/approvals/:id`. Nothing is stubbed.
test.use({ scriptedModel: true })

type Approval = { id: string; session_key: string; tool: string; preview?: string }

const pendingApprovals = async (page: Page): Promise<Approval[]> =>
  (await apiCall<{ approvals: Approval[] }>(page, 'GET', '/approvals')).approvals

const sessionKey = async (page: Page) => (await page.getByTestId('session-title').textContent())!.trim()

test('an approval is listed on the Tasks page of another browser and answered there', async ({ page, browser, baseURL, errors }) => {
  await signIn(page)
  const session = await sessionKey(page)
  await send(page, 'run: echo approved-from-inbox')

  // In the thread: one card with the command, and no numbered text prompt.
  const card = page.getByTestId('thread').getByTestId('approval-card')
  await expect(card).toContainText('Approval required: bash')
  await expect(card).toContainText('echo approved-from-inbox')
  await expect(card.getByRole('button')).toHaveText(['Approve once', "Always allow 'bash' in this chat", 'Deny'])
  await expect(page.getByTestId('message-assistant').last()).toHaveAttribute('data-status', 'running')
  await expect(page.getByTestId('message-assistant').last()).not.toContainText('Approve once')
  await expectNoHorizontalOverflow(page, 'Chat with approval card')

  // The Server lists it for anyone who may see this session.
  const listed = await pendingApprovals(page)
  expect(listed).toHaveLength(1)
  expect(listed[0]).toMatchObject({ session_key: session, tool: 'bash', preview: 'echo approved-from-inbox' })

  // A second browser (its own cookies, no chat open on this session).
  const other = await browser.newContext({ baseURL })
  const inbox = await other.newPage()
  await signIn(inbox)
  await openPage(inbox, 'Tasks')
  const item = inbox.getByTestId('approvals').getByTestId('approval-item')
  await expect(item).toHaveCount(1)
  await expect(item).toContainText(session)
  await expect(item.getByTestId('approval-card')).toContainText('echo approved-from-inbox')
  await expect(inbox.getByRole('navigation', { name: 'Pages' }).getByLabel('approval pending')).toBeVisible()
  await expectNoHorizontalOverflow(inbox, 'Tasks with a pending approval')

  const answered = inbox.waitForResponse((res) => res.request().method() === 'POST' && new URL(res.url()).pathname === apiPath(`/approvals/${listed[0].id}`))
  await item.getByRole('button', { name: 'Approve once' }).click()
  expect((await answered).status()).toBe(200)
  await expect(inbox.getByTestId('approvals-empty')).toBeVisible()
  await other.close()

  // The first browser's run continues: the card goes, the tool runs, the
  // model answers with its output.
  await expect(card).toHaveCount(0)
  await expect(page.locator('[data-testid="tool-card"][data-state="done"]')).toHaveCount(1)
  const reply = page.getByTestId('message-assistant').last()
  await expect(reply).toHaveAttribute('data-status', 'done')
  await expect(reply).toContainText('The command printed:')
  await expect(reply).toContainText('approved-from-inbox')
  expect(await pendingApprovals(page)).toEqual([])
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('denying in the thread, and an approval that survives a reload', async ({ page, errors }) => {
  await signIn(page)
  await send(page, 'run: echo never-runs')
  const card = page.getByTestId('thread').getByTestId('approval-card')
  await expect(card).toContainText('echo never-runs')
  const [{ id }] = await pendingApprovals(page)

  const denied = page.waitForRequest((req) => req.method() === 'POST' && new URL(req.url()).pathname === apiPath(`/approvals/${id}`))
  await card.getByRole('button', { name: 'Deny' }).click()
  expect((await denied).postDataJSON()).toEqual({ decision: 'deny' })
  await expect(card).toHaveCount(0)
  await expect(page.getByTestId('message-assistant').last()).toHaveAttribute('data-status', 'done')
  expect(await pendingApprovals(page)).toEqual([])
  // Denied means not run: the command's output is nowhere in the thread.
  await expect(page.getByTestId('thread')).not.toContainText('The command printed: never-runs')

  // Reload while a second approval is waiting: the run goes on waiting on
  // the Server, and the card comes back from the inbox.
  await send(page, 'run: echo after-reload')
  await expect(card).toContainText('echo after-reload')
  await page.reload()
  await skipPasswordPrompt(page)
  await expect(page.getByPlaceholder(COMPOSER_PLACEHOLDER)).toBeVisible()
  await expect(card).toContainText('echo after-reload')
  await openPage(page, 'Tasks')
  await expect(page.getByTestId('approvals').getByTestId('approval-item')).toHaveCount(1)
  await page.getByTestId('approvals').getByRole('button', { name: 'Approve once' }).click()
  await expect(page.getByTestId('approvals-empty')).toBeVisible()

  // The reply was stored by the run this tab no longer reads.
  await expect(async () => {
    const history = await apiCall<{ messages: { content: string; is_from_bot: boolean }[] }>(
      page,
      'GET',
      `/sessions/history?session_key=${encodeURIComponent(await sessionKeyOf(page))}&limit=50`,
    )
    expect(history.messages.filter((m) => m.is_from_bot).map((m) => m.content).join('\n')).toContain('after-reload')
  }).toPass({ timeout: 20_000 })
  expect(errors.pageErrors).toEqual([])
})

async function sessionKeyOf(page: Page): Promise<string> {
  return new URL(page.url()).searchParams.get('session') ?? ''
}

test('a message sent while a turn is running is queued and both get answers', async ({ page, mockModel, errors }) => {
  await signIn(page)
  const session = await sessionKey(page)
  await send(page, 'slow say: first')
  await expect(page.getByTestId('message-assistant')).toHaveAttribute('data-status', 'running')

  // The first turn is still running on the Server; the second message is
  // accepted at once and waits behind it.
  const accepted = page.waitForResponse((res) => res.request().method() === 'POST' && new URL(res.url()).pathname === apiPath('/chat/stream'))
  await send(page, 'say: second')
  expect((await accepted).status()).toBe(200)
  await expect(page.getByTestId('message-user')).toHaveCount(2)
  await expect(page.getByTestId('message-assistant')).toHaveCount(2)
  await expect(page.getByTestId('message-assistant').first()).toHaveAttribute('data-status', 'running')

  const replies = page.getByTestId('message-assistant')
  await expect(replies.nth(0)).toHaveAttribute('data-status', 'done')
  await expect(replies.nth(1)).toHaveAttribute('data-status', 'done', { timeout: 20_000 })
  await expect(replies.nth(0)).toContainText('echo: first')
  await expect(replies.nth(1)).toContainText('echo: second')
  await expect(page.getByRole('button', { name: 'Send' })).toBeVisible()

  // Both turns ran, in order, and both replies are stored.
  const history = await apiCall<{ messages: { content: string; is_from_bot: boolean }[] }>(
    page,
    'GET',
    `/sessions/history?session_key=${encodeURIComponent(session)}&limit=50`,
  )
  expect(history.messages.filter((m) => m.is_from_bot).map((m) => m.content)).toEqual(['echo: first', 'echo: second'])
  expect(mockModel!.requests.length).toBeGreaterThanOrEqual(2)
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})
