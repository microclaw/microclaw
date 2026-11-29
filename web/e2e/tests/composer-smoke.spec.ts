import { test, expect } from '../fixtures/test'
import { COMPOSER_PLACEHOLDER, apiPath, signIn } from '../fixtures/console'
import type { Page } from '@playwright/test'

// Regression guard for issue #517: a dependency drift made the composer throw
// "Maximum update depth exceeded" on the very first keystroke, and shipped in
// three releases because nothing ever typed into the real bundle. These tests
// drive the embedded Web UI served by the built microclaw binary with a real
// browser. The LLM credentials are placeholders: assert on the UI, not on a
// model reply.

const SEND_STREAM = apiPath('/chat/stream')

// The active session key is the chat heading; the ?session= URL parameter is
// written when a session opens.
async function currentSessionKey(page: Page): Promise<string> {
  const heading = page.getByTestId('session-title')
  await expect(heading).toBeVisible()
  return (await heading.textContent())?.trim() ?? ''
}

// User messages the server has stored for a session (same cookie jar as the page).
async function storedUserMessages(page: Page, sessionKey: string): Promise<string[]> {
  const res = await page.request.get(apiPath(`/sessions/history?session_key=${encodeURIComponent(sessionKey)}&limit=200`))
  if (!res.ok()) return []
  const body = (await res.json()) as { messages?: { is_from_bot?: boolean; content?: string }[] }
  return (body.messages ?? []).filter((m) => !m.is_from_bot).map((m) => m.content ?? '')
}

async function typeIntoComposer(page: Page, text: string) {
  const composer = page.getByPlaceholder(COMPOSER_PLACEHOLDER)
  await composer.click()
  // pressSequentially fires one input/onChange per character, which is the
  // path that looped in #517 (fill() would only dispatch a single event).
  await composer.pressSequentially(text, { delay: 20 })
  await expect(composer).toHaveValue(text)
  return composer
}

test('typing and sending in the composer does not crash the page', async ({ page, errors }) => {
  await signIn(page)
  expect(errors.pageErrors, 'page errors after sign-in').toEqual([])

  const composer = await typeIntoComposer(page, 'hello from e2e')
  expect(errors.pageErrors, 'page errors while typing').toEqual([])
  expect(errors.consoleErrors, 'console errors while typing').toEqual([])

  const sendRequest = page.waitForRequest(
    (req) => req.method() === 'POST' && new URL(req.url()).pathname === SEND_STREAM,
    { timeout: 10_000 },
  )
  await composer.press('Enter')
  const request = await sendRequest
  expect(request.postDataJSON()).toMatchObject({ message: 'hello from e2e' })

  // The echo of our own message must render in the thread; the assistant turn
  // fails at the provider (placeholder API key) and that failure must stay
  // inside the UI's error handling rather than crashing the page.
  await expect(page.getByTestId('message-user').filter({ hasText: 'hello from e2e' })).toBeVisible()
  await expect(composer).toHaveValue('')
  await expect(page.getByTestId('message-assistant')).toHaveCount(1)
  await expect(page.locator('[data-testid="message-assistant"][data-status="running"]')).toHaveCount(0, { timeout: 45_000 })
  expect(errors.pageErrors, 'page errors after send').toEqual([])
  expect(errors.consoleErrors, 'console errors after send').toEqual([])
})

test('composer still works after reloading with rendered history', async ({ page, errors }) => {
  await signIn(page)
  const sessionKey = await currentSessionKey(page)
  const first = await typeIntoComposer(page, 'first message')
  const accepted = page.waitForResponse(
    (res) => res.request().method() === 'POST' && new URL(res.url()).pathname === SEND_STREAM && res.status() === 200,
    { timeout: 15_000 },
  )
  await first.press('Enter')
  await accepted
  // The reload must not race the send: wait until the server has stored the
  // user message, so the history has it.
  await expect
    .poll(() => storedUserMessages(page, sessionKey), {
      message: `history for ${sessionKey} contains the sent message`,
      timeout: 30_000,
    })
    .toContain('first message')

  // The session cookie survives the reload and ?session= pins the session we
  // were in, so we land on the thread with stored history rendered — a
  // different mount path than the empty thread.
  await page.goto(`/?session=${encodeURIComponent(sessionKey)}`)
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeHidden()
  await expect(page.getByTestId('session-title')).toHaveText(sessionKey)
  await expect(page.getByTestId('message-user').filter({ hasText: 'first message' }).first()).toBeVisible()

  // The default-password prompt comes back on every load until it is changed.
  await page.getByRole('button', { name: 'Skip for now' }).click()
  await typeIntoComposer(page, 'second message')
  expect(errors.pageErrors, 'page errors after reload + typing').toEqual([])
  expect(errors.consoleErrors, 'console errors after reload + typing').toEqual([])
})
