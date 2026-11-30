import type { Route } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { apiPath, expectNoHorizontalOverflow, openPage, send, signIn } from '../fixtures/console'

// 1.1 System page parts (Usage and budgets, Activity) and the per-reply
// usage footer in the chat thread.

test('the System page shows the usage and activity cards from a real Server', async ({ page, errors }) => {
  await signIn(page)
  await openPage(page, 'System')

  const usage = page.getByTestId('usage-budgets')
  await expect(usage.getByRole('heading', { name: 'Usage and budgets' })).toBeVisible()
  await expect(usage.getByTestId('usage-today')).toContainText('0 tokens')
  await expect(usage.getByTestId('budgets-none')).toBeVisible()

  const activity = page.getByTestId('activity')
  await expect(activity.getByRole('heading', { name: 'Activity' })).toBeVisible()
  await expect(activity).toContainText('No tool calls recorded yet.')
  await expect(activity).toContainText('Kept 90 days.')

  await expectNoHorizontalOverflow(page, 'System with usage and activity')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

const SUMMARY = {
  ok: true,
  timezone: 'UTC',
  usage_footer: 'cost',
  today: { requests: 9, input_tokens: 48210, output_tokens: 2210, cached_tokens: 40100, total_tokens: 50420, cost_usd: 0.0123, fully_priced: true },
  top_chats: [
    { chat_id: 12, title: 'a rather long group chat title that must not push the card wider than the phone', channel: 'webhook.ops', total_tokens: 40000 },
    { chat_id: 3, title: null, channel: 'web', total_tokens: 10420 },
  ],
  budgets: {
    configured: true,
    lines: [
      { scope: 'daily', unit: 'tokens', used: 50420, limit: 200000, remaining: 149580, exceeded: false },
      { scope: 'chat_daily', unit: 'tokens', used: 40000, limit: 40000, remaining: 0, exceeded: true },
      { scope: 'daily', unit: 'cost_usd', used: 0.0123, limit: 0.05, remaining: 0.0377, exceeded: false },
    ],
  },
  tool_calls_today: [
    { outcome: 'allowed', count: 14 },
    { outcome: 'denied_operator', count: 2 },
  ],
}

const CALLS = [
  { id: 3, created_at: '2026-11-30T09:12:00Z', channel: 'webhook.ops', chat_id: 12, sender_id: 'bob', principal: 'main', tool: 'bash', risk: 'high', outcome: 'denied_operator', detail: 'operator_required', duration_ms: 0 },
  { id: 2, created_at: '2026-11-30T09:10:00Z', channel: 'webhook.ops', chat_id: 12, sender_id: 'alice', principal: 'main', tool: 'bash', risk: 'high', outcome: 'approved', detail: null, duration_ms: 41 },
  { id: 1, created_at: '2026-11-30T09:01:00Z', channel: 'web', chat_id: 3, sender_id: null, principal: 'subagent:subrun-1', tool: 'web_search', risk: 'low', outcome: 'allowed', detail: null, duration_ms: 820 },
]

test('budgets render as meters and the activity list filters by outcome', async ({ page, errors }) => {
  const queries: string[] = []
  await page.route(`**${apiPath('/usage/summary')}*`, (route: Route) => route.fulfill({ json: SUMMARY }))
  await page.route(`**${apiPath('/audit/tool-calls')}*`, (route: Route) => {
    const url = new URL(route.request().url())
    queries.push(url.search)
    const outcome = url.searchParams.get('outcome')
    const calls = outcome ? CALLS.filter((c) => c.outcome === outcome) : CALLS
    return route.fulfill({ json: { ok: true, calls, next_before_id: null, retention_days: 90, enabled: true } })
  })
  await signIn(page)
  await openPage(page, 'System')

  const usage = page.getByTestId('usage-budgets')
  await expect(usage.getByTestId('usage-today')).toContainText('50,420 tokens')
  await expect(usage.getByTestId('usage-today')).toContainText('≈ $0.012')
  await expect(usage.getByTestId('budget-line')).toHaveCount(3)
  await expect(usage.getByTestId('budget-line').nth(1)).toContainText('reached')
  await expect(usage.getByTestId('budget-line').first()).toContainText('149,580 left')
  await expect(usage.getByTestId('tool-outcomes')).toContainText('denied operator: 2')

  const activity = page.getByTestId('activity')
  await expect(activity.getByTestId('activity-row')).toHaveCount(3)
  await expect(activity.getByTestId('activity-row').first()).toContainText('sender bob')
  await activity.getByLabel('Outcome').selectOption('denied_operator')
  await expect(activity.getByTestId('activity-row')).toHaveCount(1)
  expect(queries.some((q) => q.includes('outcome=denied_operator'))).toBe(true)
  await activity.getByLabel('Sender').fill('alice')
  await activity.getByRole('button', { name: 'Filter' }).click()
  await expect.poll(() => queries.some((q) => q.includes('sender=alice'))).toBe(true)

  await activity.scrollIntoViewIfNeeded()
  await expectNoHorizontalOverflow(page, 'System with budgets and activity rows')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('a finished reply shows its usage footer under the text', async ({ page, errors }) => {
  await page.route(`**${apiPath('/chat/stream')}`, (route: Route) => route.fulfill({ json: { ok: true, run_id: 'run-u' } }))
  await page.route(new RegExp(`${apiPath('/runs/')}run-u/events`), (route: Route) =>
    route.fulfill({
      contentType: 'text/event-stream',
      body: [
        'id: 1\nevent: delta\ndata: {"delta":"Here is the answer."}\n\n',
        `id: 2\nevent: done\ndata: ${JSON.stringify({
          response: 'Here is the answer.',
          usage: { requests: 2, input_tokens: 12345, output_tokens: 678, cached_tokens: 10000, cost_usd: 0.0012, footer: '12,345 in · 678 out · 10,000 cached tokens · ≈ $0.0012' },
        })}\n\n`,
      ].join(''),
    }),
  )
  await signIn(page)
  await send(page, 'how much did that cost?')
  const reply = page.getByTestId('message-assistant')
  await expect(reply).toHaveAttribute('data-status', 'done')
  await expect(reply.getByTestId('usage-footer')).toHaveText('12,345 in · 678 out · 10,000 cached tokens · ≈ $0.0012')
  // The footer is not part of the reply text.
  await expect(reply.locator('.md, .text, p').first()).not.toContainText('cached tokens')
  await expectNoHorizontalOverflow(page, 'Chat with a usage footer')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})
