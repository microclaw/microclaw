import { mkdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { apiCall, apiPath, expectNoHorizontalOverflow, openPage, send, signIn } from '../fixtures/console'

// The Memory section of the System page against the real Server: memories
// are written by real turns ("remember that ..." takes the explicit memory
// path, no model reply needed), then searched, explained, edited and
// deleted through /api/v1/memory. Only the compaction spec stubs a route:
// a compaction cannot be produced on demand.

test.use({ scriptedModel: true })

type Memory = { id: number; content: string; category: string; source: string; scope: string }

const listMemories = async (page: Page, q = ''): Promise<{ memories: Memory[]; total: number }> =>
  apiCall(page, 'GET', `/memory${q ? `?q=${encodeURIComponent(q)}` : ''}`)

// Screenshots for the release notes: MEMORY_SCREENSHOTS=1 writes them to
// web/e2e/screenshots-1.1/ (git-ignored).
const SHOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'screenshots-1.1')

async function remember(page: Page, fact: string) {
  await send(page, `remember that ${fact}`)
  await expect(page.getByTestId('message-assistant').filter({ hasText: fact })).toContainText('Saved memory #')
}

test('shows the empty state and no compactions on a new install', async ({ page, errors }) => {
  await signIn(page)
  await openPage(page, 'System')
  const card = page.getByTestId('memory')
  await expect(card.getByRole('heading', { name: 'Memory' })).toBeVisible()
  await expect(card.getByTestId('memory-empty')).toHaveText('No memories yet. The bot saves them as you talk to it.')
  await card.getByTestId('memory-compactions').locator('summary').click()
  await expect(card.getByTestId('compactions-empty')).toBeVisible()
  await expectNoHorizontalOverflow(page, 'System with the empty Memory section')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('lists, searches, explains, edits and deletes memories', async ({ page, errors }, testInfo) => {
  await signIn(page)
  await remember(page, 'my favourite tea is sencha')
  await remember(page, 'the team standup is at 10:00')
  expect((await listMemories(page)).total).toBe(2)

  await openPage(page, 'System')
  const card = page.getByTestId('memory')
  const items = card.getByTestId('memory-item')
  await expect(items).toHaveCount(2)
  await expect(card.getByTestId('memory-count')).toHaveText('2 of 2 memories, newest first')
  await expect(items.first()).toContainText('the team standup is at 10:00')
  await expect(items.first()).toContainText('“remember” request')
  await expect(items.first()).toContainText('never recalled')
  await expectNoHorizontalOverflow(page, 'Memory list')

  // Search narrows the list (server-side).
  await card.getByLabel('Search memories').fill('sencha')
  await card.getByRole('button', { name: 'Search' }).click()
  await expect(items).toHaveCount(1)
  const tea = items.first()
  await expect(tea).toContainText('my favourite tea is sencha')
  const teaId = Number(await tea.getAttribute('data-memory-id'))

  // Why: where it came from.
  await tea.getByRole('button', { name: 'Why' }).click()
  const why = tea.getByTestId('memory-why')
  await expect(why).toContainText('Written by')
  await expect(why).toContainText('in chat (no model call)')
  await expect(why).toContainText('remember that my favourite tea is sencha')
  await expect(why).toContainText('Last recalled')
  await expectNoHorizontalOverflow(page, 'Memory with provenance open')

  if (process.env.MEMORY_SCREENSHOTS) {
    mkdirSync(SHOT_DIR, { recursive: true })
    await card.getByLabel('Search memories').fill('')
    await card.getByRole('button', { name: 'Search' }).click()
    await expect(items).toHaveCount(2)
    // The tea memory keeps its provenance panel open across the search.
    await expect(items.last().getByTestId('memory-why')).toBeVisible()
    await card.getByTestId('memory-compactions').locator('summary').click()
    const size = testInfo.project.name.includes('phone') ? '375' : '1280'
    const viewport = page.viewportSize()!
    // Tall enough for the whole card, so the sticky page header does not
    // cover part of the capture.
    await page.setViewportSize({ width: viewport.width, height: 3200 })
    for (const mode of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme: mode })
      await card.scrollIntoViewIfNeeded()
      await card.screenshot({ path: path.join(SHOT_DIR, `memory-${size}-${mode}.png`) })
    }
    await page.emulateMedia({ colorScheme: null })
    await page.setViewportSize(viewport)
    await card.getByLabel('Search memories').fill('sencha')
    await card.getByRole('button', { name: 'Search' }).click()
    await expect(items).toHaveCount(1)
  }

  // Edit: new text and kind.
  const row = card.locator(`[data-testid="memory-item"][data-memory-id="${teaId}"]`)
  await row.getByRole('button', { name: 'Edit' }).click()
  const form = row.getByTestId('memory-edit-form')
  await expect(form.getByLabel('Memory text')).toHaveValue('my favourite tea is sencha')
  await expectNoHorizontalOverflow(page, 'Memory edit form')
  await form.getByLabel('Memory text').fill('')
  await form.getByRole('button', { name: 'Save' }).click()
  await expect(form.getByRole('alert')).toContainText('cannot be empty')
  await form.getByLabel('Memory text').fill('my favourite tea is gyokuro')
  await form.getByLabel('Kind').selectOption('PROFILE')
  await form.getByRole('button', { name: 'Save' }).click()
  await expect(card.getByTestId('memory-notice')).toHaveText(`Memory #${teaId} saved.`)
  // The search still says "sencha", so the corrected memory left the list.
  await expect(card.getByTestId('memory-empty')).toHaveText('No memories match.')
  const edited = await apiCall<{ memory: Memory }>(page, 'GET', `/memory/${teaId}`)
  expect(edited.memory).toMatchObject({ content: 'my favourite tea is gyokuro', category: 'PROFILE', source: 'user_fix' })

  // Delete, after the confirm dialog.
  await card.getByLabel('Search memories').fill('gyokuro')
  await card.getByRole('button', { name: 'Search' }).click()
  await expect(items).toHaveCount(1)
  await expect(items.first()).toContainText('user correction')
  page.once('dialog', (dialog) => void dialog.accept())
  await items.first().getByRole('button', { name: 'Delete' }).click()
  await expect(card.getByTestId('memory-notice')).toHaveText(`Memory #${teaId} deleted.`)
  await expect(items).toHaveCount(0)
  const left = await listMemories(page)
  expect(left.total).toBe(1)
  expect(left.memories[0].content).toBe('the team standup is at 10:00')
  const gone = await page.request.get(apiPath(`/memory/${teaId}`))
  expect(gone.status()).toBe(404)

  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('the /memory command works in the chat', async ({ page }) => {
  await signIn(page)
  await remember(page, 'the office wifi is called guest-5g')
  await send(page, '/memory search wifi')
  const reply = page.getByTestId('message-assistant').filter({ hasText: 'Memories matching' })
  await expect(reply).toContainText('the office wifi is called guest-5g')
  const { memories } = await listMemories(page, 'wifi')
  await send(page, `/memory forget ${memories[0].id}`)
  await expect(page.getByTestId('message-assistant').filter({ hasText: 'Forgot memory' })).toContainText(`#${memories[0].id}`)
  expect((await listMemories(page, 'wifi')).total).toBe(0)
})

test('shows what recent compactions summarized', async ({ page, errors }) => {
  await page.route('**/api/v1/memory/compactions?*', (route) =>
    route.fulfill({
      json: {
        ok: true,
        total: 1,
        compactions: [
          {
            id: 3,
            chat_id: 1,
            channel: 'web',
            created_at: '2026-11-20T08:30:00Z',
            method: 'summarized',
            messages_summarized: 42,
            messages_kept: 6,
            tokens_before: 61234,
            tokens_after: 4100,
            summary: '## Goal\nPlan the Kyoto trip in May.\n## Decisions\nStay near Gion; rail pass bought.',
            reinjected: { user_messages: ['Book the ryokan for 3 nights', 'Keep it under 2000 EUR'], files: ['notes/kyoto.md'] },
          },
        ],
      },
    }),
  )
  await signIn(page)
  await openPage(page, 'System')
  const compactions = page.getByTestId('memory-compactions')
  await compactions.locator('summary').first().click()
  const item = compactions.getByTestId('compaction-item')
  await expect(item).toHaveCount(1)
  await expect(item).toContainText('42 messages summarized, 6 kept')
  await expect(item).toContainText('2 of your messages re-injected')
  await expect(item).toContainText('1 changed file listed')
  await item.getByText('Summary').click()
  await expect(item.locator('pre')).toContainText('Stay near Gion')
  await expect(item).toContainText('Files: notes/kyoto.md')
  await expectNoHorizontalOverflow(page, 'Memory with a compaction open')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})
