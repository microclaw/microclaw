// Shared page helpers for the console specs.
import { expect, type Page } from '@playwright/test'
import { DEFAULT_PASSWORD } from './microclaw-server'

// Mirrors API_PREFIX in web/src/api/paths.ts. When the Server routes move
// under /api/v1, change it here and there.
export const API_PREFIX = '/api'
export const apiPath = (path: string) => `${API_PREFIX}${path}`

export const COMPOSER_PLACEHOLDER = 'Message MicroClaw...'

export const PAGES = [
  { id: 'chat', name: 'Chat', heading: null },
  { id: 'tasks', name: 'Tasks', heading: 'Tasks' },
  { id: 'channels', name: 'Channels & Model', heading: 'Channels & Model' },
  { id: 'system', name: 'System', heading: 'System' },
] as const

// Sign in with the default password a new install starts on, then skip the
// prompt that offers to replace it.
export async function signIn(page: Page, url = '/'): Promise<void> {
  await page.goto(url)
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await page.getByLabel('Password', { exact: true }).fill(DEFAULT_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await skipPasswordPrompt(page)
  await expect(page.getByPlaceholder(COMPOSER_PLACEHOLDER)).toBeVisible()
}

export async function skipPasswordPrompt(page: Page): Promise<void> {
  const prompt = page.getByRole('dialog', { name: 'Change the default password' })
  await expect(prompt).toBeVisible()
  await prompt.getByRole('button', { name: 'Skip for now' }).click()
  await expect(prompt).toBeHidden()
}

export async function openPage(page: Page, name: (typeof PAGES)[number]['name']): Promise<void> {
  await page.getByRole('navigation', { name: 'Pages' }).getByRole('link', { name, exact: true }).click()
  if (name === 'Chat') await expect(page.getByPlaceholder(COMPOSER_PLACEHOLDER)).toBeVisible()
  else await expect(page.getByRole('heading', { level: 1, name, exact: true })).toBeVisible()
}

export type OverflowReport = {
  documentOverflow: number
  scrollers: string[]
  clipped: string[]
}

// Horizontal overflow of the document and of every scroll container, plus
// any visible control that pokes out of the viewport sideways.
export async function measureOverflow(page: Page): Promise<OverflowReport> {
  return page.evaluate(() => {
    const doc = document.documentElement
    const describe = (el: Element) =>
      `${el.tagName.toLowerCase()}.${String(el.className).replace(/\s+/g, '.')} "${(el.textContent || '').trim().slice(0, 30)}"`
    const scrollers: string[] = []
    for (const el of document.querySelectorAll('.page-body, .thread, .sessions ul, .app-main, body')) {
      if (el.scrollWidth > el.clientWidth + 1) scrollers.push(`${describe(el)} ${el.scrollWidth}>${el.clientWidth}`)
    }
    const clipped: string[] = []
    for (const el of document.querySelectorAll('button, a, input, select, textarea, summary, h1, h2, .badge, .notice')) {
      const rect = el.getBoundingClientRect()
      if (rect.width === 0 || rect.height === 0) continue
      if (rect.left < -1 || rect.right > window.innerWidth + 1) {
        clipped.push(`${describe(el)} [${Math.round(rect.left)}..${Math.round(rect.right)}]`)
      }
    }
    return { documentOverflow: doc.scrollWidth - doc.clientWidth, scrollers, clipped }
  })
}

export async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
  const report = await measureOverflow(page)
  expect(report.documentOverflow, `${label}: document scrollWidth <= clientWidth`).toBeLessThanOrEqual(0)
  expect(report.scrollers, `${label}: scroll containers without sideways overflow`).toEqual([])
  expect(report.clipped, `${label}: controls inside the viewport`).toEqual([])
}
