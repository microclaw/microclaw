// Manual check against a Server with a real model key (not part of the test
// run, which uses placeholder credentials):
//
//   node scripts/live-check.mjs <baseURL> [outDir] [password]
//
// Signs in, sends "hello" and waits for a streamed reply, then asks for a
// shell command, approves the approval card and waits for the tool card.
// Runs at 375px (dark) and 1280px (light) and saves screenshots.
import { chromium } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { openConsole, signInOnce } from './session.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const baseURL = process.argv[2] || 'http://127.0.0.1:10961'
const outDir = path.resolve(process.argv[3] || path.join(here, '..', 'screenshots-1.0'))
const password = process.argv[4] || 'helloworld'
mkdirSync(outDir, { recursive: true })

const browser = await chromium.launch()
const storageState = await signInOnce(browser, baseURL, password)
let failed = false

for (const [name, options] of [
  ['375-dark', { viewport: { width: 375, height: 812 }, colorScheme: 'dark', hasTouch: true, isMobile: true }],
  ['1280-light', { viewport: { width: 1280, height: 800 }, colorScheme: 'light' }],
]) {
  const context = await browser.newContext({ ...options, storageState, deviceScaleFactor: 2 })
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', (err) => errors.push(err.message))
  page.on('console', (msg) => msg.type() === 'error' && errors.push(msg.text()))
  const shot = (label) => page.screenshot({ path: path.join(outDir, `live-${label}-${name}.png`) })
  try {
    await openConsole(page, baseURL)
    const composer = page.getByPlaceholder('Message MicroClaw...')
    await composer.waitFor()
    // Start from a clean session so earlier runs do not interfere.
    const fresh = page.getByRole('button', { name: 'New session' }).first()
    if (await fresh.isVisible()) await fresh.click()

    await composer.fill('hello')
    await composer.press('Enter')
    const reply = page.getByTestId('message-assistant').last()
    await reply.locator('.md').first().waitFor({ timeout: 90_000 })
    await page.locator('[data-testid="message-assistant"][data-status="done"]').last().waitFor({ timeout: 90_000 })
    console.log(`[${name}] reply: ${(await reply.innerText()).slice(0, 120).replace(/\n/g, ' ')}`)
    await shot('reply')

    await composer.fill('Run the shell command `echo microclaw-live-check` with the bash tool and tell me its output.')
    await composer.press('Enter')
    const approval = page.getByTestId('approval-card')
    await approval.waitFor({ timeout: 120_000 })
    await page.locator('[data-testid="message-assistant"][data-status="done"]').nth(1).waitFor({ timeout: 60_000 })
    console.log(`[${name}] approval card: ${(await approval.innerText()).slice(0, 160).replace(/\n/g, ' | ')}`)
    await shot('approval')
    await approval.getByRole('button').first().click()
    const tool = page.getByTestId('tool-card').last()
    await tool.waitFor({ timeout: 120_000 })
    await page.locator('[data-testid="tool-card"][data-state="done"]').last().waitFor({ timeout: 120_000 })
    await page.locator('[data-testid="message-assistant"][data-status="done"]').nth(2).waitFor({ timeout: 120_000 })
    await tool.locator('summary').click()
    console.log(`[${name}] tool card: ${(await tool.innerText()).slice(0, 200).replace(/\n/g, ' | ')}`)
    await shot('tool')
    if (errors.length > 0) throw new Error(`browser errors: ${errors.join(' / ')}`)
    console.log(`[${name}] ok`)
  } catch (err) {
    failed = true
    console.error(`[${name}] FAILED: ${err.message}`)
    await shot('failure')
  }
  await context.close()
}
await browser.close()
process.exit(failed ? 1 : 0)
