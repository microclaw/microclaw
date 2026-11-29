// Manual check against a Server with a real model key (not part of the test
// run, which uses a scripted model):
//
//   node scripts/live-check.mjs <baseURL> [outDir] [--viewport=375|1280]
//
// The operator password is read from MICROCLAW_WEB_PASSWORD (default: the
// loopback default password). No API key is ever needed here: the model key
// lives in the Server's own config.
//
// Steps, each reported as ok / FAILED:
//   1. queued     two messages sent back to back (the second while the first
//                 turn is running); both get an answer, in order
//   2. approval   the model is asked for a shell command; the approval is
//                 found on the Tasks page of a SECOND browser context and
//                 approved there; the first context's run finishes with the
//                 command's output
//   3. exec-task  a direct-exec task is created from the New task form (one
//                 time, about a minute ahead); its run appears with a state
//                 and 0 tokens
//   4. webhook    a webhook account is added on Channels & Model and saved
//
// Step 4 writes `channels.webhook.accounts.<name>` to the Server's config
// file. The account name, its generated token and the inbound path are saved
// to <outDir>/live-check-webhook.json (not printed), so the caller can
// inspect the YAML and POST to the account after a restart.
// Screenshots of each step land in <outDir> (default web/e2e/screenshots-1.0/).
import { chromium } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { freshSession, openConsole, openPage, raiseApproval, sendMessage, signInOnce } from './session.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const positional = args.filter((arg) => !arg.startsWith('--'))
const option = (name, fallback) => args.find((arg) => arg.startsWith(`--${name}=`))?.split('=')[1] ?? fallback
const baseURL = positional[0] || 'http://127.0.0.1:10961'
const outDir = path.resolve(positional[1] || path.join(here, '..', 'screenshots-1.0'))
const password = process.env.MICROCLAW_WEB_PASSWORD || positional[2] || 'helloworld'
const phone = option('viewport', '1280') === '375'
mkdirSync(outDir, { recursive: true })

const contextOptions = phone
  ? { viewport: { width: 375, height: 812 }, hasTouch: true, isMobile: true, deviceScaleFactor: 2 }
  : { viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 }
const tag = phone ? '375' : '1280'

const browser = await chromium.launch()
const storageState = await signInOnce(browser, baseURL, password)
const context = await browser.newContext({ ...contextOptions, storageState })
const page = await context.newPage()
const errors = []
page.on('pageerror', (err) => errors.push(err.message))

const shot = (target, label) => target.screenshot({ path: path.join(outDir, `live-${label}-${tag}.png`) })
const done = (target) => target.locator('[data-testid="message-assistant"][data-status="done"]')
const oneLine = (text, max = 160) => text.replace(/\s+/g, ' ').trim().slice(0, max)

const results = []
async function step(name, fn) {
  try {
    const detail = await fn()
    results.push([name, true])
    console.log(`[${name}] ok${detail ? `: ${detail}` : ''}`)
  } catch (err) {
    results.push([name, false])
    console.error(`[${name}] FAILED: ${err.message}`)
    await shot(page, `${name}-failure`).catch(() => {})
  }
}

await openConsole(page, baseURL)

await step('queued', async () => {
  await freshSession(page)
  await sendMessage(page, 'Reply with exactly one word: ALPHA')
  // Sent at once, while the first turn is running.
  const accepted = page.waitForResponse((res) => res.request().method() === 'POST' && new URL(res.url()).pathname.endsWith('/chat/stream'))
  await sendMessage(page, 'Reply with exactly one word: BRAVO')
  const status = (await accepted).status()
  if (status !== 200) throw new Error(`the second message was not accepted (HTTP ${status})`)
  const running = await page.locator('[data-testid="message-assistant"][data-status="running"]').count()
  if (running < 1) throw new Error('the first turn had already finished when the second message was sent')
  await done(page).nth(1).waitFor({ timeout: 180_000 })
  const replies = await page.getByTestId('message-assistant').allInnerTexts()
  if (replies.length !== 2 || replies.some((text) => !text.trim())) throw new Error(`expected two answers, got ${JSON.stringify(replies)}`)
  await shot(page, 'queued')
  return `first="${oneLine(replies[0], 60)}" second="${oneLine(replies[1], 60)}"`
})

await step('approval', async () => {
  const card = await raiseApproval(page, 'echo microclaw-live-check')
  await shot(page, 'approval-thread')
  // A second browser context: the approval is listed there by the Server,
  // not carried over by this tab.
  const second = await browser.newContext({ ...contextOptions, storageState })
  const inbox = await second.newPage()
  await openConsole(inbox, baseURL)
  await openPage(inbox, 'Tasks')
  const item = inbox.getByTestId('approvals').getByTestId('approval-item').filter({ hasText: 'microclaw-live-check' })
  await item.waitFor({ timeout: 20_000 })
  await shot(inbox, 'approval-inbox')
  const listed = oneLine(await item.innerText())
  await item.getByRole('button', { name: 'Approve once' }).click()
  await item.waitFor({ state: 'detached', timeout: 20_000 })
  await second.close()

  await card.waitFor({ state: 'detached', timeout: 30_000 })
  await page.locator('[data-testid="tool-card"][data-state="done"]').last().waitFor({ timeout: 120_000 })
  await page.locator('[data-testid="message-assistant"][data-status="done"]').last().waitFor({ timeout: 180_000 })
  const thread = await page.getByTestId('thread').innerText()
  await page.getByTestId('tool-card').last().locator('summary').click()
  await shot(page, 'approval-done')
  const tool = await page.getByTestId('tool-card').last().innerText()
  if (!`${thread}\n${tool}`.includes('microclaw-live-check')) throw new Error('the command output is not in the thread')
  return `inbox item: ${listed}`
})

await step('exec-task', async () => {
  await openPage(page, 'Tasks')
  await page.getByRole('button', { name: 'New task' }).click()
  const form = page.getByTestId('task-form')
  await form.getByLabel('Kind').selectOption('exec')
  const marker = `live-exec-${Date.now()}`
  await form.getByLabel('Command').fill(`echo ${marker}`)
  await form.getByLabel('Schedule').selectOption('once')
  // The next whole minute that is at least 20 s away, in local time.
  const at = new Date(Math.ceil((Date.now() + 20_000) / 60_000) * 60_000)
  const pad = (n) => String(n).padStart(2, '0')
  await form.getByLabel('Run at').fill(`${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}T${pad(at.getHours())}:${pad(at.getMinutes())}`)
  await shot(page, 'exec-task-form')
  await form.getByRole('button', { name: 'Create task' }).click()
  await page.getByTestId('tasks-notice').waitFor({ timeout: 15_000 })
  const card = page.getByTestId('task-card').filter({ hasText: marker })
  await card.waitFor()
  await card.getByRole('button', { name: 'Runs', exact: true }).click()
  const finished = card.locator('[data-testid="task-run"]:not([data-status="running"])')
  const deadline = Date.now() + 200_000
  while ((await finished.count()) === 0) {
    if (Date.now() > deadline) throw new Error('no finished run within 200 s (the scheduler looks for due tasks once a minute)')
    await page.waitForTimeout(3_000)
    await card.getByRole('button', { name: 'Reload runs' }).click()
  }
  const row = oneLine(await finished.first().innerText(), 240)
  await card.scrollIntoViewIfNeeded()
  await shot(page, 'exec-task-run')
  if (!row.includes('succeeded')) throw new Error(`the run did not succeed: ${row}`)
  if (!row.includes('0 tokens')) throw new Error(`an exec run must not use the model: ${row}`)
  return row
})

await step('webhook', async () => {
  await openPage(page, 'Channels & Model')
  const webhook = page.getByTestId('channel-webhook')
  await webhook.locator('summary').first().click()
  const name = `livecheck${Date.now().toString(36)}`
  const token = randomUUID()
  await webhook.getByRole('button', { name: /Add (a webhook )?account/ }).click()
  const account = webhook.locator('[data-testid^="account-webhook-"]').last()
  await account.getByLabel('account name').fill(name)
  await account.getByLabel('token', { exact: true }).fill(token)
  // Replies go to a local command, so the check needs no listener.
  await account.getByLabel('outbound_command').fill('cat > /dev/null')
  await account.scrollIntoViewIfNeeded()
  await shot(page, 'webhook-form')
  const saved = page.waitForResponse((res) => res.request().method() === 'PUT' && new URL(res.url()).pathname.endsWith('/config'))
  await page.getByTestId('save-bar').getByRole('button', { name: 'Save' }).click()
  const response = await saved
  if (response.status() !== 200) throw new Error(`save failed (HTTP ${response.status()}): ${await response.text()}`)
  const { path: configPath } = await response.json()
  const inbound = `/api/v1/channels/webhook/${name}/messages`
  const file = path.join(outDir, 'live-check-webhook.json')
  writeFileSync(file, `${JSON.stringify({ account: name, token, inbound, config: configPath }, null, 2)}\n`)
  return `account ${name} saved to ${configPath}; restart the Server, then POST to ${inbound} (details in ${file})`
})

if (errors.length > 0) {
  results.push(['browser-errors', false])
  console.error(`[browser-errors] FAILED: ${errors.join(' / ')}`)
}
await context.close()
await browser.close()
const failed = results.filter(([, ok]) => !ok).map(([name]) => name)
console.log(failed.length === 0 ? 'live check: all steps ok' : `live check: FAILED steps: ${failed.join(', ')}`)
process.exit(failed.length === 0 ? 0 : 1)
