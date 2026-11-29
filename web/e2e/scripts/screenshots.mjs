// Captures the 1.0 console at phone and desktop sizes, dark and light.
//
//   node scripts/screenshots.mjs <baseURL> [outDir] [--no-approval]
//
// Point it at a running Server. The operator password is read from
// MICROCLAW_WEB_PASSWORD (default: the loopback default password).
// Screenshots land in web/e2e/screenshots-1.0/ by default (git-ignored).
// Not part of the test run.
//
// Per size and mode it saves the four pages, then:
//   tasks-approval-newtask-<size>-<mode>.png  Tasks with a pending approval
//                                             and the new-task form open
//   channels-webhook-<size>-<mode>.png        Channels & Model with the
//                                             webhook account form open
//
// The pending approval comes from a real turn (the model is asked to run a
// shell command), so the Server needs a working model key; pass
// --no-approval to skip that and capture the Tasks page without one. The
// approval is denied again at the end, and nothing is saved on the Channels
// page.
import { chromium } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { openConsole, openPage, raiseApproval, signInOnce } from './session.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const flags = new Set(args.filter((arg) => arg.startsWith('--')))
const positional = args.filter((arg) => !arg.startsWith('--'))
const baseURL = positional[0] || 'http://127.0.0.1:10961'
const outDir = path.resolve(positional[1] || path.join(here, '..', 'screenshots-1.0'))
const password = process.env.MICROCLAW_WEB_PASSWORD || positional[2] || 'helloworld'
const withApproval = !flags.has('--no-approval')
mkdirSync(outDir, { recursive: true })

const PAGES = [
  ['chat', 'Chat'],
  ['tasks', 'Tasks'],
  ['channels', 'Channels & Model'],
  ['system', 'System'],
]

const browser = await chromium.launch()
const storageState = await signInOnce(browser, baseURL, password)
let failed = false

// One context keeps a run waiting on an approval while the others capture.
let driver = null
if (withApproval) {
  driver = await browser.newContext({ storageState, viewport: { width: 1280, height: 800 } })
  const page = await driver.newPage()
  await openConsole(page, baseURL)
  try {
    await raiseApproval(page, 'echo microclaw-screenshot')
    console.log('approval pending: echo microclaw-screenshot')
  } catch (err) {
    failed = true
    console.error(`could not raise an approval (is a model configured?): ${err.message}`)
  }
}

for (const [device, viewport] of [
  ['375', { width: 375, height: 812 }],
  ['1280', { width: 1280, height: 800 }],
]) {
  for (const colorScheme of ['dark', 'light']) {
    const context = await browser.newContext({
      viewport,
      storageState,
      colorScheme,
      deviceScaleFactor: 2,
      hasTouch: device === '375',
      isMobile: device === '375',
    })
    const page = await context.newPage()
    const shot = async (name, fullPage = false) => {
      const file = path.join(outDir, `${name}-${device}-${colorScheme}.png`)
      await page.screenshot({ path: file, fullPage })
      console.log(file)
    }
    try {
      await openConsole(page, baseURL)
      for (const [id, name] of PAGES) {
        await openPage(page, name)
        await page.waitForTimeout(600)
        await shot(id)
      }

      // Tasks: the approvals inbox and the new-task form.
      await openPage(page, 'Tasks')
      if (withApproval && !failed) await page.getByTestId('approval-item').first().waitFor({ timeout: 15_000 })
      await page.getByRole('button', { name: 'New task' }).click()
      const form = page.getByTestId('task-form')
      await form.getByLabel('Kind').selectOption('exec')
      await form.getByLabel('Command').fill('df -h /')
      await form.getByLabel('Cron expression').fill('0 0 9 * * *')
      // The page scrolls inside .page-body; grow the viewport so one image
      // holds the inbox and the form.
      const height = await page.locator('.page-body').evaluate((el) => el.scrollHeight)
      await page.setViewportSize({ width: viewport.width, height: Math.max(viewport.height, height + 160) })
      await shot('tasks-approval-newtask')
      await page.setViewportSize(viewport)

      // Channels & Model: the webhook account form (not saved).
      await openPage(page, 'Channels & Model')
      const webhook = page.getByTestId('channel-webhook')
      await webhook.locator('summary').first().click()
      if ((await webhook.getByTestId('account-webhook-0').count()) === 0) {
        await webhook.getByRole('button', { name: 'Add a webhook account' }).click()
        const account = webhook.getByTestId('account-webhook-0')
        await account.getByLabel('account name').fill('dingtalk')
        await account.getByLabel('outbound_url').fill('https://bridge.example/reply')
      }
      await webhook.scrollIntoViewIfNeeded()
      const box = await webhook.boundingBox()
      await page.setViewportSize({ width: viewport.width, height: Math.max(viewport.height, Math.ceil((box?.height ?? 0) + 220)) })
      await webhook.locator('summary').first().scrollIntoViewIfNeeded()
      await shot('channels-webhook')
    } catch (err) {
      failed = true
      console.error(`[${device}-${colorScheme}] FAILED: ${err.message}`)
      await shot('failure').catch(() => {})
    }
    await context.close()
  }
}

if (driver) {
  // Leave nothing waiting on the Server.
  const page = driver.pages()[0]
  await page.getByTestId('thread').getByTestId('approval-card').getByRole('button', { name: 'Deny' }).click().catch(() => {})
  await page.waitForTimeout(1_000)
  await driver.close()
}
await browser.close()
process.exit(failed ? 1 : 0)
