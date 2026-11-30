// Captures the 1.1 console parts at phone and desktop sizes, dark and light:
//
//   node scripts/screenshots-1.1.mjs <baseURL> [outDir]
//
//   reply-footer-<size>-<mode>.png    a real reply with its usage footer
//   system-usage-<size>-<mode>.png    the Usage and budgets card
//   system-activity-<size>-<mode>.png the Activity list
//
// Point it at a running Server with a working model and `usage_footer` on.
// Each size and mode sends one short message (one model turn). The operator
// password is read from MICROCLAW_WEB_PASSWORD (default: the loopback default).
// Screenshots land in web/e2e/screenshots-1.1/ by default (git-ignored).
// Not part of the test run.
import { chromium } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { freshSession, openConsole, openPage, sendMessage, signInOnce } from './session.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const baseURL = process.argv[2] || 'http://127.0.0.1:10961'
const outDir = path.resolve(process.argv[3] || path.join(here, '..', 'screenshots-1.1'))
const password = process.env.MICROCLAW_WEB_PASSWORD || 'helloworld'
mkdirSync(outDir, { recursive: true })

const browser = await chromium.launch()
const storageState = await signInOnce(browser, baseURL, password)
let failed = false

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
    const shot = async (name, locator) => {
      const file = path.join(outDir, `${name}-${device}-${colorScheme}.png`)
      if (locator) await locator.screenshot({ path: file })
      else await page.screenshot({ path: file })
      console.log(file)
    }
    try {
      await openConsole(page, baseURL)
      // The newest session may be a read-only channel chat: start a web one.
      await freshSession(page)
      await page.getByPlaceholder('Message MicroClaw...').waitFor()
      await sendMessage(page, 'In one short sentence: what is a usage footer?')
      const footer = page.getByTestId('usage-footer').last()
      await footer.waitFor({ timeout: 120_000 })
      await page.waitForTimeout(400)
      await shot('reply-footer')

      await openPage(page, 'System')
      const usage = page.getByTestId('usage-budgets')
      await usage.getByTestId('usage-today').waitFor()
      await usage.scrollIntoViewIfNeeded()
      await page.waitForTimeout(300)
      await shot('system-usage', usage)
      const activity = page.getByTestId('activity')
      await activity.getByTestId('activity-row').first().waitFor({ timeout: 10_000 }).catch(() => {})
      await activity.scrollIntoViewIfNeeded()
      await page.waitForTimeout(300)
      await shot('system-activity', activity)
    } catch (err) {
      failed = true
      console.error(`[${device}-${colorScheme}] FAILED: ${err.message}`)
      await shot('failure').catch(() => {})
    }
    await context.close()
  }
}

await browser.close()
process.exit(failed ? 1 : 0)
