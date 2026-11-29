// Captures the 1.0 console at phone and desktop sizes, dark and light.
//
//   node scripts/screenshots.mjs <baseURL> [outDir] [password]
//
// Point it at a running Server (or `npm run dev`). Screenshots land in
// web/e2e/screenshots-1.0/ by default. Not part of the test run.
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

const PAGES = [
  ['chat', 'Chat'],
  ['tasks', 'Tasks'],
  ['channels', 'Channels & Model'],
  ['system', 'System'],
]

const browser = await chromium.launch()
const storageState = await signInOnce(browser, baseURL, password)
for (const [device, viewport, pages] of [
  ['375', { width: 375, height: 812 }, PAGES],
  ['1280', { width: 1280, height: 800 }, PAGES],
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
    await openConsole(page, baseURL)
    for (const [id, name] of pages) {
      await page.getByRole('link', { name, exact: true }).click()
      await page.getByRole('heading', { level: 1 }).first().waitFor()
      await page.waitForTimeout(600)
      const file = path.join(outDir, `${id}-${device}-${colorScheme}.png`)
      await page.screenshot({ path: file })
      console.log(file)
    }
    await context.close()
  }
}
await browser.close()
