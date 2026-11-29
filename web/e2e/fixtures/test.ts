import { test as base, expect, type ConsoleMessage, type Page } from '@playwright/test'
import { startMicroclaw, type MicroclawServer } from './microclaw-server'
import { startMockModel, type MockModel } from './mock-model'

export interface BrowserErrors {
  /** Uncaught exceptions thrown in the page (`pageerror`). */
  pageErrors: string[]
  /** `console.error(...)` output. */
  consoleErrors: string[]
}

type Fixtures = {
  errors: BrowserErrors
}

type ServerFixtures = {
  /**
   * `test.use({ scriptedModel: true })` points the Server at the scripted
   * model of fixtures/mock-model.ts instead of a placeholder provider key.
   */
  scriptedModel: boolean
  mockModel: MockModel | null
  microclaw: MicroclawServer
}

export const test = base.extend<Fixtures & ServerFixtures>({
  // One server per test: booting the binary costs a second or two, and a
  // fresh data dir means each test signs in to an empty session instead of
  // landing on, and queueing behind, the chat a previous test left running.
  scriptedModel: [false, { option: true }],

  mockModel: async ({ scriptedModel }, use) => {
    const model = scriptedModel ? await startMockModel() : null
    try {
      await use(model)
    } finally {
      await model?.stop()
    }
  },

  microclaw: [
    async ({ mockModel }, use) => {
      const server = await startMicroclaw({ modelBaseURL: mockModel?.baseURL })
      try {
        await use(server)
      } finally {
        await server.stop()
      }
    },
    { scope: 'test' },
  ],

  baseURL: async ({ microclaw }, use) => {
    await use(microclaw.baseURL)
  },

  // Collect every browser-side error for the duration of the test. The spec
  // asserts these are empty: a React "Maximum update depth exceeded" surfaces
  // here as a pageerror (and usually a console.error as well).
  errors: async ({ page }, use, testInfo) => {
    const errors: BrowserErrors = { pageErrors: [], consoleErrors: [] }
    attachErrorCollectors(page, errors)
    await use(errors)
    if (testInfo.status !== testInfo.expectedStatus) {
      await testInfo.attach('browser-errors.json', {
        body: JSON.stringify(errors, null, 2),
        contentType: 'application/json',
      })
    }
  },
})

// Messages a browser logs at error level about markup it deliberately ignores; they are
// not page errors. WebKit does not know `interactive-widget` in the viewport meta tag
// (Chrome on Android uses it to resize the layout for the on-screen keyboard).
const BROWSER_NOTICES = ['Viewport argument key "interactive-widget" not recognized']

export function attachErrorCollectors(page: Page, errors: BrowserErrors): void {
  page.on('pageerror', (err) => {
    errors.pageErrors.push(err.stack || err.message)
  })
  page.on('console', (msg: ConsoleMessage) => {
    if (msg.type() === 'error' && !BROWSER_NOTICES.some((notice) => msg.text().includes(notice))) {
      errors.consoleErrors.push(msg.text())
    }
  })
}

export { expect }
