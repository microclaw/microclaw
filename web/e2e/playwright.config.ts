import { defineConfig, devices } from '@playwright/test'

// Browser tests for the embedded Web UI. Every test boots its own
// `microclaw start` (web channel only) from the built binary, so the tests
// exercise the exact bundle that ships inside the binary rather than a Vite
// dev server. See fixtures/microclaw-server.ts for how the server is started.
//
// Every spec runs twice: at the phone size the console is designed for
// (375x812, touch) and on a desktop viewport (1280x800).
const chrome = devices['Desktop Chrome']

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['github']] : [['list']],
  use: {
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'phone',
      use: {
        ...chrome,
        viewport: { width: 375, height: 812 },
        deviceScaleFactor: 2,
        hasTouch: true,
        isMobile: true,
      },
    },
    {
      name: 'desktop',
      use: { ...chrome, viewport: { width: 1280, height: 800 } },
    },
  ],
})
