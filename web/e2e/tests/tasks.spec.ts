import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { apiCall, apiPath, expectNoHorizontalOverflow, openPage, signIn } from '../fixtures/console'

// The Tasks page against the real Server: tasks are created, edited, paused,
// resumed, cancelled and deleted through the same `/api/v1/tasks` routes an
// operator's script would use, and one exec task really runs. Only the last
// spec stubs a route: a failed run with a failed delivery cannot be produced
// on demand.

type Task = {
  id: number
  status: string
  kind: string
  prompt: string
  command?: string | null
  schedule_type: string
  schedule_value: string
  max_runs?: number | null
}

const listTasks = async (page: Page): Promise<Task[]> => (await apiCall<{ tasks: Task[] }>(page, 'GET', '/tasks')).tasks

async function createTask(page: Page, body: Record<string, unknown>): Promise<Task> {
  const res = await apiCall<{ task: Task }>(page, 'POST', '/tasks', { session_key: 'e2e-tasks', ...body })
  expect(res.task, 'the create route returns the task').toBeTruthy()
  return res.task
}

test('shows the empty state when nothing is scheduled', async ({ page, errors }) => {
  await signIn(page)
  await openPage(page, 'Tasks')
  await expect(page.getByTestId('tasks-empty')).toHaveText('No scheduled tasks.')
  await expect(page.getByTestId('approvals-empty')).toBeVisible()

  await page.getByLabel('Status filter').selectOption('paused')
  await expect(page.getByTestId('tasks-empty')).toHaveText('No scheduled tasks with status "paused".')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('creates a prompt task and a command task from the form, then edits and deletes', async ({ page, errors }) => {
  await signIn(page)
  await openPage(page, 'Tasks')

  // A prompt task on a cron schedule.
  await page.getByRole('button', { name: 'New task' }).click()
  const form = page.getByTestId('task-form')
  await expect(form).toBeVisible()
  await expectNoHorizontalOverflow(page, 'Tasks with the new-task form')

  // Validation happens before anything is sent.
  await form.getByLabel('Prompt').fill('Summarise the overnight alerts')
  await form.getByLabel('Cron expression').fill('0 9 * * *')
  await form.getByRole('button', { name: 'Create task' }).click()
  await expect(form.getByTestId('task-form-error')).toContainText('needs 6 fields')
  expect(await listTasks(page)).toEqual([])

  // The Server validates the rest, and its message is shown.
  await form.getByLabel('Cron expression').fill('0 99 9 * * *')
  await form.getByRole('button', { name: 'Create task' }).click()
  await expect(form.getByTestId('task-form-error')).toContainText(/cron/i)
  expect(await listTasks(page)).toEqual([])

  await form.getByLabel('Cron expression').fill('0 0 9 * * *')
  await form.getByLabel('Max runs').fill('5')
  await form.getByRole('button', { name: 'Create task' }).click()
  await expect(page.getByTestId('tasks-notice')).toContainText(/Task #\d+ created\./)
  await expect(form).toBeHidden()

  const card = page.getByTestId('task-card')
  await expect(card).toHaveCount(1)
  await expect(card).toContainText('Summarise the overnight alerts')
  await expect(card).toContainText('prompt')
  await expect(card).toContainText('runs 0/5')
  let tasks = await listTasks(page)
  expect(tasks).toHaveLength(1)
  expect(tasks[0]).toMatchObject({ kind: 'agent', status: 'active', schedule_type: 'cron', schedule_value: '0 0 9 * * *', max_runs: 5 })

  // A direct-exec task that runs once.
  await page.getByRole('button', { name: 'New task' }).click()
  await form.getByLabel('Kind').selectOption('exec')
  await form.getByLabel('Command').fill('echo from-the-form')
  await form.getByLabel('Schedule').selectOption('once')
  await form.getByLabel('Run at').fill('2099-01-02T03:04')
  await form.getByRole('button', { name: 'Create task' }).click()
  await expect(page.getByTestId('task-card')).toHaveCount(2)
  tasks = await listTasks(page)
  const exec = tasks.find((task) => task.kind === 'exec')!
  expect(exec).toMatchObject({ status: 'active', schedule_type: 'once', command: 'echo from-the-form' })
  // The browser's local time was converted to an instant.
  expect(Date.parse(exec.schedule_value)).toBe(new Date('2099-01-02T03:04').getTime())
  const execCard = page.locator(`[data-testid="task-card"][data-task-id="${exec.id}"]`)
  await expect(execCard).toContainText('command')
  await expect(execCard).toContainText('echo from-the-form')

  // Edit the prompt task: new text, new schedule, and the limit removed.
  const agent = tasks.find((task) => task.kind === 'agent')!
  const agentCard = page.locator(`[data-testid="task-card"][data-task-id="${agent.id}"]`)
  await agentCard.getByRole('button', { name: 'Edit' }).click()
  const edit = agentCard.getByTestId('task-edit-form')
  await expect(edit.getByLabel('Prompt')).toHaveValue('Summarise the overnight alerts')
  await expect(edit.getByLabel('Cron expression')).toHaveValue('0 0 9 * * *')
  await edit.getByLabel('Prompt').fill('Summarise the alerts since midnight')
  await edit.getByLabel('Cron expression').fill('0 30 8 * * *')
  await edit.getByLabel('Max runs').fill('')
  await expectNoHorizontalOverflow(page, 'Tasks with the edit form')
  const patch = page.waitForRequest((req) => req.method() === 'PATCH' && new URL(req.url()).pathname === apiPath(`/tasks/${agent.id}`))
  await edit.getByRole('button', { name: 'Save changes' }).click()
  // The removed limit travels as an explicit null.
  const patchBody = (await patch).postDataJSON()
  expect(patchBody).toMatchObject({
    prompt: 'Summarise the alerts since midnight',
    schedule_type: 'cron',
    schedule_value: '0 30 8 * * *',
    max_runs: null,
  })
  expect(patchBody).not.toHaveProperty('command')
  await expect(edit).toBeHidden()
  await expect(agentCard).toContainText('Summarise the alerts since midnight')
  const edited = (await listTasks(page)).find((task) => task.id === agent.id)!
  expect(edited).toMatchObject({ prompt: 'Summarise the alerts since midnight', schedule_value: '0 30 8 * * *' })
  expect(edited.max_runs ?? null).toBeNull()

  // Delete the command task.
  page.once('dialog', (dialog) => void dialog.accept())
  await execCard.getByRole('button', { name: 'Delete' }).click()
  await expect(page.getByTestId('tasks-notice')).toHaveText(`Task #${exec.id} deleted.`)
  await expect(page.getByTestId('task-card')).toHaveCount(1)
  expect((await listTasks(page)).map((task) => task.id)).toEqual([agent.id])

  expect(errors.pageErrors).toEqual([])
  // The one console error is the browser logging the rejected cron (400).
  expect(errors.consoleErrors).toEqual([expect.stringContaining('400')])
})

test('pauses, resumes and cancels a task created over HTTP', async ({ page, errors }) => {
  await signIn(page)
  const task = await createTask(page, {
    prompt: 'Summarise the overnight alerts and post them to the on-call channel, including anything still unacknowledged.',
    schedule_type: 'cron',
    schedule_value: '0 0 9 * * *',
    timezone: 'UTC',
    max_runs: 10,
  })
  const statusOf = async () => (await listTasks(page)).find((item) => item.id === task.id)!.status

  await openPage(page, 'Tasks')
  const card = page.getByTestId('task-card')
  await expect(card).toHaveCount(1)
  await expect(card).toContainText(`#${task.id}`)
  await expect(card).toContainText('runs 0/10')
  await expectNoHorizontalOverflow(page, 'Tasks with a task')

  await card.getByRole('button', { name: 'Pause' }).click()
  await expect(card.getByText('paused', { exact: true })).toBeVisible()
  await expect(card.getByRole('button', { name: 'Pause' })).toHaveCount(0)
  expect(await statusOf()).toBe('paused')

  // The filter asks the Server, not the list already on the page.
  await page.getByLabel('Status filter').selectOption('active')
  await expect(page.getByTestId('tasks-empty')).toHaveText('No scheduled tasks with status "active".')
  await page.getByLabel('Status filter').selectOption('all')

  await card.getByRole('button', { name: 'Resume' }).click()
  await expect(card.getByText('active', { exact: true })).toBeVisible()
  expect(await statusOf()).toBe('active')

  await card.getByRole('button', { name: 'Runs', exact: true }).click()
  await expect(card.getByTestId('task-runs')).toContainText('No runs recorded yet.')
  await expectNoHorizontalOverflow(page, 'Tasks with runs open')

  page.once('dialog', (dialog) => void dialog.accept())
  await card.getByRole('button', { name: 'Cancel' }).click()
  await expect(card.getByText('cancelled', { exact: true })).toBeVisible()
  await expect(card.getByRole('button', { name: 'Cancel' })).toHaveCount(0)
  await expect(card.getByRole('button', { name: 'Edit' })).toHaveCount(0)
  expect(await statusOf()).toBe('cancelled')

  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('an exec task runs on schedule and its run shows state, delivery and tokens', async ({ page, errors }) => {
  // The scheduler looks for due tasks once a minute.
  test.setTimeout(150_000)
  await signIn(page)
  const task = await createTask(page, {
    kind: 'exec',
    command: 'echo exec-task-output',
    schedule_type: 'once',
    schedule_value: new Date(Date.now() + 2_000).toISOString(),
  })

  await openPage(page, 'Tasks')
  const card = page.locator(`[data-testid="task-card"][data-task-id="${task.id}"]`)
  await expect(card).toContainText('echo exec-task-output')
  await card.getByRole('button', { name: 'Runs', exact: true }).click()
  const runs = card.getByTestId('task-runs')
  await expect(runs).toBeVisible()

  const finished = runs.locator('[data-testid="task-run"]:not([data-status="running"])')
  await expect(async () => {
    await card.getByRole('button', { name: 'Reload runs' }).click()
    await expect(finished).toHaveCount(1, { timeout: 1_000 })
  }).toPass({ timeout: 120_000, intervals: [2_000] })

  await expect(finished).toHaveAttribute('data-status', 'succeeded')
  await expect(finished).toContainText('succeeded')
  // No model call: an exec run costs nothing.
  await expect(finished).toContainText('0 tokens')
  await expect(finished).toContainText('exec-task-output')
  // The reply was stored in the Web session the task reports to.
  await expect(finished).toContainText('delivered')

  const body = await apiCall<{ runs: Record<string, unknown>[] }>(page, 'GET', `/tasks/${task.id}/runs`)
  expect(body.runs[0]).toMatchObject({ status: 'succeeded', kind: 'exec', input_tokens: 0, output_tokens: 0, llm_requests: 0 })
  expect(errors.pageErrors).toEqual([])
})

test('a failed run shows its error, delivery state and token counts', async ({ page, errors }) => {
  await signIn(page)
  const task = await createTask(page, { prompt: 'Post the daily summary', schedule_type: 'cron', schedule_value: '0 0 9 * * *' })
  // Stubbed: a provider failure and an undeliverable reply cannot be made to
  // happen on demand. The shape is the one `GET /api/v1/tasks/:id/runs` returns.
  await page.route(`**${apiPath(`/tasks/${task.id}/runs`)}`, (route) =>
    route.fulfill({
      json: {
        ok: true,
        runs: [
          { id: 3, started_at: '2026-12-31T09:00:00Z', finished_at: null, duration_ms: 0, success: false, status: 'running', delivery_status: 'none', kind: 'agent', input_tokens: 0, output_tokens: 0, llm_requests: 0 },
          { id: 2, started_at: '2026-12-30T09:00:00Z', finished_at: '2026-12-30T09:00:04Z', duration_ms: 4120, success: true, status: 'succeeded', delivery_status: 'delivery_failed', result_summary: 'Posted 4 alerts.', kind: 'agent', input_tokens: 1234, output_tokens: 56, llm_requests: 2 },
          { id: 1, started_at: '2026-12-29T09:00:00Z', finished_at: '2026-12-29T09:00:01Z', duration_ms: 900, success: false, status: 'failed', delivery_status: 'pending', error: 'provider timeout after 3 attempts', result_summary: 'provider timeout after 3 attempts', kind: 'agent', input_tokens: 0, output_tokens: 0, llm_requests: 3 },
        ],
      },
    }),
  )

  await openPage(page, 'Tasks')
  const card = page.getByTestId('task-card')
  await card.getByRole('button', { name: 'Runs', exact: true }).click()
  const rows = card.getByTestId('task-run')
  await expect(rows).toHaveCount(3)
  await expect(rows.nth(0)).toHaveAttribute('data-status', 'running')
  await expect(rows.nth(1)).toContainText('succeeded')
  await expect(rows.nth(1)).toContainText('delivery failed')
  await expect(rows.nth(1)).toContainText('1,234 in / 56 out tokens')
  await expect(rows.nth(1)).toContainText('Posted 4 alerts.')
  await expect(rows.nth(2)).toContainText('failed')
  await expect(rows.nth(2)).toContainText('delivery pending')
  await expect(rows.nth(2).locator('.run-error')).toHaveText('provider timeout after 3 attempts')
  // The error is not repeated as the summary.
  expect((await rows.nth(2).innerText()).match(/provider timeout/g)).toHaveLength(1)
  await expectNoHorizontalOverflow(page, 'Tasks with run states')
  expect(errors.pageErrors).toEqual([])
})
