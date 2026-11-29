import { test, expect } from '../fixtures/test'
import { apiPath, expectNoHorizontalOverflow, openPage, signIn } from '../fixtures/console'

// The Server has no HTTP route to create a scheduled task (tasks are created
// by the agent's schedule tool), so against the real Server the page can only
// show its empty state. Pause / resume / cancel and run history are driven
// through a stubbed tasks API that keeps the same contract as
// src/web/tasks.rs.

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

test('pauses, resumes and cancels a scheduled task and lists its runs', async ({ page, errors }) => {
  const task = {
    id: 7,
    chat_id: 42,
    prompt: 'Summarise the overnight alerts and post them to the on-call channel, including anything still unacknowledged.',
    schedule_type: 'cron',
    schedule_value: '0 0 9 * * *',
    timezone: 'UTC',
    status: 'active',
    next_run: '2027-01-01T09:00:00Z',
    next_run_in: '3h 12m',
    last_run: '2026-12-31T09:00:00Z',
    created_at: '2026-11-01T00:00:00Z',
    cadence: 'every day at 09:00',
    run_count: 3,
    max_runs: 10,
    not_after: null,
    has_contract: true,
  }
  const actions: string[] = []

  await page.route(`**${apiPath('/tasks')}*`, (route) => {
    const status = new URL(route.request().url()).searchParams.get('status')
    const tasks = !status || status === task.status ? [task] : []
    return route.fulfill({ json: { ok: true, tasks } })
  })
  await page.route(`**${apiPath('/tasks/7/runs')}`, (route) =>
    route.fulfill({
      json: {
        ok: true,
        task,
        runs: [
          { id: 2, started_at: '2026-12-31T09:00:00Z', finished_at: '2026-12-31T09:00:04Z', duration_ms: 4120, success: true, result_summary: 'Posted 4 alerts.' },
          { id: 1, started_at: '2026-12-30T09:00:00Z', finished_at: '2026-12-30T09:00:01Z', duration_ms: 900, success: false, result_summary: 'provider timeout' },
        ],
      },
    }),
  )
  await page.route(new RegExp(`${apiPath('/tasks/7/')}(pause|resume|cancel)$`), (route) => {
    const action = route.request().url().split('/').pop()!
    expect(route.request().method()).toBe('POST')
    actions.push(action)
    task.status = { pause: 'paused', resume: 'active', cancel: 'cancelled' }[action]!
    return route.fulfill({ json: { ok: true, task_id: 7, status: task.status } })
  })

  await signIn(page)
  await openPage(page, 'Tasks')
  const card = page.getByTestId('task-card')
  await expect(card).toHaveCount(1)
  await expect(card).toContainText('#7')
  await expect(card).toContainText('every day at 09:00')
  await expect(card).toContainText('runs 3/10')
  await expect(card).toContainText('contract')
  await expectNoHorizontalOverflow(page, 'Tasks with a task')

  await card.getByRole('button', { name: 'Pause' }).click()
  await expect(card.getByText('paused', { exact: true })).toBeVisible()
  await expect(card.getByRole('button', { name: 'Pause' })).toHaveCount(0)

  await card.getByRole('button', { name: 'Resume' }).click()
  await expect(card.getByText('active', { exact: true })).toBeVisible()

  await card.getByRole('button', { name: 'Runs', exact: true }).click()
  const runs = card.getByTestId('task-runs')
  await expect(runs.getByRole('listitem')).toHaveCount(2)
  await expect(runs).toContainText('Posted 4 alerts.')
  await expect(runs).toContainText('failed')
  await expectNoHorizontalOverflow(page, 'Tasks with runs open')

  page.once('dialog', (dialog) => void dialog.accept())
  await card.getByRole('button', { name: 'Cancel' }).click()
  await expect(card.getByText('cancelled', { exact: true })).toBeVisible()
  await expect(card.getByRole('button', { name: 'Cancel' })).toHaveCount(0)

  expect(actions).toEqual(['pause', 'resume', 'cancel'])
  expect(errors.pageErrors).toEqual([])
})
