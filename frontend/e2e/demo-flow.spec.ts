import { expect, test } from '@playwright/test'

test('local weak-to-secure demo compares and exports without third parties', async ({
  page,
  request,
}) => {
  test.setTimeout(120_000)
  const targetName = `Demo comparison ${Date.now()}`

  await request.post('http://127.0.0.1:18081/control/comparison/weak')
  await page.goto('/')
  await page.getByLabel('Email address').fill('admin@webguard.local')
  await page.getByLabel('Password').fill('webguard-local-admin-only')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await page.getByLabel('Display name').fill(targetName)
  await page
    .getByLabel('Target URL')
    .fill('https://demo-target:8443/profile/comparison')
  await page
    .getByLabel(
      'I confirm that I own this target or have explicit permission to assess it.',
    )
    .check()
  await page.getByRole('button', { name: 'Register target' }).click()
  await expect(
    page
      .getByRole('region', { name: 'Targets' })
      .getByRole('listitem')
      .filter({ hasText: targetName })
      .getByText(targetName, { exact: true }),
  ).toBeVisible()

  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(page.getByRole('heading', { name: 'completed' })).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Security findings' }),
  ).toBeVisible()
  await expect(
    page.getByText('No security findings were recorded.'),
  ).toHaveCount(0)

  await request.post('http://127.0.0.1:18081/control/comparison/secure')
  await page.waitForTimeout(1100)
  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(
    page.getByText('No security findings were recorded.'),
  ).toBeVisible()

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('link', { name: 'JSON', exact: true }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/webguard-.*\.json/)

  await page.getByLabel('Base scan').selectOption({ index: 2 })
  await page.getByLabel('Current scan').selectOption({ index: 1 })
  await page.getByRole('button', { name: 'Compare scans' }).click()
  await expect(
    page.getByRole('heading', { name: 'Scan comparison' }),
  ).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Resolved' })).toBeVisible()
})
