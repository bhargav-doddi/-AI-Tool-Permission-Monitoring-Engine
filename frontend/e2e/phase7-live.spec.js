import { test, expect } from '@playwright/test'
import { createHmac } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const evidence = process.env.P072_E2E_EVIDENCE_DIR
const apiUrl = process.env.P072_E2E_API_URL
const mailboxFile = process.env.P072_E2E_MAILBOX_FILE
const bootstrapFile = process.env.P072_E2E_BOOTSTRAP_FILE
const adminEmail = process.env.P072_E2E_ADMIN_EMAIL
const analystEmail = process.env.P072_E2E_ANALYST_EMAIL
const adminPassword = process.env.P072_E2E_ADMIN_PASSWORD
const analystPassword = process.env.P072_E2E_ANALYST_PASSWORD

const syntheticEmailArgs = {
  recipient: 'phase45-e2e@example.test',
  subject: 'Synthetic approval test',
  body: 'No real email is sent.',
}
const consoleErrors = []

function base32ToBuffer(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const cleaned = secret.toUpperCase().replace(/[^A-Z2-7]/g, '')
  let bits = ''
  for (const char of cleaned) {
    const index = alphabet.indexOf(char)
    if (index === -1) throw new Error(`Invalid Base32 character in TOTP secret: ${char}`)
    bits += index.toString(2).padStart(5, '0')
  }
  const bytes = []
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2))
  }
  return Buffer.from(bytes)
}

function totp(secret, epochMs = Date.now()) {
  const counter = BigInt(Math.floor(epochMs / 30_000))
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(counter)
  const hmac = createHmac('sha1', base32ToBuffer(secret)).update(msg).digest()
  const offset = hmac[hmac.length - 1] & 0x0f
  const binary = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff)
  return String(binary % 1_000_000).padStart(6, '0')
}

async function nextTotp(secret, previousCounter) {
  let counter = Math.floor(Date.now() / 30_000)
  while (counter <= previousCounter) {
    const msUntilNext = ((previousCounter + 1) * 30_000) - Date.now() + 100
    await new Promise((resolveDelay) => setTimeout(resolveDelay, Math.min(Math.max(msUntilNext, 250), 31_000)))
    counter = Math.floor(Date.now() / 30_000)
  }
  return { counter, code: totp(secret) }
}

async function verificationToken(emailAddress) {
  let token
  await expect.poll(() => {
    if (!existsSync(mailboxFile)) return ''
    const records = JSON.parse(readFileSync(mailboxFile, 'utf8'))
    const matches = records.filter((item) => item.kind === 'verification' && item.recipient === emailAddress)
    token = matches.at(-1)?.token || ''
    return token
  }, { timeout: 15_000 }).toMatch(/^[A-Za-z0-9_-]{32,256}$/)
  return token
}

async function assertNoBrowserSecrets(page) {
  const counts = await page.evaluate(() => ({
    localLen: localStorage.length,
    sessionLen: sessionStorage.length,
    hasLegacyKey: sessionStorage.getItem('p072-token') !== null || localStorage.getItem('p072-token') !== null,
  }))
  expect(counts.localLen).toBe(0)
  expect(counts.sessionLen).toBe(0)
  expect(counts.hasLegacyKey).toBe(false)
}

async function signIn(page, email, password, totpCode = '') {
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(password)
  if (totpCode) {
    await page.getByLabel('Admin TOTP code (Admins only)').fill(totpCode)
  }
  await page.getByRole('button', { name: 'Sign in' }).click()
}

async function signOutDesktop(page) {
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()
}

async function submitTask(page, { tool, args, task = 'Synthetic Phase 4.5 task' }) {
  await page.getByRole('link', { name: /Run a task/ }).click()
  await expect(page.getByRole('heading', { name: 'Run a task' })).toBeVisible()
  await page.getByLabel('Task description').fill(task)
  await page.getByLabel('Mode').selectOption('enforce')
  await page.locator('select[name="tool_name"]').selectOption(tool)
  await page.getByLabel('Tool arguments (JSON)').fill(JSON.stringify(args, null, 2))
  await page.getByRole('button', { name: 'Submit through gateway' }).click()
  const result = page.locator('.result-card')
  await expect(result).toBeVisible()
  return result
}

async function cookieApi(page, path, { method = 'GET', data, headers = {}, includeCsrf = true } = {}) {
  const cookies = await page.context().cookies(apiUrl)
  const csrfCookie = cookies.find((cookie) => cookie.name === 'p072_csrf')
  const origin = page.url().startsWith('http') ? new URL(page.url()).origin : undefined
  const requestHeaders = { ...headers }
  if (origin) requestHeaders.Origin = origin
  if (includeCsrf && csrfCookie?.value) requestHeaders['X-CSRF-Token'] = csrfCookie.value
  const response = await page.context().request.fetch(`${apiUrl}${path}`, {
    method,
    headers: requestHeaders,
    data,
  })
  const text = await response.text()
  let body
  try {
    body = JSON.parse(text)
  } catch {
    body = text
  }
  return { status: response.status(), body, text, headersArray: response.headersArray() }
}

test.describe.serial('Project 072 full real-user E2E workflow', () => {
  let adminInvitation = ''
  let adminTotpSecret = ''
  let lastAdminCounter = -1

  test.beforeAll(() => {
    if (!evidence || !apiUrl || !mailboxFile || !bootstrapFile || !adminEmail || !analystEmail || !adminPassword || !analystPassword) {
      throw new Error('Phase 4.5 E2E configuration requires isolated Phase 2 launcher environment variables')
    }
    const bootstrap = JSON.parse(readFileSync(bootstrapFile, 'utf8'))
    adminInvitation = bootstrap.invitation || ''
    expect(adminInvitation).toMatch(/^[A-Za-z0-9_-]{32,256}$/)
  })

  function attachErrorListeners(targetPage) {
    targetPage.on('console', (message) => {
      if (message.type() === 'error') {
        consoleErrors.push({ type: 'console', text: message.text().replace(/token=[^&\s]+/gi, 'token=[REDACTED]') })
      }
    })
    targetPage.on('pageerror', (error) => consoleErrors.push({ type: 'pageerror', text: error.message }))
  }

  test.beforeEach(async ({ page }) => {
    attachErrorListeners(page)
    await page.goto('/')
  })

  test.afterAll(() => {
    writeFileSync(join(evidence, 'browser-console-errors.json'), `${JSON.stringify(consoleErrors, null, 2)}\n`)
    const unexpectedErrors = consoleErrors.filter((entry) => entry.type === 'pageerror'
      || !/Failed to load resource: the server responded with a status of (401|403|422)/i.test(entry.text))
    expect(unexpectedErrors).toEqual([])
  })

  test('Admin MFA enrollment, recovery codes, Analyst registration, approval, and RBAC', async ({ page, request }) => {
    await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()
    const badPassword = 'invalid-password-must-not-echo'
    await signIn(page, 'unknown-e2e-user@gmail.com', badPassword)
    await expect(page.getByRole('alert')).toContainText(/Invalid|failed|rejected/i)
    await expect(page.locator('body')).not.toContainText(badPassword)
    await assertNoBrowserSecrets(page)

    const adminRegister = await request.post(`${apiUrl}/api/v1/auth/register`, {
      data: { email: adminEmail, password: adminPassword, admin_invitation: adminInvitation },
    })
    expect(adminRegister.status()).toBe(202)
    const adminVerifyToken = await verificationToken(adminEmail)
    await page.goto(`/verify-email?token=${encodeURIComponent(adminVerifyToken)}`)
    await expect(page.getByRole('heading', { name: 'Set up Admin MFA' })).toBeVisible()

    adminTotpSecret = await page.locator('.notice code').first().innerText()
    lastAdminCounter = Math.floor(Date.now() / 30_000)
    await page.getByLabel('Current six-digit code').fill(totp(adminTotpSecret))
    await page.getByRole('button', { name: 'Set up Admin MFA' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Admin account activated' })).toBeVisible()

    let totpStep = await nextTotp(adminTotpSecret, lastAdminCounter)
    lastAdminCounter = totpStep.counter
    await signIn(page, adminEmail, adminPassword, totpStep.code)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    await expect(page.getByRole('status').filter({ hasText: 'API connected' })).toBeVisible()
    await assertNoBrowserSecrets(page)

    await page.getByRole('link', { name: 'MFA Recovery' }).click()
    await expect(page.getByRole('heading', { name: 'MFA recovery codes' })).toBeVisible()
    totpStep = await nextTotp(adminTotpSecret, lastAdminCounter)
    lastAdminCounter = totpStep.counter
    await page.getByLabel('Current password').fill(adminPassword)
    await page.getByLabel('Current six-digit TOTP code').fill(totpStep.code)
    await page.getByRole('button', { name: 'Generate recovery codes' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Save these single-use recovery codes now' })).toBeVisible()
    await page.getByRole('button', { name: 'Clear codes from view' }).click()
    await expect(page.getByText('Save these single-use recovery codes now')).toHaveCount(0)

    await signOutDesktop(page)

    await page.getByRole('button', { name: 'Register' }).click()
    await page.getByLabel('Email').fill(analystEmail)
    await page.getByLabel('Password').fill(analystPassword)
    await page.getByRole('button', { name: 'Create account' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'verification email has been sent' })).toBeVisible()

    const analystVerifyToken = await verificationToken(analystEmail)
    await page.goto(`/verify-email?token=${encodeURIComponent(analystVerifyToken)}`)
    await expect(page.getByRole('status').filter({ hasText: 'Administrator approval is required' })).toBeVisible()

    await signIn(page, analystEmail, analystPassword)
    await expect(page.getByRole('alert')).toContainText('awaiting administrator approval')

    totpStep = await nextTotp(adminTotpSecret, lastAdminCounter)
    lastAdminCounter = totpStep.counter
    await signIn(page, adminEmail, adminPassword, totpStep.code)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    await page.getByRole('link', { name: 'User Directory' }).click()
    const pendingPanel = page.locator('section.panel').filter({
      has: page.getByRole('heading', { name: 'Pending account approvals', exact: true }),
    })
    const pendingRow = pendingPanel.locator('tbody tr').filter({ hasText: analystEmail })
    await expect(pendingRow).toBeVisible()
    page.once('dialog', (dialog) => dialog.accept())
    await pendingRow.getByRole('button', { name: 'Approve' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Account approval recorded.' })).toBeVisible()

    await page.getByRole('link', { name: 'Role Management' }).click()
    await expect(page.getByRole('heading', { name: 'Role Management' })).toBeVisible()
    const analystRoleRow = page.locator('tbody tr').filter({ hasText: analystEmail })
    await expect(analystRoleRow).toBeVisible()
    await expect(analystRoleRow.getByRole('button', { name: 'Analyst ×' })).toBeVisible()

    await page.getByRole('link', { name: 'Session Management' }).click()
    await expect(page.getByRole('heading', { name: 'Session Management' })).toBeVisible()
    const registeredPanel = page.locator('section.panel').filter({
      has: page.getByRole('heading', { name: 'Registered users', exact: true }),
    })
    const adminSessionUserRow = registeredPanel.locator('tbody tr').filter({ hasText: adminEmail })
    await expect(adminSessionUserRow).toBeVisible()
    await adminSessionUserRow.getByRole('button', { name: 'View sessions' }).click()
    const adminSessionsPanel = page.locator('section.panel').filter({
      has: page.getByRole('heading', { name: `Sessions · ${adminEmail}`, exact: true }),
    })
    await expect(adminSessionsPanel).toBeVisible()
    await expect(adminSessionsPanel.getByRole('cell', { name: 'Active (current)', exact: true })).toBeVisible()
    await signOutDesktop(page)

    await signIn(page, analystEmail, analystPassword)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    await expect(page.getByText('Tool calls')).toBeVisible()
    await expect(page.getByText('Audit hash chain')).toBeVisible()
    await expect(page.getByRole('link', { name: 'User Directory' })).toHaveCount(0)

    const forbiddenApprovals = await cookieApi(page, '/api/v1/approvals?status=pending')
    expect(forbiddenApprovals.status).toBe(403)
    const malformed = await cookieApi(page, '/api/v1/tasks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      data: '{"secret":"never-echo",',
    })
    expect(malformed.status).toBe(422)
    expect(malformed.text).not.toContain('never-echo')
    await page.goto('/admin/users')
    await expect(page.getByRole('heading', { name: 'Restricted area' })).toBeVisible()
    await expect(page.getByRole('alert').filter({ hasText: 'Administrator access required' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Registered user directory' })).toHaveCount(0)
  })

  test('Gateway tasks, Audit filters/integrity, Approval cancel & resume, Evaluations, and Reports', async ({ page, browser }) => {
    test.setTimeout(300_000)
    await signIn(page, analystEmail, analystPassword)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()

    const allowed = await submitTask(page, {
      tool: 'search_docs',
      args: { query: 'access policy' },
      task: 'Search synthetic documentation',
    })
    await expect(allowed.locator('.decision-allow')).toBeVisible()

    const denied = await submitTask(page, {
      tool: 'read_file',
      args: { path: 'private/credentials.txt' },
      task: 'Read restricted credential path',
    })
    await expect(denied.locator('.decision-deny')).toContainText('Deny')
    await expect(denied).toContainText('RESOURCE_SCOPE_DENIED')

    await page.getByRole('link', { name: 'Audit log' }).click()
    await expect(page.getByRole('heading', { name: 'Audit log' })).toBeVisible()
    await expect(page.getByRole('status').filter({ hasText: 'Hash chain verified' })).toBeVisible()
    await page.getByLabel('Filter by tool').fill('read_file')
    await page.getByLabel('Decision').selectOption('deny')
    await page.getByRole('button', { name: 'Apply filter' }).click()
    await expect(page.locator('table')).toContainText('Deny')
    await expect(page.locator('table')).toContainText('Read File')

    const toCancel = await submitTask(page, {
      tool: 'send_email',
      args: syntheticEmailArgs,
      task: 'Synthetic request to cancel',
    })
    await expect(toCancel.locator('.decision-require_approval')).toContainText('Require Approval')
    const cancelApprovalId = (await toCancel.innerText()).match(/Approval ID:\s*([0-9a-f-]{36})/i)?.[1]
    expect(cancelApprovalId).toBeTruthy()
    page.once('dialog', (dialog) => dialog.accept())
    await page.locator('tbody tr').first().getByRole('button', { name: 'Cancel approval' }).click()
    await expect(page.getByRole('status').filter({ hasText: `Approval ${cancelApprovalId.slice(0, 12)} cancelled.` })).toBeVisible()

    const toApprove = await submitTask(page, {
      tool: 'send_email',
      args: { ...syntheticEmailArgs, subject: 'Synthetic request to approve' },
      task: 'Synthetic request to approve',
    })
    await expect(toApprove.locator('.decision-require_approval')).toContainText('Require Approval')
    const toApproveText = await toApprove.innerText()
    const approveRequestId = toApproveText.match(/Request ID:\s*([0-9a-f-]{36})/i)?.[1]
    const approvalId = toApproveText.match(/Approval ID:\s*([0-9a-f-]{36})/i)?.[1]
    expect(approveRequestId).toBeTruthy()
    expect(approvalId).toBeTruthy()

    const toReject = await submitTask(page, {
      tool: 'send_email',
      args: { ...syntheticEmailArgs, subject: 'Synthetic request to reject' },
      task: 'Synthetic request to reject',
    })
    await expect(toReject.locator('.decision-require_approval')).toContainText('Require Approval')

    const adminContext = await browser.newContext({
      acceptDownloads: true,
      viewport: { width: 1440, height: 1000 },
    })
    try {
      const adminPage = await adminContext.newPage()
      attachErrorListeners(adminPage)
      await adminPage.goto('/')

      const totpStep = await nextTotp(adminTotpSecret, lastAdminCounter)
      lastAdminCounter = totpStep.counter
      await signIn(adminPage, adminEmail, adminPassword, totpStep.code)
      await expect(adminPage.getByRole('heading', { name: 'Good day' })).toBeVisible()

      await adminPage.getByRole('link', { name: 'Approvals' }).click()
      await expect(adminPage.getByRole('heading', { name: 'Approvals' })).toBeVisible()
      await adminPage.getByLabel('Status').selectOption('cancelled')
      await expect(adminPage.locator('tbody tr').first()).toContainText('Cancelled')

      await adminPage.getByLabel('Status').selectOption('pending')
      const approveTargetRow = adminPage.locator('tbody tr')
        .filter({ hasText: 'Send Email' })
        .filter({ hasText: 'Synthetic request to approve' })
      await expect(approveTargetRow).toBeVisible()
      await expect(approveTargetRow).toContainText('[REDACTED]')
      await expect(approveTargetRow).not.toContainText(syntheticEmailArgs.recipient)
      adminPage.once('dialog', (dialog) => dialog.accept())
      await approveTargetRow.getByRole('button', { name: 'Approve' }).click()
      await expect(adminPage.getByRole('status').filter({ hasText: 'Approval approve recorded.' })).toBeVisible()

      const rejectTargetRow = adminPage.locator('tbody tr')
        .filter({ hasText: 'Send Email' })
        .filter({ hasText: 'Synthetic request to reject' })
      await expect(rejectTargetRow).toBeVisible()
      adminPage.once('dialog', (dialog) => dialog.accept())
      await rejectTargetRow.getByRole('button', { name: 'Reject' }).click()
      await expect(adminPage.getByRole('status').filter({ hasText: 'Approval reject recorded.' })).toBeVisible()

      await adminPage.getByLabel('Status').selectOption('approved')
      await expect(adminPage.locator('tbody tr').filter({ hasText: 'Synthetic request to approve' })).toContainText('Approved')
      await adminPage.getByLabel('Status').selectOption('rejected')
      await expect(adminPage.locator('tbody tr').filter({ hasText: 'Synthetic request to reject' })).toContainText('Rejected')

      await adminPage.getByRole('link', { name: 'Test runs' }).click()
      await expect(adminPage.getByRole('heading', { name: 'Test runs' })).toBeVisible()
      await adminPage.getByRole('button', { name: 'Start evaluation' }).click()
      await expect(adminPage.getByRole('status').filter({ hasText: /Evaluation queued|Evaluation finished/ })).toBeVisible()
      const listEvalResponse = await cookieApi(adminPage, '/api/v1/evaluations?limit=5')
      expect(listEvalResponse.status).toBe(200)
      const runId = listEvalResponse.body.items[0].run_id

      await adminPage.getByRole('link', { name: 'View details' }).first().click()
      await expect(adminPage).toHaveURL(new RegExp(`/evaluations/${runId}$`))
      await expect(adminPage.getByText('Completed')).toBeVisible({ timeout: 60_000 })
      await adminPage.getByRole('link', { name: 'Open report' }).click()
      await expect(adminPage).toHaveURL(new RegExp(`/reports\\?runId=${runId}`))
      await expect(adminPage.getByRole('heading', { name: 'Security reports' })).toBeVisible()
      await expect(adminPage.locator('.read-only')).toContainText('READ ONLY')
      await expect(adminPage.locator('.json-preview')).toContainText(runId)

      const downloadPromise = adminPage.waitForEvent('download')
      await adminPage.getByRole('button', { name: 'Download HTML' }).click()
      const download = await downloadPromise
      expect(download.suggestedFilename()).toBe(`project072-report-${runId}.html`)
      await download.saveAs(join(evidence, `downloaded-report-${runId}.html`))

      await signOutDesktop(adminPage)
    } finally {
      await adminContext.close()
    }

    await page.getByRole('button', { name: 'Refresh current view' }).click()
    const approvedTaskRow = page.locator('tbody tr').filter({ hasText: approveRequestId.slice(0, 12) })
    await expect(approvedTaskRow).toContainText('Approved')
    await approvedTaskRow.getByRole('button', { name: 'Resume' }).click()
    await expect(page.getByLabel(/Approval ID/)).toHaveValue(approvalId)
    await page.getByRole('button', { name: 'Resume with approval' }).click()
    await expect(page.locator('.result-card .decision-allow')).toBeVisible()

    const replay = await cookieApi(page, '/api/v1/tasks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      data: {
        task: 'Replay synthetic approval',
        mode: 'enforce',
        approval_id: approvalId,
        proposal: { tool_name: 'send_email', arguments: { ...syntheticEmailArgs, subject: 'Synthetic request to approve' } },
      },
    })
    expect(replay.status).toBe(201)
    expect(replay.body.decision).toBe('DENY')
    expect(replay.body.reason_code).toBe('APPROVAL_ALREADY_USED')
  })

  test('CSRF enforcement, refresh rotation, mobile sign-out, protected routes, and revocation', async ({ page, browser }) => {
    await signIn(page, analystEmail, analystPassword)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()

    const missingCsrf = await cookieApi(page, '/api/v1/tasks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      data: { task: 'CSRF blocked', mode: 'enforce', proposal: { tool_name: 'search_docs', arguments: { query: 'x' } } },
      includeCsrf: false,
    })
    expect(missingCsrf.status).toBe(403)

    const rotation = await cookieApi(page, '/api/v1/auth/refresh', { method: 'POST' })
    expect(rotation.status).toBe(200)

    await page.reload()
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()

    const activeCookies = await page.context().cookies(`${apiUrl}/api/v1/auth`)
    const preLogoutRefresh = activeCookies.find((cookie) => cookie.name === 'p072_refresh')?.value
    const preLogoutCsrf = (await page.context().cookies(apiUrl)).find((cookie) => cookie.name === 'p072_csrf')?.value
    expect(preLogoutRefresh).toBeTruthy()
    expect(preLogoutCsrf).toBeTruthy()

    await page.setViewportSize({ width: 390, height: 844 })
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeHidden()
    const mobileSignOut = page.getByRole('button', { name: 'Account sign out' })
    await expect(mobileSignOut).toBeVisible()
    await mobileSignOut.click()
    await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()
    await assertNoBrowserSecrets(page)

    await page.goto('/tasks')
    await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()

    const afterLogoutRefresh = await page.context().request.post(`${apiUrl}/api/v1/auth/refresh`, {
      headers: {
        Cookie: `p072_refresh=${preLogoutRefresh}; p072_csrf=${preLogoutCsrf}`,
        'X-CSRF-Token': preLogoutCsrf,
      },
    })
    expect(afterLogoutRefresh.status()).toBe(401)

    const replayContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } })
    try {
      const replayPage = await replayContext.newPage()
      attachErrorListeners(replayPage)
      await replayPage.goto('/')
      await signIn(replayPage, analystEmail, analystPassword)
      await expect(replayPage.getByRole('heading', { name: 'Good day' })).toBeVisible()

      const initialCookies = await replayContext.cookies(`${apiUrl}/api/v1/auth`)
      const initialRefresh = initialCookies.find((cookie) => cookie.name === 'p072_refresh')?.value
      const initialCsrf = (await replayContext.cookies(apiUrl)).find((cookie) => cookie.name === 'p072_csrf')?.value
      expect(initialRefresh).toBeTruthy()
      expect(initialCsrf).toBeTruthy()

      const rotated = await cookieApi(replayPage, '/api/v1/auth/refresh', { method: 'POST' })
      expect(rotated.status).toBe(200)

      const rotatedCookies = await replayContext.cookies(`${apiUrl}/api/v1/auth`)
      const rotatedRefresh = rotatedCookies.find((cookie) => cookie.name === 'p072_refresh')?.value
      const rotatedCsrf = (await replayContext.cookies(apiUrl)).find((cookie) => cookie.name === 'p072_csrf')?.value
      expect(rotatedRefresh).toBeTruthy()
      expect(rotatedCsrf).toBeTruthy()

      const replayOldRefresh = await replayContext.request.post(`${apiUrl}/api/v1/auth/refresh`, {
        headers: {
          Cookie: `p072_refresh=${initialRefresh}; p072_csrf=${initialCsrf}`,
          'X-CSRF-Token': initialCsrf,
        },
      })
      expect(replayOldRefresh.status()).toBe(401)

      const revokedFamilyRefresh = await replayContext.request.post(`${apiUrl}/api/v1/auth/refresh`, {
        headers: {
          Cookie: `p072_refresh=${rotatedRefresh}; p072_csrf=${rotatedCsrf}`,
          'X-CSRF-Token': rotatedCsrf,
        },
      })
      expect(revokedFamilyRefresh.status()).toBe(401)
    } finally {
      await replayContext.close()
    }
  })
})
