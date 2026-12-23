import { test, expect } from '@playwright/test'
import { createHmac } from 'node:crypto'
import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'

const evidence = process.env.P072_E2E_EVIDENCE_DIR
const apiUrl = process.env.P072_E2E_API_URL
const projectRoot = process.env.P072_E2E_PROJECT_ROOT
const runId = process.env.P072_PHASE2_RUN_ID || ''
const tempRoot = process.env.P072_E2E_TEMP_ROOT
const database = process.env.P072_E2E_DATABASE_PATH
const adminEmail = process.env.P072_E2E_ADMIN_EMAIL
const analystEmail = process.env.P072_E2E_ANALYST_EMAIL
const allowedEmails = new Set((process.env.P072_E2E_ALLOWED_EMAILS || '').split(',').filter(Boolean))
const adminPassword = process.env.P072_E2E_ADMIN_PASSWORD
const analystPassword = process.env.P072_E2E_ANALYST_PASSWORD
const mailboxFile = process.env.P072_E2E_MAILBOX_FILE
const bootstrapFile = process.env.P072_E2E_BOOTSTRAP_FILE
const runMetadataFile = process.env.P072_E2E_RUN_METADATA
const browserErrors = []
const workflowAssertions = []
let adminInvitation

const workflowNames = [
  'First Admin invitation',
  'Admin registration',
  'Admin email verification',
  'Admin MFA setup and verification',
  'Admin login',
  'Real-user registration',
  'Real-user email verification',
  'Pending-user approval restrictions',
  'Admin approval',
  'Successful login and protected API access',
  'Refresh-token rotation',
  'Old refresh-token rejection',
  'Logout',
  'Revoked-token replay rejection',
]

function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}

test.beforeAll(() => {
  if (!evidence || !apiUrl || !projectRoot || !tempRoot || !database || !mailboxFile || !bootstrapFile
      || !runMetadataFile || !allowedEmails.has(adminEmail) || !allowedEmails.has(analystEmail)) {
    throw new Error('Phase 2 E2E safe-run configuration is incomplete')
  }
  if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
    throw new Error('Phase 2 E2E received a missing or invalid P072_PHASE2_RUN_ID')
  }
  if (![projectRoot, evidence, tempRoot, database, bootstrapFile].every(isAbsolute)) {
    throw new Error('Phase 2 E2E project, evidence, Temp, database, and invitation paths must be absolute')
  }
  const expectedTempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${runId}`)
  const expectedEvidence = join(resolve(projectRoot), 'artifacts', 'phase2-real-auth-e2e', `run-${runId}`)
  const expectedDatabase = join(expectedTempRoot, 'auth-e2e.sqlite3')
  const expectedBootstrapFile = join(expectedTempRoot, 'first-admin-invitation.json')
  if (!samePath(tempRoot, expectedTempRoot) || !samePath(evidence, expectedEvidence)
      || !samePath(database, expectedDatabase)) {
    throw new Error(`Phase 2 E2E paths do not match P072_PHASE2_RUN_ID ${runId}`)
  }
  if (!samePath(runMetadataFile, join(expectedEvidence, 'run-metadata.json'))) {
    throw new Error(`Run metadata path does not match P072_PHASE2_RUN_ID ${runId}`)
  }
  let runMetadata
  try {
    runMetadata = JSON.parse(readFileSync(runMetadataFile, 'utf8'))
  } catch (error) {
    throw new Error(`Unable to read Phase 2 run metadata: ${error.message}`)
  }
  if (runMetadata.runId !== runId
      || !samePath(runMetadata.tempDirectory, expectedTempRoot)
      || !samePath(runMetadata.database, expectedDatabase)) {
    throw new Error(`Run metadata does not match P072_PHASE2_RUN_ID ${runId}`)
  }
  if (!samePath(bootstrapFile, expectedBootstrapFile)) {
    throw new Error(`Admin invitation path does not match the run Temp directory: ${bootstrapFile}`)
  }
  let bootstrapStat
  try {
    bootstrapStat = lstatSync(bootstrapFile)
  } catch (error) {
    throw new Error(`Admin invitation file is not available before browser tests: ${bootstrapFile} (${error.message})`)
  }
  if (!bootstrapStat.isFile() || bootstrapStat.isSymbolicLink()) {
    throw new Error(`Admin invitation path is not a regular file: ${bootstrapFile}`)
  }
  let bootstrap
  try {
    bootstrap = JSON.parse(readFileSync(bootstrapFile, 'utf8'))
  } catch (error) {
    throw new Error(`Admin invitation file contains invalid JSON: ${bootstrapFile} (${error.message})`)
  }
  if (typeof bootstrap?.invitation !== 'string'
      || bootstrap.invitation.length < 32 || bootstrap.invitation.length > 256) {
    throw new Error(`Admin invitation file contains invalid data: ${bootstrapFile}`)
  }
  adminInvitation = bootstrap.invitation
  mkdirSync(evidence, { recursive: true })
})

test.afterAll(() => {
  writeFileSync(`${evidence}/browser-console-errors.json`, `${JSON.stringify(browserErrors, null, 2)}\n`)
  const workflows = workflowNames.map((workflow) =>
    workflowAssertions.find((item) => item.workflow === workflow)
      || { workflow, status: 'not-run' })
  writeFileSync(`${evidence}/workflow-assertions.json`, `${JSON.stringify({
    runId,
    tempDatabase: database,
    workflows,
  }, null, 2)}\n`)
})

async function workflowStep(name, action) {
  await test.step(name, async () => {
    try {
      await action()
      workflowAssertions.push({ workflow: name, status: 'passed' })
    } catch (error) {
      workflowAssertions.push({ workflow: name, status: 'failed' })
      throw error
    }
  })
}

function mailboxMessages() {
  return JSON.parse(readFileSync(mailboxFile, 'utf8'))
}

async function verificationToken(recipient) {
  const deadline = Date.now() + 10_000
  while (Date.now() < deadline) {
    const message = mailboxMessages().findLast((item) => item.kind === 'verification' && item.recipient === recipient)
    if (message?.token) return message.token
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  throw new Error('Verification message was not recorded for the expected synthetic recipient')
}

function base32Bytes(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = 0
  let value = 0
  const bytes = []
  for (const character of secret.toUpperCase().replace(/=+$/, '')) {
    const digit = alphabet.indexOf(character)
    if (digit < 0) throw new Error('Unexpected test TOTP secret format')
    value = (value << 5) | digit
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(bytes)
}

function totp(secret, at = Date.now()) {
  const counter = BigInt(Math.floor(at / 30_000))
  const input = Buffer.alloc(8)
  input.writeBigUInt64BE(counter)
  const digest = createHmac('sha1', base32Bytes(secret)).update(input).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}

async function nextTotp(secret, previousCounter) {
  while (Math.floor(Date.now() / 30_000) <= previousCounter) {
    await new Promise((resolve) => setTimeout(resolve, 200))
  }
  const counter = Math.floor(Date.now() / 30_000)
  return { counter, code: totp(secret) }
}

async function login(page, email, password, code = '') {
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(password)
  if (code) await page.getByLabel('Admin TOTP code (Admins only)').fill(code)
  await page.getByRole('button', { name: 'Sign in' }).click()
}

async function logout(page) {
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()
}

function refreshHeaders(refreshToken, csrfToken) {
  return {
    Cookie: `p072_refresh=${refreshToken}; p072_csrf=${csrfToken}`,
    'X-CSRF-Token': csrfToken,
  }
}

async function setCookieValue(response, name) {
  const header = (await response.headersArray()).find((item) =>
    item.name.toLowerCase() === 'set-cookie' && item.value.startsWith(`${name}=`))
  if (!header) throw new Error(`Refresh response did not issue the ${name} cookie`)
  return header.value.slice(name.length + 1).split(';', 1)[0]
}

test('real-user registration, verification, independent Admin approval, login and revocation', async ({ page, request }) => {
  page.on('console', (message) => {
    if (message.type() === 'error') {
      browserErrors.push({ type: 'console', text: message.text().replace(/token=[^&\s]+/gi, 'token=[REDACTED]') })
    }
  })
  page.on('pageerror', (error) => browserErrors.push({ type: 'pageerror', text: error.message }))

  let adminTotpSecret
  let confirmationCounter
  let adminLoginCode
  let originalRefreshToken
  let originalCsrfToken
  let activeRefreshToken
  let activeCsrfToken

  await workflowStep('First Admin invitation', async () => {
    expect(adminInvitation).toMatch(/^[A-Za-z0-9_-]{32,256}$/)
  })

  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Permission Monitor' })).toBeVisible()
  await page.screenshot({ path: `${evidence}/01-real-user-login.png`, fullPage: true })

  await workflowStep('Admin registration', async () => {
    const response = await request.post(`${apiUrl}/api/v1/auth/register`, {
      data: { email: adminEmail, password: adminPassword, admin_invitation: adminInvitation },
    })
    expect(response.status()).toBe(202)
  })

  await workflowStep('Admin email verification', async () => {
    const token = await verificationToken(adminEmail)
    await page.goto(`/verify-email?token=${encodeURIComponent(token)}`)
    await expect(page.getByRole('heading', { name: 'Set up Admin MFA' })).toBeVisible()
  })

  await workflowStep('Admin MFA setup and verification', async () => {
    adminTotpSecret = await page.locator('.notice code').first().innerText()
    confirmationCounter = Math.floor(Date.now() / 30_000)
    await page.getByLabel('Current six-digit code').fill(totp(adminTotpSecret))
    await page.getByRole('button', { name: 'Set up Admin MFA' }).click()
    await expect(page.getByRole('status')).toContainText('Admin account activated')
  })

  await workflowStep('Admin login', async () => {
    adminLoginCode = await nextTotp(adminTotpSecret, confirmationCounter)
    await login(page, adminEmail, adminPassword, adminLoginCode.code)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
  })

  await workflowStep('Real-user registration', async () => {
    await logout(page)
    await page.getByRole('button', { name: 'Register' }).click()
    await page.getByLabel('Email').fill(analystEmail)
    await page.getByLabel('Password').fill(analystPassword)
    await page.getByRole('button', { name: 'Create account' }).click()
    await expect(page.getByRole('status')).toContainText('verification email has been sent')
  })

  await workflowStep('Real-user email verification', async () => {
    const token = await verificationToken(analystEmail)
    await page.goto(`/verify-email?token=${encodeURIComponent(token)}`)
    await expect(page.getByRole('status')).toContainText('Administrator approval is required')
  })

  await workflowStep('Pending-user approval restrictions', async () => {
    await login(page, analystEmail, analystPassword)
    await expect(page.getByRole('alert')).toContainText('awaiting administrator approval')
    await page.screenshot({ path: `${evidence}/02-pending-admin-approval.png`, fullPage: true })
  })

  await workflowStep('Admin approval', async () => {
    adminLoginCode = await nextTotp(adminTotpSecret, adminLoginCode.counter)
    await login(page, adminEmail, adminPassword, adminLoginCode.code)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    await page.getByRole('link', { name: 'User Directory' }).click()
    const pendingPanel = page.locator('section.panel').filter({
      has: page.getByRole('heading', { name: 'Pending account approvals', exact: true }),
    })
    const analystRow = pendingPanel.locator('tbody tr').filter({ hasText: analystEmail })
    await expect(analystRow).toBeVisible()
    await page.screenshot({ path: `${evidence}/03-admin-pending-accounts.png`, fullPage: true })
    page.once('dialog', (dialog) => dialog.accept())
    await analystRow.getByRole('button', { name: 'Approve' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Account approval recorded.' })).toBeVisible()
  })

  await workflowStep('Successful login and protected API access', async () => {
    await logout(page)
    await login(page, analystEmail, analystPassword)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    await expect(page.getByText('Tool calls')).toBeVisible()
    await expect(page.getByText('Audit hash chain')).toBeVisible()
    await page.screenshot({ path: `${evidence}/04-approved-user-dashboard.png`, fullPage: true })
    const dashboardResponse = await page.context().request.get(`${apiUrl}/api/v1/dashboard/summary`)
    expect(dashboardResponse.status()).toBe(200)
    const dashboardData = await dashboardResponse.json()
    expect(dashboardData.audit_integrity.valid).toBe(true)
  })

  await workflowStep('Refresh-token rotation', async () => {
    const cookies = await page.context().cookies(`${apiUrl}/api/v1/auth`)
    const refreshCookie = cookies.find((cookie) => cookie.name === 'p072_refresh')
    const csrfCookie = cookies.find((cookie) => cookie.name === 'p072_csrf')
    expect(refreshCookie?.value).toBeTruthy()
    expect(csrfCookie?.value).toBeTruthy()
    originalRefreshToken = refreshCookie.value
    originalCsrfToken = csrfCookie.value

    const rotation = await request.post(`${apiUrl}/api/v1/auth/refresh`, {
      headers: refreshHeaders(originalRefreshToken, originalCsrfToken),
    })
    expect(rotation.status()).toBe(200)
    const rotatedRefreshToken = await setCookieValue(rotation, 'p072_refresh')
    const rotatedCsrfToken = await setCookieValue(rotation, 'p072_csrf')
    expect(rotatedRefreshToken).toBeTruthy()
    expect(rotatedRefreshToken).not.toBe(originalRefreshToken)
    expect(rotatedCsrfToken).not.toBe(originalCsrfToken)
  })

  await workflowStep('Old refresh-token rejection', async () => {
    const oldTokenReplay = await request.post(`${apiUrl}/api/v1/auth/refresh`, {
      headers: refreshHeaders(originalRefreshToken, originalCsrfToken),
    })
    expect(oldTokenReplay.status()).toBe(401)
  })

  await workflowStep('Logout', async () => {
    await logout(page)
    await login(page, analystEmail, analystPassword)
    await expect(page.getByRole('heading', { name: 'Good day' })).toBeVisible()
    const activeSessionCookies = await page.context().cookies(`${apiUrl}/api/v1/auth`)
    const activeRefreshCookie = activeSessionCookies.find((cookie) => cookie.name === 'p072_refresh')
    const activeCsrfCookie = activeSessionCookies.find((cookie) => cookie.name === 'p072_csrf')
    expect(activeRefreshCookie?.value).toBeTruthy()
    expect(activeCsrfCookie?.value).toBeTruthy()
    activeRefreshToken = activeRefreshCookie.value
    activeCsrfToken = activeCsrfCookie.value
    await logout(page)
  })

  await workflowStep('Revoked-token replay rejection', async () => {
    const logoutRevocation = await request.post(`${apiUrl}/api/v1/auth/refresh`, {
      headers: refreshHeaders(activeRefreshToken, activeCsrfToken),
    })
    expect(logoutRevocation.status()).toBe(401)
  })

  writeFileSync(`${evidence}/browser-environment.json`, `${JSON.stringify({
    runId,
    tempDatabase: database,
    browser: page.context().browser().version(),
    frontend: 'React + Vite',
    backend: 'FastAPI with temporary SQLite and test-only email recorder',
    identities: 'synthetic, generated Gmail-shaped addresses only',
    smtp: 'disabled; no external email delivery',
    original_database: 'not configured or accessed',
    phase7_evidence: 'not used as an output path',
  }, null, 2)}\n`)
})
