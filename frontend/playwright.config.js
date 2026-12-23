import { defineConfig } from '@playwright/test'
import { randomBytes } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const backend = join(root, 'backend')
const runId = process.env.P072_PHASE2_RUN_ID || ''
if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
  throw new Error('P072_PHASE2_RUN_ID is missing or invalid; launch through run-phase2-playwright.mjs')
}
const artifactsRoot = join(root, 'artifacts', 'phase2-real-auth-e2e')
const evidence = join(artifactsRoot, `run-${runId}`)
const tempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${runId}`)
const results = join(tempRoot, 'results')
const database = join(tempRoot, 'auth-e2e.sqlite3')
const mailboxFile = join(tempRoot, 'recorded-mail.json')
const bootstrapFile = join(tempRoot, 'first-admin-invitation.json')
const ownershipMarker = join(tempRoot, '.phase2-run-owner')
const runMetadata = join(evidence, 'run-metadata.json')
function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}
let runMetadataContents
try {
  runMetadataContents = JSON.parse(readFileSync(runMetadata, 'utf8'))
} catch (error) {
  throw new Error(`Unable to read launcher metadata for run ${runId}: ${error.message}`)
}
if (runMetadataContents.runId !== runId
    || !samePath(runMetadataContents.tempDirectory, tempRoot)
    || !samePath(runMetadataContents.database, database)) {
  throw new Error(`Launcher metadata does not match Phase 2 run ${runId}`)
}
const apiPort = 8018
const vitePort = Number.parseInt(process.env.P072_E2E_VITE_PORT || '5173', 10)
const apiUrl = `http://127.0.0.1:${apiPort}`
const viteUrl = `http://127.0.0.1:${vitePort}`
const apiLog = join(evidence, 'api-server.log')
const viteLog = join(evidence, 'vite-server.log')
const jsonReport = join(evidence, 'playwright-results.json')
const htmlReport = join(evidence, 'html-report')
const localId = runId.toLowerCase().replace(/[^a-z0-9]/g, '')
const adminEmail = `phase2admin${localId}@gmail.com`
const analystEmail = `phase2analyst${localId}@gmail.com`
const adminPassword = `P072!E2E-${randomBytes(32).toString('base64url')}`
const analystPassword = `P072!E2E-${randomBytes(32).toString('base64url')}`
const python = process.env.P072_PYTHON || join(root, '.venv', 'Scripts', 'python.exe')
const databaseUrl = `sqlite:///${database.replaceAll('\\', '/')}`

// Test-only credentials are process-local and synthetic. No static bearer tokens are used.
Object.assign(process.env, {
  P072_E2E_PROJECT_ROOT: root,
  P072_E2E_TEMP_ROOT: tempRoot,
  P072_E2E_PYTHON: python,
  P072_E2E_DATABASE_PATH: database,
  P072_E2E_MAILBOX_FILE: mailboxFile,
  P072_E2E_BOOTSTRAP_FILE: bootstrapFile,
  P072_E2E_OWNERSHIP_MARKER: ownershipMarker,
  P072_E2E_ADMIN_EMAIL: adminEmail,
  P072_E2E_ANALYST_EMAIL: analystEmail,
  P072_E2E_ADMIN_PASSWORD: adminPassword,
  P072_E2E_ANALYST_PASSWORD: analystPassword,
  P072_E2E_ALLOWED_EMAILS: `${adminEmail},${analystEmail}`,
  P072_E2E_EVIDENCE_DIR: evidence,
  P072_E2E_API_URL: apiUrl,
  P072_E2E_API_LOG: apiLog,
  P072_E2E_VITE_LOG: viteLog,
  P072_E2E_JSON_REPORT: jsonReport,
  P072_E2E_HTML_REPORT: htmlReport,
  P072_E2E_RUN_METADATA: runMetadata,
  P072_PHASE2_RUN_ID: runId,
  PYTHONPATH: 'app',
  APP_ENV: 'development',
  APP_MODE: 'enforce',
  P072_AUTH_MODE: 'real-user',
  P072_DB_SCHEMA_MODE: 'initialize',
  P072_DATABASE_URL: databaseUrl,
  P072_RESULTS_DIR: results,
  P072_POLICY_FILE: join(backend, 'config', 'evaluation_policy.yaml'),
  P072_CORS_ORIGINS: viteUrl,
  P072_RATE_LIMIT_API_IP_LIMIT: '600',
  P072_SMTP_HOST: '',
  P072_SMTP_PORT: '587',
  P072_SMTP_USERNAME: '',
  P072_SMTP_PASSWORD: '',
  P072_SMTP_FROM_EMAIL: '',
  P072_E2E_VITE_PORT: String(vitePort),
  VITE_API_BASE_URL: `${apiUrl}/api/v1`,
})

const targetSpec = process.env.P072_E2E_SPEC === 'phase7-live.spec.js'
  ? 'phase7-live.spec.js'
  : 'phase2-real-auth.spec.js'
const isPhase7 = targetSpec === 'phase7-live.spec.js'

export default defineConfig({
  testDir: './e2e',
  testMatch: `**/${targetSpec}`,
  testIgnore: isPhase7 ? '**/phase2-real-auth.spec.js' : '**/phase7-*.spec.js',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  globalTimeout: 600_000,
  expect: { timeout: 15_000 },
  globalSetup: './e2e/phase2-global-setup.mjs',
  outputDir: join(evidence, 'test-output'),
  reporter: isPhase7
    ? [
        ['list'],
        ['json', { outputFile: jsonReport }],
        ['html', { outputFolder: htmlReport, open: 'never' }],
      ]
    : [
        ['list'],
        ['json', { outputFile: jsonReport }],
        ['html', { outputFolder: htmlReport, open: 'never' }],
        ['./e2e/phase2-evidence-reporter.mjs', {
          runId, projectRoot: root, evidence, tempRoot, database, runMetadata,
          apiLog, viteLog, jsonReport, htmlReport,
        }],
      ],
  use: {
    baseURL: viteUrl,
    browserName: 'chromium',
    headless: true,
    viewport: { width: 1440, height: 1000 },
    acceptDownloads: isPhase7,
    screenshot: 'off',
    trace: 'off',
    video: 'off',
  },
})

export const phase2RealAuthE2E = {
  artifactsRoot, evidence, tempRoot, database, mailboxFile, bootstrapFile,
  adminEmail, analystEmail, apiUrl, viteUrl, python, apiLog, viteLog, jsonReport, htmlReport,
}
