import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const frontend = resolve(scriptDirectory, '..')
const projectRoot = resolve(frontend, '..')
const runId = `${new Date().toISOString().replace(/[-:.TZ]/g, '')}-${process.pid}-${randomBytes(4).toString('hex')}`
const artifactsRoot = join(projectRoot, 'artifacts', 'phase2-real-auth-e2e')
const evidence = join(artifactsRoot, `run-${runId}`)
const tempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${runId}`)
const database = join(tempRoot, 'auth-e2e.sqlite3')
const cli = join(frontend, 'node_modules', '@playwright', 'test', 'cli.js')

if (!existsSync(cli)) {
  throw new Error(`Local Playwright CLI is missing: ${cli}`)
}
if (existsSync(tempRoot)) {
  throw new Error(`Unique Phase 2 Temp path already exists; refusing to reuse it: ${tempRoot}`)
}
mkdirSync(artifactsRoot, { recursive: true })
mkdirSync(evidence)
writeFileSync(join(evidence, 'run-metadata.json'), `${JSON.stringify({
  runId,
  tempDirectory: tempRoot,
  database,
  startedAt: new Date().toISOString(),
}, null, 2)}\n`, { flag: 'wx' })

const targetSpec = process.env.P072_E2E_SPEC === 'phase7-live.spec.js'
  ? 'phase7-live.spec.js'
  : 'phase2-real-auth.spec.js'
const grepFilter = process.env.P072_E2E_GREP || ''
const parsedRunnerTimeout = Number.parseInt(process.env.P072_E2E_TIMEOUT_MS || '660000', 10)
const runnerTimeoutMs = Number.isFinite(parsedRunnerTimeout) && parsedRunnerTimeout > 0 ? parsedRunnerTimeout : 660_000
const childEnv = { ...process.env, P072_PHASE2_RUN_ID: runId, P072_E2E_SPEC: targetSpec }
delete childEnv.P072_E2E_RUN_ID

const playwrightArgs = [
  cli,
  'test',
  '--config=playwright.config.js',
  targetSpec,
  ...(grepFilter ? ['-g', grepFilter] : []),
]

const child = spawn(process.execPath, playwrightArgs, {
  cwd: frontend,
  env: childEnv,
  stdio: 'inherit',
  windowsHide: true,
})

const signals = ['SIGINT', 'SIGTERM']
if (process.platform === 'win32') signals.push('SIGBREAK')
const handlers = new Map()
for (const signal of signals) {
  const handler = () => {
    if (child.exitCode === null && !child.killed) child.kill(signal)
  }
  handlers.set(signal, handler)
  process.on(signal, handler)
}

function terminatePlaywrightChild() {
  if (child.exitCode !== null || child.signalCode !== null) return
  try {
    child.kill('SIGKILL')
  } catch {
    // Ignore errors if the child process already exited.
  }
}

async function run() {
  let exitCode = 1
  let timeoutId
  const closePromise = new Promise((resolveClose, rejectClose) => {
    child.once('error', (error) => {
      rejectClose(new Error(`Unable to launch Phase 2 Playwright: ${error.message}`))
    })
    child.once('close', (code, signal) => {
      resolveClose(code ?? (signal ? 1 : 0))
    })
  })

  try {
    const timeoutPromise = new Promise((_, rejectTimeout) => {
      timeoutId = setTimeout(() => {
        rejectTimeout(new Error(`Playwright E2E runner exceeded ${runnerTimeoutMs}ms timeout`))
      }, runnerTimeoutMs)
    })
    exitCode = await Promise.race([closePromise, timeoutPromise])
  } catch (error) {
    process.stderr.write(`${error.message}\n`)
    exitCode = 1
  } finally {
    clearTimeout(timeoutId)
    for (const [name, handler] of handlers) process.removeListener(name, handler)
    if (child.exitCode === null && child.signalCode === null) {
      try {
        if (!child.killed) child.kill('SIGTERM')
      } catch {
        // Ignore signal failure before force termination.
      }
      await Promise.race([
        closePromise.catch(() => 1),
        new Promise((resolveWait) => setTimeout(resolveWait, 3000)),
      ])
      if (child.exitCode === null && child.signalCode === null) {
        terminatePlaywrightChild()
        await Promise.race([
          closePromise.catch(() => 1),
          new Promise((resolveWait) => setTimeout(resolveWait, 2000)),
        ])
      }
    }
    try {
      writeFileSync(join(evidence, 'execution-summary.json'), `${JSON.stringify({
        runId,
        spec: targetSpec,
        tempDirectory: tempRoot,
        database,
        playwrightExitCode: exitCode,
        status: exitCode === 0 ? 'passed' : 'failed',
        tempDirectoryExistsAfterRun: existsSync(tempRoot),
        finishedAt: new Date().toISOString(),
      }, null, 2)}\n`, { flag: 'wx' })
    } catch (error) {
      process.stderr.write(`Unable to write Phase 2 execution summary: ${error.message}\n`)
      exitCode = 1
    }
    process.exitCode = exitCode
  }
}

void run()
