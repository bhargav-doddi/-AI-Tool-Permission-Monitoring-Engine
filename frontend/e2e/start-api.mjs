import {
  appendFileSync, closeSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
} from 'node:fs'
import { spawn } from 'node:child_process'
import { createServer } from 'node:net'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { cleanupPhase2Temp } from './cleanup-phase2-temp.mjs'

const startupTimeoutMs = 90_000
const shutdownTimeoutMs = 15_000
const bootstrapReadyMessage = 'PHASE2_E2E_BOOTSTRAP_READY'

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds))
}

function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}

function assertAdminInvitationFile(path) {
  let stat
  try {
    stat = lstatSync(path)
  } catch (error) {
    if (error.code === 'ENOENT') return false
    throw new Error(`Unable to inspect Admin invitation file ${path}: ${error.message}`)
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(`Admin invitation path is not a regular file: ${path}`)
  }

  let invitationData
  try {
    invitationData = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    throw new Error(`Unable to read valid Admin invitation JSON from ${path}: ${error.message}`)
  }
  const invitation = invitationData?.invitation
  if (typeof invitation !== 'string' || invitation.length < 32 || invitation.length > 256) {
    throw new Error(`Admin invitation file contains invalid data: ${path}`)
  }
  return true
}

function assertPortAvailable(port, host) {
  return new Promise((resolve, reject) => {
    const probe = createServer()
    probe.once('error', reject)
    probe.listen(Number(port), host, () => {
      probe.close((error) => error ? reject(error) : resolve())
    })
  })
}

function waitForClose(closePromise, path) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`API process did not exit; cleanup withheld for ${path}`)),
      shutdownTimeoutMs)
  })
  return Promise.race([closePromise, timeout]).finally(() => clearTimeout(timer))
}

async function waitForConfirmedClose(closePromise, child, path) {
  try {
    return await waitForClose(closePromise, path)
  } catch (error) {
    if (child.exitCode !== null || child.signalCode !== null) {
      return closePromise
    }
    process.stderr.write(`Graceful API shutdown timed out (${error.message}); requesting forced termination: ${path}\n`)
    try {
      child.kill('SIGKILL')
    } catch (forceError) {
      process.stderr.write(`Unable to force-stop API process (${forceError.message}): ${path}\n`)
    }
    return waitForClose(closePromise, path)
  }
}

export async function startApi(env = process.env) {
  const projectRoot = env.P072_E2E_PROJECT_ROOT
  const python = env.P072_E2E_PYTHON
  const log = env.P072_E2E_API_LOG
  const apiUrl = env.P072_E2E_API_URL
  const tempRoot = env.P072_E2E_TEMP_ROOT
  const bootstrapFile = env.P072_E2E_BOOTSTRAP_FILE
  const evidence = env.P072_E2E_EVIDENCE_DIR
  const database = env.P072_E2E_DATABASE_PATH
  const runMetadata = env.P072_E2E_RUN_METADATA
  const runId = env.P072_PHASE2_RUN_ID || ''
  if (!projectRoot || !python || !log || !apiUrl || !tempRoot || !bootstrapFile || !evidence || !database
      || !runMetadata || !/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
    throw new Error('Phase 2 API startup is missing required paths, executable, or URL')
  }
  if (![projectRoot, log, tempRoot, bootstrapFile, evidence, database, runMetadata].every(isAbsolute)) {
    throw new Error('Phase 2 API startup requires absolute project, Temp, bootstrap, and evidence paths')
  }
  const expectedTempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${runId}`)
  const expectedEvidence = join(resolve(projectRoot), 'artifacts', 'phase2-real-auth-e2e', `run-${runId}`)
  const expectedDatabase = join(expectedTempRoot, 'auth-e2e.sqlite3')
  const expectedRunMetadata = join(expectedEvidence, 'run-metadata.json')
  const expectedBootstrapFile = join(resolve(tempRoot), 'first-admin-invitation.json')
  const expectedLog = join(resolve(evidence), 'api-server.log')
  if (!samePath(tempRoot, expectedTempRoot) || !samePath(evidence, expectedEvidence)
      || !samePath(database, expectedDatabase) || !samePath(runMetadata, expectedRunMetadata)) {
    throw new Error(`API paths do not match P072_PHASE2_RUN_ID ${runId}`)
  }
  if (!samePath(bootstrapFile, expectedBootstrapFile)) {
    throw new Error(`Admin invitation path does not match the run Temp directory: ${bootstrapFile}`)
  }
  if (!samePath(log, expectedLog)) {
    throw new Error(`API log path is outside the Phase 2 evidence directory: ${log}`)
  }
  let metadata
  try {
    metadata = JSON.parse(readFileSync(runMetadata, 'utf8'))
  } catch (error) {
    throw new Error(`Unable to read Phase 2 run metadata before API startup: ${error.message}`)
  }
  if (metadata.runId !== runId || !samePath(metadata.tempDirectory, tempRoot)
      || !samePath(metadata.database, database)) {
    throw new Error(`API startup metadata does not match P072_PHASE2_RUN_ID ${runId}`)
  }

  const healthUrl = new URL(`${apiUrl}/api/v1/health`)
  if (healthUrl.protocol !== 'http:' || healthUrl.hostname !== '127.0.0.1'
      || healthUrl.port !== '8018' || healthUrl.username || healthUrl.password
      || healthUrl.pathname !== '/api/v1/health') {
    throw new Error(`Phase 2 API health check must use loopback: ${healthUrl.href}`)
  }
  await assertPortAvailable(healthUrl.port, healthUrl.hostname)

  const cwd = join(projectRoot, 'backend')
  mkdirSync(dirname(log), { recursive: true })
  closeSync(openSync(log, 'wx'))
  const childEnv = {
    ...env,
    P072_E2E_BOOTSTRAP_FILE: bootstrapFile,
    P072_E2E_ADMIN_PASSWORD: '',
    P072_E2E_ANALYST_PASSWORD: '',
  }
  const child = spawn(python, [join(cwd, 'scripts', 'phase2_real_auth_e2e_server.py')],
    { cwd, env: childEnv, windowsHide: true })

  let spawned = false
  let closed = false
  let closeInfo
  let stopRequested = false
  let logError
  let serverBound = false
  let bootstrapReady = false
  let readinessBuffer = ''
  let startupOutput = ''
  let shutdownPromise
  let resolveClosed
  let resolveSpawned
  let rejectSpawned
  let interruptedSignal

  const closePromise = new Promise((resolve) => { resolveClosed = resolve })
  const spawnPromise = new Promise((resolve, reject) => {
    resolveSpawned = resolve
    rejectSpawned = reject
  })

  function writeLog(value) {
    const text = Buffer.isBuffer(value) ? value.toString('utf8') : String(value)
    startupOutput = `${startupOutput}${text}`.slice(-16_384)
    try {
      appendFileSync(log, text)
    } catch (error) {
      logError = error
      process.stderr.write(`Unable to write API log ${log}: ${error.message}\n`)
    }
  }

  function observeServerReadiness(value) {
    readinessBuffer = `${readinessBuffer}${value.toString('utf8')}`.slice(-16_384)
    serverBound = readinessBuffer.includes(`Uvicorn running on ${apiUrl} `)
    bootstrapReady = readinessBuffer.includes(bootstrapReadyMessage)
  }

  function startupDiagnostic(message) {
    const output = startupOutput.trim()
    return output ? `${message}\nAPI startup output:\n${output}` : message
  }

  child.once('spawn', () => {
    spawned = true
    resolveSpawned()
  })
  child.on('error', (error) => {
    writeLog(`${error.name}: ${error.message}\n`)
    if (!spawned) rejectSpawned(error)
  })
  child.stdout.on('data', (data) => {
    writeLog(data)
    observeServerReadiness(data)
  })
  child.stderr.on('data', (data) => {
    writeLog(data)
    observeServerReadiness(data)
  })
  child.once('close', (code, signal) => {
    closed = true
    closeInfo = { code, signal, exitCode: child.exitCode, signalCode: child.signalCode }
    resolveClosed(closeInfo)
  })

  async function stopAndCleanup() {
    if (shutdownPromise) return shutdownPromise
    shutdownPromise = (async () => {
      if (!spawned) {
        throw new Error(`API process never spawned; refusing cleanup of unowned path: ${tempRoot}`)
      }

      const exitedBeforeStop = closed && !stopRequested
      if (!closed) {
        stopRequested = true
        if (!child.killed) {
          try {
            if (!child.kill('SIGTERM') && !closed) {
              process.stderr.write(`Unable to signal API process; waiting for confirmed exit: ${tempRoot}\n`)
            }
          } catch (error) {
            process.stderr.write(`API signal error (${error.message}); waiting for confirmed exit: ${tempRoot}\n`)
          }
        }
        await waitForConfirmedClose(closePromise, child, tempRoot)
      }
      if (!closed || (closeInfo.exitCode === null && closeInfo.signalCode === null)) {
        throw new Error(`API process exit was not confirmed; cleanup withheld for ${tempRoot}`)
      }

      cleanupPhase2Temp(env)
      if (logError) throw new Error(`API log write failed: ${logError.message}`)
      if (exitedBeforeStop) {
        throw new Error(`API exited unexpectedly (${closeInfo.code ?? closeInfo.signal}); temporary data cleaned`)
      }
    })()
    return shutdownPromise
  }

  const signalHandler = (signal) => {
    if (!spawned && !closed) {
      interruptedSignal = signal
      return
    }
    void stopAndCleanup().catch((error) => {
      process.stderr.write(`API shutdown after ${signal} failed: ${error.message}\n`)
      process.exitCode = 1
    })
  }
  const signalHandlers = new Map([
    ['SIGINT', () => signalHandler('SIGINT')],
    ['SIGTERM', () => signalHandler('SIGTERM')],
  ])
  if (process.platform === 'win32') {
    signalHandlers.set('SIGBREAK', () => signalHandler('SIGBREAK'))
  }
  for (const [signal, handler] of signalHandlers) process.on(signal, handler)

  try {
    await spawnPromise
    if (interruptedSignal) {
      throw new Error(`API startup interrupted by ${interruptedSignal}`)
    }
    const deadline = Date.now() + startupTimeoutMs
    let lastHealthError
    let healthy = false
    while (Date.now() < deadline) {
      if (closed) {
        throw new Error(startupDiagnostic(
          `API exited before becoming ready (${closeInfo.code ?? closeInfo.signal})`))
      }
      if (logError) throw new Error(`API log write failed: ${logError.message}`)
      if (!serverBound || !bootstrapReady) {
        await delay(100)
        continue
      }
      if (!assertAdminInvitationFile(bootstrapFile)) {
        throw new Error(`API reported bootstrap readiness but the invitation file is missing: ${bootstrapFile}`)
      }
      try {
        const response = await fetch(healthUrl, { signal: AbortSignal.timeout(1_000) })
        if (response.ok) {
          healthy = true
          break
        }
        lastHealthError = new Error(`API health check returned ${response.status}`)
      } catch (error) {
        lastHealthError = error
      }
      await delay(250)
    }
    if (!healthy) {
      const missingReadiness = !bootstrapReady
        ? `; API did not report ${bootstrapReadyMessage}`
        : ''
      throw new Error(startupDiagnostic(
        `API did not become ready at ${healthUrl.href}: ${lastHealthError?.message || 'timeout'}${missingReadiness}`))
    }
  } catch (error) {
    try {
      await stopAndCleanup()
    } catch (stopError) {
      throw new Error(`${error.message}; ${stopError.message}`)
    } finally {
      for (const [signal, handler] of signalHandlers) process.removeListener(signal, handler)
    }
    throw error
  }

  return async () => {
    try {
      await stopAndCleanup()
    } finally {
      for (const [signal, handler] of signalHandlers) process.removeListener(signal, handler)
    }
  }
}
