import { appendFileSync, closeSync, mkdirSync, openSync, readFileSync, realpathSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { createServer, connect } from 'node:net'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const startupTimeoutMs = 60_000
const shutdownTimeoutMs = 5_000

function delay(milliseconds) {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, milliseconds))
}

function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}

function assertPortAvailable(port, host) {
  return new Promise((resolveCheck, rejectCheck) => {
    const probe = createServer()
    probe.once('error', rejectCheck)
    probe.listen(Number(port), host, () => {
      probe.close((error) => error ? rejectCheck(error) : resolveCheck())
    })
  })
}

function probeTcpPort(port, host, timeoutMs = 400) {
  return new Promise((resolveProbe) => {
    const socket = connect(Number(port), host)
    const timer = setTimeout(() => {
      socket.destroy()
      resolveProbe(false)
    }, timeoutMs)
    socket.once('connect', () => {
      clearTimeout(timer)
      socket.destroy()
      resolveProbe(true)
    })
    socket.once('error', () => {
      clearTimeout(timer)
      socket.destroy()
      resolveProbe(false)
    })
  })
}

export async function startVite(env = process.env) {
  const projectRoot = env.P072_E2E_PROJECT_ROOT
  const evidence = env.P072_E2E_EVIDENCE_DIR
  const log = env.P072_E2E_VITE_LOG
  const tempRoot = env.P072_E2E_TEMP_ROOT
  const database = env.P072_E2E_DATABASE_PATH
  const runMetadata = env.P072_E2E_RUN_METADATA
  const runId = env.P072_PHASE2_RUN_ID || ''
  if (!projectRoot || !evidence || !log || !tempRoot || !database || !runMetadata) {
    throw new Error('Phase 2 Vite startup is missing its project, evidence, Temp, database, or log path')
  }
  if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
    throw new Error('Phase 2 Vite startup received a missing or invalid P072_PHASE2_RUN_ID')
  }
  if (![projectRoot, evidence, log, tempRoot, database, runMetadata].every(isAbsolute)) {
    throw new Error('Phase 2 Vite startup requires absolute project and evidence paths')
  }
  const expectedEvidence = join(resolve(projectRoot), 'artifacts', 'phase2-real-auth-e2e', `run-${runId}`)
  if (!samePath(evidence, expectedEvidence)) {
    throw new Error(`Vite evidence path does not match P072_PHASE2_RUN_ID: ${evidence}`)
  }
  const expectedTempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${runId}`)
  const expectedDatabase = join(expectedTempRoot, 'auth-e2e.sqlite3')
  const expectedRunMetadata = join(expectedEvidence, 'run-metadata.json')
  if (!samePath(tempRoot, expectedTempRoot) || !samePath(database, expectedDatabase)
      || !samePath(runMetadata, expectedRunMetadata)) {
    throw new Error(`Vite paths do not match P072_PHASE2_RUN_ID ${runId}`)
  }
  let metadata
  try {
    metadata = JSON.parse(readFileSync(runMetadata, 'utf8'))
  } catch (error) {
    throw new Error(`Unable to read Phase 2 run metadata before Vite startup: ${error.message}`)
  }
  if (metadata.runId !== runId || !samePath(metadata.tempDirectory, tempRoot)
      || !samePath(metadata.database, database)) {
    throw new Error(`Vite startup metadata does not match P072_PHASE2_RUN_ID ${runId}`)
  }
  const frontend = join(projectRoot, 'frontend')
  const vite = join(frontend, 'node_modules', 'vite', 'bin', 'vite.js')
  const expectedLog = join(resolve(evidence), 'vite-server.log')
  if (!samePath(log, expectedLog)) {
    throw new Error(`Vite log path is outside the Phase 2 evidence directory: ${log}`)
  }

  const vitePort = Number.parseInt(env.P072_E2E_VITE_PORT || '5173', 10)
  await assertPortAvailable(vitePort, '127.0.0.1')

  mkdirSync(dirname(log), { recursive: true })
  closeSync(openSync(log, 'wx'))

  const viteEnv = {
    ...env,
    P072_E2E_ADMIN_PASSWORD: '',
    P072_E2E_ANALYST_PASSWORD: '',
    P072_E2E_VITE_PORT: String(vitePort),
  }

  const child = spawn(process.execPath, [vite, '--host', '127.0.0.1', '--port', String(vitePort), '--strictPort'], {
    cwd: frontend,
    env: viteEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })

  let spawned = false
  let closed = false
  let closeInfo
  let logError
  let viteOutput = ''
  let shutdownPromise
  let resolveClosed
  let resolveSpawned
  let rejectSpawned

  const closePromise = new Promise((resolveClose) => { resolveClosed = resolveClose })
  const spawnPromise = new Promise((resolveSpawn, rejectSpawn) => {
    resolveSpawned = resolveSpawn
    rejectSpawned = rejectSpawn
  })

  function writeLog(value) {
    const text = Buffer.isBuffer(value) ? value.toString('utf8') : String(value)
    viteOutput = `${viteOutput}${text}`.slice(-16_384)
    try {
      appendFileSync(log, text)
    } catch (error) {
      logError = error
      process.stderr.write(`Unable to write Vite log ${log}: ${error.message}\n`)
    }
  }

  child.once('spawn', () => {
    spawned = true
    resolveSpawned()
  })
  child.on('error', (error) => {
    writeLog(`${error.name}: ${error.message}\n`)
    if (!spawned) rejectSpawned(error)
  })
  child.stdout.on('data', writeLog)
  child.stderr.on('data', writeLog)
  child.once('close', (code, signal) => {
    closed = true
    closeInfo = { code, signal, exitCode: child.exitCode, signalCode: child.signalCode }
    resolveClosed(closeInfo)
  })

  async function stopVite() {
    if (shutdownPromise) return shutdownPromise
    shutdownPromise = (async () => {
      if (!spawned || closed) {
        child.stdout?.destroy()
        child.stderr?.destroy()
        return
      }
      try {
        if (!child.killed) child.kill('SIGTERM')
      } catch {
        // Ignore signal failure before force termination.
      }
      const graceful = await Promise.race([
        closePromise.then(() => true),
        delay(shutdownTimeoutMs).then(() => false),
      ])
      if (!graceful && !closed) {
        try {
          child.kill('SIGKILL')
        } catch {
          // Ignore force termination error.
        }
        await Promise.race([
          closePromise,
          delay(2_000),
        ])
      }
      child.stdout?.destroy()
      child.stderr?.destroy()
      child.unref?.()
    })()
    return shutdownPromise
  }

  try {
    await spawnPromise
    const deadline = Date.now() + startupTimeoutMs
    let ready = false
    while (Date.now() < deadline) {
      if (closed) {
        throw new Error(`Vite exited before becoming ready (${closeInfo.code ?? closeInfo.signal}): ${viteOutput.trim()}`)
      }
      if (logError) throw new Error(`Vite log write failed: ${logError.message}`)
      if (await probeTcpPort(vitePort, '127.0.0.1')) {
        ready = true
        break
      }
      await delay(150)
    }
    if (!ready) {
      throw new Error(`Vite did not become ready on http://127.0.0.1:${vitePort} within ${startupTimeoutMs}ms`)
    }
  } catch (error) {
    await stopVite()
    throw error
  }

  return stopVite
}

const isDirectEntry = process.argv[1] && samePath(fileURLToPath(import.meta.url), process.argv[1])
if (isDirectEntry) {
  startVite(process.env).then((stopVite) => {
    const shutdown = () => {
      void stopVite().finally(() => { process.exitCode = 0 })
    }
    process.once('SIGINT', shutdown)
    process.once('SIGTERM', shutdown)
  }).catch((error) => {
    process.stderr.write(`${error.message}\n`)
    process.exitCode = 1
  })
}
