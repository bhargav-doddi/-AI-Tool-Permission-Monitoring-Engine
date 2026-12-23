import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { startApi } from './start-api.mjs'
import { startVite } from './start-vite.mjs'

export default async function phase2GlobalSetup() {
  const runId = process.env.P072_PHASE2_RUN_ID || ''
  if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
    throw new Error('Global setup received a missing or invalid P072_PHASE2_RUN_ID')
  }
  const evidence = process.env.P072_E2E_EVIDENCE_DIR
  const tempRoot = process.env.P072_E2E_TEMP_ROOT
  if (!evidence || !tempRoot) {
    throw new Error('Global setup is missing Phase 2 evidence or Temp paths')
  }
  const cleanupStatusPath = join(evidence, 'cleanup-status.json')
  let stopApi
  let stopVite
  try {
    stopApi = await startApi(process.env)
    stopVite = await startVite(process.env)
  } catch (error) {
    if (stopVite) {
      await stopVite().catch(() => {})
    }
    if (stopApi) {
      await stopApi().catch(() => {})
    }
    try {
      writeFileSync(cleanupStatusPath, `${JSON.stringify({
        runId,
        status: 'startup-failed',
        tempDirectory: tempRoot,
        tempDirectoryExists: existsSync(tempRoot),
        error: error.message,
      }, null, 2)}\n`, { flag: 'wx' })
    } catch (recordError) {
      throw new Error(`${error.message}; unable to record startup cleanup status: ${recordError.message}`)
    }
    throw error
  }
  return async function phase2GlobalTeardown() {
    try {
      if (stopVite) {
        await stopVite()
      }
      await stopApi()
      const tempDirectoryExists = existsSync(tempRoot)
      writeFileSync(cleanupStatusPath, `${JSON.stringify({
        runId,
        status: tempDirectoryExists ? 'incomplete' : 'completed',
        tempDirectory: tempRoot,
        tempDirectoryExists,
      }, null, 2)}\n`, { flag: 'wx' })
      if (tempDirectoryExists) {
        throw new Error(`Phase 2 Temp directory remains after guarded cleanup: ${tempRoot}`)
      }
    } catch (error) {
      if (!existsSync(cleanupStatusPath)) {
        writeFileSync(cleanupStatusPath, `${JSON.stringify({
          runId,
          status: 'failed',
          tempDirectory: tempRoot,
          tempDirectoryExists: existsSync(tempRoot),
          error: error.message,
        }, null, 2)}\n`, { flag: 'wx' })
      }
      throw error
    }
  }
}
