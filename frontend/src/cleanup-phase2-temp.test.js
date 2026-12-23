import { afterEach, describe, expect, it, vi } from 'vitest'
import { existsSync, lstatSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { cleanupPhase2Temp } from '../e2e/cleanup-phase2-temp.mjs'

const createdDirs = []

function makeRunEnv(suffix) {
  const runId = `20261218060000000-9999-${suffix.padEnd(8, '0').slice(0, 8)}`
  const systemTemp = realpathSync(tmpdir())
  const projectRoot = resolve(process.cwd(), '..')
  const tempRoot = join(systemTemp, `project072-phase2-auth-${runId}`)
  const results = join(tempRoot, 'results')
  const database = join(tempRoot, 'auth-e2e.sqlite3')
  const mailbox = join(tempRoot, 'recorded-mail.json')
  const bootstrap = join(tempRoot, 'first-admin-invitation.json')
  const ownershipMarker = join(tempRoot, '.phase2-run-owner')

  mkdirSync(results, { recursive: true })
  createdDirs.push(tempRoot)
  writeFileSync(database, 'sqlite-temp')
  writeFileSync(mailbox, '[]')
  writeFileSync(bootstrap, '{}')
  writeFileSync(ownershipMarker, runId)

  return {
    P072_PHASE2_RUN_ID: runId,
    P072_E2E_PROJECT_ROOT: projectRoot,
    P072_E2E_TEMP_ROOT: tempRoot,
    P072_E2E_DATABASE_PATH: database,
    P072_E2E_MAILBOX_FILE: mailbox,
    P072_E2E_BOOTSTRAP_FILE: bootstrap,
    P072_E2E_OWNERSHIP_MARKER: ownershipMarker,
    P072_RESULTS_DIR: results,
  }
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop()
    if (existsSync(dir)) {
      rmSync(dir, { recursive: true, force: true })
    }
  }
})

describe('cleanupPhase2Temp', () => {
  it('cleans up a disposable E2E directory with an empty results directory', () => {
    const env = makeRunEnv('aaaaaaaa')
    cleanupPhase2Temp(env)
    expect(existsSync(env.P072_E2E_TEMP_ROOT)).toBe(false)
  })

  it('cleans up generated evaluation artifacts inside the disposable results directory', () => {
    const env = makeRunEnv('bbbbbbbb')
    const runDir = join(env.P072_RESULTS_DIR, 'api-runs', '7eae3fca-358b-4bce-ae5a-0bde265da278')
    mkdirSync(runDir, { recursive: true })
    for (const fileName of ['evaluation.json', 'report.html', 'report.json', 'report.md']) {
      writeFileSync(join(runDir, fileName), 'synthetic-artifact')
    }

    cleanupPhase2Temp(env)
    expect(existsSync(env.P072_E2E_TEMP_ROOT)).toBe(false)
  })

  it('refuses paths outside the disposable Temp root without deleting files', () => {
    const env = makeRunEnv('cccccccc')
    const outsideDir = join(realpathSync(tmpdir()), `project072-outside-target-${Date.now()}`)
    mkdirSync(outsideDir, { recursive: true })
    createdDirs.push(outsideDir)
    writeFileSync(join(outsideDir, 'keep.txt'), 'preserve')

    expect(() => cleanupPhase2Temp({
      ...env,
      P072_RESULTS_DIR: outsideDir,
    })).toThrow(/Results cleanup target does not match/i)
    expect(existsSync(join(outsideDir, 'keep.txt'))).toBe(true)
  })

  it('refuses unexpected symlinks or junctions inside the temporary results directory', () => {
    const env = makeRunEnv('dddddddd')
    const linkCandidate = join(env.P072_RESULTS_DIR, 'linked-dir')
    mkdirSync(linkCandidate, { recursive: true })
    const externalTarget = join(realpathSync(tmpdir()), `project072-junction-target-${Date.now()}`)
    mkdirSync(externalTarget, { recursive: true })
    createdDirs.push(externalTarget)
    writeFileSync(join(externalTarget, 'important.txt'), 'do-not-delete')

    const unlinkSpy = vi.fn()
    const rmdirSpy = vi.fn()
    expect(() => cleanupPhase2Temp(env, {
      lstatSync(candidate) {
        if (resolve(candidate).toLowerCase() === resolve(linkCandidate).toLowerCase()) {
          return { isDirectory: () => false, isFile: () => false, isSymbolicLink: () => true }
        }
        return lstatSync(candidate)
      },
      unlinkSync: unlinkSpy,
      rmdirSync: rmdirSpy,
    })).toThrow(/Unexpected symbolic link/i)
    expect(unlinkSpy).not.toHaveBeenCalledWith(join(externalTarget, 'important.txt'))
    expect(rmdirSpy).not.toHaveBeenCalled()
    expect(existsSync(join(externalTarget, 'important.txt'))).toBe(true)

    const nestedDir = join(env.P072_RESULTS_DIR, 'nested-real')
    mkdirSync(nestedDir, { recursive: true })
    expect(() => cleanupPhase2Temp(env, {
      realpathSync(candidate) {
        if (resolve(candidate).toLowerCase() === resolve(nestedDir).toLowerCase()) {
          return externalTarget
        }
        return realpathSync(candidate)
      },
      unlinkSync: unlinkSpy,
      rmdirSync: rmdirSpy,
    })).toThrow(/resolves through a link/i)
    expect(existsSync(join(externalTarget, 'important.txt'))).toBe(true)
  })
})
