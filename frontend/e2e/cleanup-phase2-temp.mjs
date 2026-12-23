import { lstatSync, readFileSync, realpathSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'

function fail(message, path) {
  throw new Error(`${message}: ${path}`)
}

function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}

function containsPath(parent, candidate) {
  const pathFromParent = relative(parent, candidate)
  return pathFromParent === ''
    || (pathFromParent !== '..'
      && !pathFromParent.startsWith(`..${sep}`)
      && !isAbsolute(pathFromParent))
}

function requiredPath(env, name) {
  const value = env[name]
  if (!value || !isAbsolute(value)) fail(`Missing or non-absolute ${name}`, value || '<unset>')
  return resolve(value)
}

function statIfPresent(path, lstatFn = lstatSync) {
  try {
    return lstatFn(path)
  } catch (error) {
    if (error.code === 'ENOENT') return undefined
    fail(`Unable to inspect temporary resource (${error.message})`, path)
  }
}

function removeSafeDirectoryTree(dirPath, expectedParentRoot, fsOps) {
  if (!containsPath(expectedParentRoot, dirPath) || samePath(expectedParentRoot, dirPath)) {
    fail('Temporary subdirectory escapes expected disposable root; refusing cleanup', dirPath)
  }
  const dirStat = statIfPresent(dirPath, fsOps.lstatSync)
  if (!dirStat) return
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    fail('Temporary results path is not a real directory; refusing cleanup', dirPath)
  }
  if (!samePath(fsOps.realpathSync(dirPath), dirPath)) {
    fail('Temporary results directory resolves through a link; refusing cleanup', dirPath)
  }
  for (const entry of fsOps.readdirSync(dirPath)) {
    const childPath = join(dirPath, entry)
    if (!containsPath(dirPath, childPath)) {
      fail('Temporary entry escapes results directory; refusing cleanup', childPath)
    }
    const childStat = statIfPresent(childPath, fsOps.lstatSync)
    if (!childStat) continue
    if (childStat.isSymbolicLink()) {
      fail('Unexpected symbolic link in temporary results directory; refusing cleanup', childPath)
    }
    if (childStat.isDirectory()) {
      removeSafeDirectoryTree(childPath, dirPath, fsOps)
    } else if (childStat.isFile()) {
      try {
        fsOps.unlinkSync(childPath)
      } catch (error) {
        fail(`Unable to remove temporary artifact (${error.message})`, childPath)
      }
    } else {
      fail('Unexpected entry type in temporary results directory; refusing cleanup', childPath)
    }
  }
  try {
    fsOps.rmdirSync(dirPath)
  } catch (error) {
    fail(`Unable to remove temporary results directory (${error.message})`, dirPath)
  }
}

export function cleanupPhase2Temp(env, overrides = {}) {
  const fsOps = {
    lstatSync,
    readFileSync,
    realpathSync,
    readdirSync,
    rmdirSync,
    unlinkSync,
    ...overrides,
  }
  const runId = env.P072_PHASE2_RUN_ID || ''
  if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(runId)) {
    fail('Invalid Phase 2 run identifier; refusing cleanup', env.P072_E2E_TEMP_ROOT || '<unset>')
  }

  const projectRoot = requiredPath(env, 'P072_E2E_PROJECT_ROOT')
  const tempRoot = requiredPath(env, 'P072_E2E_TEMP_ROOT')
  const database = requiredPath(env, 'P072_E2E_DATABASE_PATH')
  const mailbox = requiredPath(env, 'P072_E2E_MAILBOX_FILE')
  const bootstrap = requiredPath(env, 'P072_E2E_BOOTSTRAP_FILE')
  const ownershipMarker = requiredPath(env, 'P072_E2E_OWNERSHIP_MARKER')
  const results = requiredPath(env, 'P072_RESULTS_DIR')
  const systemTemp = realpathSync(tmpdir())
  const expectedRoot = join(systemTemp, `project072-phase2-auth-${runId}`)
  const expectedDatabase = join(expectedRoot, 'auth-e2e.sqlite3')
  const expectedMailbox = join(expectedRoot, 'recorded-mail.json')
  const expectedBootstrap = join(expectedRoot, 'first-admin-invitation.json')
  const expectedOwnershipMarker = join(expectedRoot, '.phase2-run-owner')
  const expectedResults = join(expectedRoot, 'results')
  const protectedDatabase = join(projectRoot, 'backend', 'data', 'project072.db')

  if (!samePath(tempRoot, expectedRoot)
      || !samePath(dirname(tempRoot), systemTemp)
      || basename(tempRoot) !== `project072-phase2-auth-${runId}`) {
    fail('Temporary directory does not match this Phase 2 run under OS Temp; refusing cleanup', tempRoot)
  }
  if (containsPath(projectRoot, tempRoot) || containsPath(tempRoot, projectRoot)) {
    fail('Temporary directory overlaps the project directory; refusing cleanup', tempRoot)
  }
  if (!samePath(database, expectedDatabase)) {
    fail('Database cleanup target does not match this Phase 2 run; refusing cleanup', database)
  }
  if (!samePath(mailbox, expectedMailbox)) {
    fail('Mailbox cleanup target does not match this Phase 2 run; refusing cleanup', mailbox)
  }
  if (!samePath(bootstrap, expectedBootstrap)) {
    fail('Bootstrap cleanup target does not match this Phase 2 run; refusing cleanup', bootstrap)
  }
  if (!samePath(ownershipMarker, expectedOwnershipMarker)) {
    fail('Ownership marker does not match this Phase 2 run; refusing cleanup', ownershipMarker)
  }
  if (!samePath(results, expectedResults)) {
    fail('Results cleanup target does not match this Phase 2 run; refusing cleanup', results)
  }
  if (samePath(database, protectedDatabase)) {
    fail('Cleanup target resolves to the preserved project database; refusing cleanup', database)
  }

  const rootStat = statIfPresent(tempRoot, fsOps.lstatSync)
  if (!rootStat) return
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    fail('Temporary path is not a real directory; refusing cleanup', tempRoot)
  }
  if (!samePath(fsOps.realpathSync(tempRoot), tempRoot)) {
    fail('Temporary directory resolves through a link; refusing cleanup', tempRoot)
  }

  const sidecars = [`${database}-wal`, `${database}-shm`, `${database}-journal`]
  const pendingMailbox = join(tempRoot, 'recorded-mail.pending')
  const files = [database, ...sidecars, mailbox, pendingMailbox, bootstrap, ownershipMarker]
  const allowedNames = new Set([
    ...files.map((path) => basename(path)),
    basename(results),
  ])
  for (const entry of fsOps.readdirSync(tempRoot)) {
    if (!allowedNames.has(entry)) {
      fail('Unexpected entry in the Phase 2 temporary directory; refusing cleanup', join(tempRoot, entry))
    }
  }

  for (const path of files) {
    const stat = statIfPresent(path, fsOps.lstatSync)
    if (stat && (!stat.isFile() || stat.isSymbolicLink())) {
      fail('Temporary file is not a regular file; refusing cleanup', path)
    }
  }

  const markerStat = statIfPresent(ownershipMarker, fsOps.lstatSync)
  if (!markerStat) {
    fail('Run ownership marker is missing; refusing cleanup', ownershipMarker)
  }
  let markerContents
  try {
    markerContents = fsOps.readFileSync(ownershipMarker, 'utf8').trim()
  } catch (error) {
    fail(`Unable to verify run ownership marker (${error.message})`, ownershipMarker)
  }
  if (markerContents !== runId) {
    fail('Run ownership marker does not match; refusing cleanup', ownershipMarker)
  }

  const resultsStat = statIfPresent(results, fsOps.lstatSync)
  if (resultsStat) {
    if (!resultsStat.isDirectory() || resultsStat.isSymbolicLink()) {
      fail('Temporary results path is not a real directory; refusing cleanup', results)
    }
    if (!samePath(fsOps.realpathSync(results), results)) {
      fail('Temporary results directory resolves through a link; refusing cleanup', results)
    }
  }

  for (const path of files) {
    if (statIfPresent(path, fsOps.lstatSync)) {
      try {
        fsOps.unlinkSync(path)
      } catch (error) {
        fail(`Unable to remove temporary file (${error.message})`, path)
      }
    }
  }

  if (resultsStat) {
    removeSafeDirectoryTree(results, tempRoot, fsOps)
  }
  try {
    fsOps.rmdirSync(tempRoot)
  } catch (error) {
    fail(`Unable to remove empty Phase 2 temporary directory (${error.message})`, tempRoot)
  }
}
