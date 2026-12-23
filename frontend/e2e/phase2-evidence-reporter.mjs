import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'

function samePath(left, right) {
  const resolvedLeft = resolve(left)
  const resolvedRight = resolve(right)
  return process.platform === 'win32'
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight
}

function isRegularFile(path) {
  try {
    const stat = lstatSync(path)
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error(`Expected a regular evidence file: ${path}`)
    }
    return true
  } catch (error) {
    if (error.code === 'ENOENT') return false
    throw error
  }
}

export default class Phase2EvidenceReporter {
  constructor({
    runId, projectRoot, evidence, tempRoot, database, runMetadata, apiLog, viteLog, jsonReport, htmlReport,
  }) {
    this.runId = runId
    this.projectRoot = projectRoot
    this.evidence = evidence
    this.tempRoot = tempRoot
    this.database = database
    this.runMetadata = runMetadata
    this.apiLog = apiLog
    this.viteLog = viteLog
    this.jsonReport = jsonReport
    this.htmlReport = htmlReport
    this.workflowFile = join(evidence, 'workflow-assertions.json')
    this.browserEnvironment = join(evidence, 'browser-environment.json')
    this.cleanupStatus = join(evidence, 'cleanup-status.json')
    this.requiredFiles = [
      runMetadata,
      apiLog,
      viteLog,
      jsonReport,
      join(htmlReport, 'index.html'),
      this.workflowFile,
      this.cleanupStatus,
    ]
  }

  onEnd(result) {
    const expectedEvidence = join(resolve(this.projectRoot), 'artifacts', 'phase2-real-auth-e2e', `run-${this.runId}`)
    const expectedTempRoot = join(realpathSync(tmpdir()), `project072-phase2-auth-${this.runId}`)
    if (!/^\d{17}-\d+-[a-f0-9]{8}$/.test(this.runId)
        || !samePath(this.evidence, expectedEvidence)
        || !samePath(this.tempRoot, expectedTempRoot)
        || !samePath(this.database, join(expectedTempRoot, 'auth-e2e.sqlite3'))
        || !samePath(this.runMetadata, join(expectedEvidence, 'run-metadata.json'))
        || !samePath(this.apiLog, join(expectedEvidence, 'api-server.log'))
        || !samePath(this.viteLog, join(expectedEvidence, 'vite-server.log'))
        || !samePath(this.jsonReport, join(expectedEvidence, 'playwright-results.json'))
        || !samePath(this.htmlReport, join(expectedEvidence, 'html-report'))) {
      throw new Error(`Phase 2 report paths do not match run ID ${this.runId}`)
    }
    let metadata
    try {
      metadata = JSON.parse(readFileSync(this.runMetadata, 'utf8'))
    } catch (error) {
      throw new Error(`Unable to read Phase 2 run metadata ${this.runMetadata}: ${error.message}`)
    }
    if (metadata.runId !== this.runId
        || !samePath(metadata.tempDirectory, this.tempRoot)
        || !samePath(metadata.database, this.database)) {
      throw new Error(`Phase 2 run metadata does not match run ID ${this.runId}`)
    }
    const missing = this.requiredFiles.filter((path) => !isRegularFile(path))
    if (missing.length) {
      throw new Error(`Phase 2 evidence collection is incomplete: ${missing.join(', ')}`)
    }
    if (result.status === 'passed') {
      let cleanup
      try {
        cleanup = JSON.parse(readFileSync(this.cleanupStatus, 'utf8'))
      } catch (error) {
        throw new Error(`Unable to read cleanup evidence ${this.cleanupStatus}: ${error.message}`)
      }
      if (cleanup.runId !== this.runId || cleanup.status !== 'completed'
          || cleanup.tempDirectoryExists !== false
          || !samePath(cleanup.tempDirectory, this.tempRoot)) {
        throw new Error(`Successful Phase 2 run has incomplete cleanup evidence: ${this.cleanupStatus}`)
      }
      if (!isRegularFile(this.browserEnvironment)) {
        throw new Error(`Successful Phase 2 run is missing environment evidence: ${this.browserEnvironment}`)
      }
      for (const screenshot of [
        '01-real-user-login.png',
        '02-pending-admin-approval.png',
        '03-admin-pending-accounts.png',
        '04-approved-user-dashboard.png',
      ]) {
        const path = join(this.evidence, screenshot)
        if (!isRegularFile(path)) {
          throw new Error(`Successful Phase 2 run is missing screenshot evidence: ${path}`)
        }
      }
      let workflowEvidence
      try {
        workflowEvidence = JSON.parse(readFileSync(this.workflowFile, 'utf8'))
      } catch (error) {
        throw new Error(`Unable to read workflow assertions ${this.workflowFile}: ${error.message}`)
      }
      if (workflowEvidence.runId !== this.runId
          || workflowEvidence.workflows.some((workflow) => workflow.status !== 'passed')) {
        throw new Error(`Successful Phase 2 report has incomplete workflow assertions: ${this.workflowFile}`)
      }
    }
  }
}
