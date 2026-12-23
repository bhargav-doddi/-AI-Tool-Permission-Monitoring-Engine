const API_BASE = (import.meta.env.VITE_API_BASE_URL || '/api/v1').replace(/\/$/, '')

let csrfToken = ''
let refreshPromise = null
let unauthorizedHandler = null

const NO_REFRESH_PATHS = new Set([
  '/auth/login',
  '/auth/register',
  '/auth/verify-email',
  '/auth/refresh',
  '/auth/csrf',
  '/auth/logout',
  '/auth/forgot-password',
  '/auth/reset-password',
  '/auth/admin/mfa/setup',
  '/auth/admin/mfa/confirm',
  '/health',
])

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = typeof handler === 'function' ? handler : null
}

export function clearClientCsrf() {
  csrfToken = ''
}

function cookie(name) {
  return document.cookie.split('; ').find((item) => item.startsWith(`${name}=`))?.slice(name.length + 1) || ''
}

async function parseError(response, fallback) {
  let message = fallback
  try {
    const body = await response.json()
    if (typeof body.detail === 'string') message = body.detail
    else if (typeof body.detail?.message === 'string') message = body.detail.message
  } catch { /* keep the safe status message */ }
  return new ApiError(message, response.status)
}

async function executeFetch(path, options = {}, { accept = 'application/json' } = {}) {
  const headers = new Headers(options.headers || {})
  if (!headers.has('Accept')) headers.set('Accept', accept)
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const method = (options.method || 'GET').toUpperCase()
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = csrfToken || decodeURIComponent(cookie('p072_csrf'))
    if (csrf) headers.set('X-CSRF-Token', csrf)
  }
  const fetchOptions = { ...options, method, headers, credentials: 'include' }
  delete fetchOptions.skipRefresh
  return fetch(`${API_BASE}${path}`, fetchOptions)
}

async function refreshSessionSingleFlight() {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        if (!csrfToken && !decodeURIComponent(cookie('p072_csrf'))) {
          const csrfResponse = await executeFetch('/auth/csrf', { method: 'GET' })
          if (!csrfResponse.ok) throw await parseError(csrfResponse, `Request failed (${csrfResponse.status})`)
          const csrfBody = await csrfResponse.json()
          csrfToken = csrfBody?.csrf_token || ''
        }
        const refreshResponse = await executeFetch('/auth/refresh', { method: 'POST', body: JSON.stringify({}) })
        if (!refreshResponse.ok) throw await parseError(refreshResponse, `Request failed (${refreshResponse.status})`)
        const refreshBody = await refreshResponse.json()
        csrfToken = refreshBody?.csrf_token || ''
        return refreshBody
      } catch (error) {
        csrfToken = ''
        unauthorizedHandler?.()
        throw error
      } finally {
        refreshPromise = null
      }
    })()
  }
  return refreshPromise
}

async function request(path, options = {}, { accept = 'application/json', responseType = 'auto' } = {}) {
  const basePath = path.split('?')[0]
  const skipRefresh = Boolean(options.skipRefresh) || NO_REFRESH_PATHS.has(basePath)
  let response = await executeFetch(path, options, { accept })
  if (response.status === 401 && !skipRefresh) {
    await refreshSessionSingleFlight()
    response = await executeFetch(path, options, { accept })
  }
  if (!response.ok) {
    throw await parseError(
      response,
      responseType === 'blob' ? `Download failed (${response.status})` : `Request failed (${response.status})`,
    )
  }
  if (response.status === 204) return null
  if (responseType === 'blob') return response.blob()
  const type = response.headers.get('content-type') || ''
  return type.includes('application/json') ? response.json() : response.blob()
}

const json = (method, body) => ({ method, body: JSON.stringify(body) })

function buildApprovalsQuery(status = 'pending', extra = {}) {
  const query = new URLSearchParams({ status })
  if (extra.limit != null) query.set('limit', String(extra.limit))
  if (extra.offset != null) query.set('offset', String(extra.offset))
  return query.toString()
}

export const api = {
  health: () => request('/health', { skipRefresh: true }),
  whoAmI: async () => {
    const result = await request('/auth/me')
    if (result.csrf_token) csrfToken = result.csrf_token
    return result
  },
  csrf: async () => {
    const result = await request('/auth/csrf', { skipRefresh: true })
    csrfToken = result.csrf_token || ''
    return result
  },
  register: (data) => request('/auth/register', json('POST', data)),
  login: async (data) => {
    const result = await request('/auth/login', json('POST', data))
    csrfToken = result.csrf_token || ''
    return result
  },
  refreshSession: async () => refreshSessionSingleFlight(),
  logout: async () => {
    const result = await request('/auth/logout', json('POST', {}))
    csrfToken = ''
    return result
  },
  verifyEmail: (token) => request('/auth/verify-email', json('POST', { token })),
  adminMfaSetup: (enrollment_token) => request('/auth/admin/mfa/setup', json('POST', { enrollment_token })),
  adminMfaConfirm: (enrollment_token, totp_code) => request('/auth/admin/mfa/confirm', json('POST', { enrollment_token, totp_code })),
  recoveryCodeStatus: () => request('/auth/mfa/recovery-codes'),
  generateRecoveryCodes: (password, totp_code) => request('/auth/mfa/recovery-codes', json('POST', { password, totp_code })),
  forgotPassword: (email) => request('/auth/forgot-password', json('POST', { email })),
  resetPassword: (token, password) => request('/auth/reset-password', json('POST', { token, password })),
  pendingUsers: () => request('/admin/users/pending'),
  adminUsers: (params = '') => request(`/admin/users${params}`),
  adminUserDetail: (id) => request(`/admin/users/${encodeURIComponent(id)}`),
  approveUser: (id, reason = '') => request(`/admin/users/${encodeURIComponent(id)}/approve`, json('POST', { reason })),
  rejectUser: (id, reason = '') => request(`/admin/users/${encodeURIComponent(id)}/reject`, json('POST', { reason })),
  updateUserStatus: (id, status, reason = '') => request(`/admin/users/${encodeURIComponent(id)}/status`, json('PATCH', { status, reason: reason || null })),
  grantUserRole: (id, role) => request(`/admin/users/${encodeURIComponent(id)}/roles`, json('POST', { role })),
  revokeUserRole: (id, role) => request(`/admin/users/${encodeURIComponent(id)}/roles/${encodeURIComponent(role)}`, { method: 'DELETE' }),
  issueAdminMfaEnrollment: (id) => request(`/admin/users/${encodeURIComponent(id)}/mfa-enrollment`, json('POST', {})),
  userSessions: (id) => request(`/admin/users/${encodeURIComponent(id)}/sessions`),
  revokeUserSession: (id, sessionId) => request(`/admin/users/${encodeURIComponent(id)}/sessions/${encodeURIComponent(sessionId)}/revoke`, json('POST', {})),
  revokeAllUserSessions: (id) => request(`/admin/users/${encodeURIComponent(id)}/sessions/revoke-all`, json('POST', {})),
  dashboard: () => request('/dashboard/summary'),
  tasks: (params = '') => request(`/tasks${params}`),
  submitTask: (data) => request('/tasks', json('POST', data)),
  approvals: (status = 'pending', extra = {}) => request(`/approvals?${buildApprovalsQuery(status, extra)}`),
  decideApproval: (id, decision) => request(`/approvals/${encodeURIComponent(id)}/decision`, json('POST', { decision })),
  cancelApproval: (id) => request(`/approvals/${encodeURIComponent(id)}/cancel`, json('POST', {})),
  audit: (params = '') => request(`/audit${params}`),
  evaluations: (params = '') => request(`/evaluations${params}`),
  startEvaluation: (mode, idempotencyKey = '') => request(
    '/evaluations/run',
    {
      ...json('POST', { mode }),
      ...(idempotencyKey ? { headers: { 'Idempotency-Key': idempotencyKey } } : {}),
    },
  ),
  evaluation: (id) => request(`/evaluations/${encodeURIComponent(id)}`),
  report: (id = 'phase5') => request(`/reports/${encodeURIComponent(id)}`),
  downloadReport: (id = 'phase5') => request(
    `/reports/${encodeURIComponent(id)}/download`,
    {},
    { accept: 'text/html', responseType: 'blob' },
  ),
}

export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}
