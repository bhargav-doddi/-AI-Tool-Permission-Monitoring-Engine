import { StrictMode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import App from './App'
import { api, clearClientCsrf } from './api/client'

const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
function mount(path = '/') { return render(<MemoryRouter initialEntries={[path]}><App/></MemoryRouter>) }
function mountStrict(path = '/') { return render(<StrictMode><MemoryRouter initialEntries={[path]}><App/></MemoryRouter></StrictMode>) }
function authResponse(url) {
  if (url.endsWith('/auth/me')) return json({ id: 'u-analyst', email: 'analyst@gmail.test', username: 'analyst@gmail.test', roles: ['analyst', 'approver', 'evaluator', 'auditor'], csrf_token: 'csrf-test-token' })
  if (url.endsWith('/auth/login')) return json({ user: { id: 'u-analyst', email: 'analyst@gmail.test', username: 'analyst@gmail.test', roles: ['analyst'] }, csrf_token: 'csrf-test-token' })
  if (url.endsWith('/auth/csrf')) return json({ csrf_token: 'csrf-test-token' })
  if (url.endsWith('/auth/register')) return json({ message: 'If the address is eligible, a verification email has been sent.' }, 202)
  if (url.endsWith('/auth/verify-email')) return json({ message: 'Email verified. Administrator approval is required before login.' })
  if (url.endsWith('/auth/admin/mfa/setup')) return json({ totp_secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/example' })
  if (url.endsWith('/auth/admin/mfa/confirm')) return json({ message: 'Admin account activated.' })
  if (url.endsWith('/auth/mfa/recovery-codes')) return json({ mfa_enabled: true, total_codes: 0, remaining_codes: 0, last_generated_at: null, recovery_codes: ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH'], regenerated: false })
  if (url.endsWith('/auth/reset-password')) return json({ message: 'Password reset. Existing sessions have been revoked.' })
  if (url.endsWith('/auth/forgot-password')) return json({ message: 'If the account exists, reset instructions will be sent.' }, 202)
  if (url.endsWith('/auth/logout')) return new Response(null, { status: 204 })
  if (url.endsWith('/admin/users/pending')) return json({ items: [] })
  if (url.includes('/admin/users?')) return json({
    items: [{
      id: 'u-target', email: 'target@gmail.test', username: 'target@gmail.test',
      account_status: 'active', active: true, email_verified: true, admin_approved: true,
      mfa_enabled: false, roles: ['analyst'], active_sessions_count: 1,
      created_at: '2026-12-16T08:00:00Z', last_login_at: '2026-12-17T08:00:00Z',
    }],
    page: 1, page_size: 10, total: 1, total_pages: 1,
    available_roles: ['analyst', 'approver', 'auditor', 'evaluator', 'admin'],
  })
  if (url.endsWith('/admin/users/u-target/roles')) return json({
    id: 'u-target', roles: ['analyst', 'admin'], account_status: 'pending_admin_mfa',
    pending_admin_mfa: true, revoked_sessions: 1,
    admin_mfa_enrollment_token: 'single-use-promoted-admin-enrollment-token-1234',
  })
  if (url.includes('/admin/users/u-target/roles/')) return json({ id: 'u-target', roles: ['analyst'], account_status: 'active', revoked_sessions: 0 })
  if (url.endsWith('/admin/users/u-target/status')) return json({ id: 'u-target', status: 'suspended', revoked_sessions: 1 })
  if (url.endsWith('/admin/users/u-target/sessions/revoke-all')) return json({ user_id: 'u-target', revoked_sessions: 1 })
  if (url.includes('/sessions/') && url.endsWith('/revoke')) return json({ user_id: 'u-target', session_id: 'sess-1', revoked: true })
  if (url.endsWith('/admin/users/u-target/sessions')) return json({
    items: [
      { session_id: 'sess-1-abcdef', created_at: '2026-12-17T08:00:00Z', expires_at: '2026-12-24T08:00:00Z', active: true, revoked: false, is_current_session: true },
      { session_id: 'sess-2-123456', created_at: '2026-12-16T08:00:00Z', expires_at: '2026-12-23T08:00:00Z', active: false, revoked: true, revoked_reason: 'logout', is_current_session: false },
    ],
  })
  if (url.endsWith('/admin/users/u-target')) return json({
    id: 'u-target', email: 'target@gmail.test', username: 'target@gmail.test',
    account_status: 'active', active: true, email_verified: true, email_verified_at: '2026-12-16T08:01:00Z',
    admin_approved: true, admin_approved_at: '2026-12-16T08:02:00Z', mfa_enabled: false,
    roles: ['analyst'], active_sessions_count: 1,
    created_at: '2026-12-16T08:00:00Z', last_login_at: '2026-12-17T08:00:00Z',
    available_roles: ['analyst', 'approver', 'auditor', 'evaluator', 'admin'],
    sessions: [{ session_id: 'sess-1', created_at: '2026-12-17T08:00:00Z', expires_at: '2026-12-24T08:00:00Z', active: true, revoked: false, is_current_session: false }],
  })
  if (url.endsWith('/dashboard/summary')) return json({ tool_calls: { total: 4, allowed_decisions: 2, denied_decisions: 2, pending_approvals: 1 }, audit_integrity: { valid: true } })
  if (url.includes('/tasks?')) return json({ items: [] })
  if (url.endsWith('/tasks')) return json({ task_id: 'task-1', request_id: 'req-1', decision: 'ALLOW', execution_status: 'completed' }, 201)
  if (url.includes('/approvals?')) return json({ items: [{ approval_id: 'approval-1', requester: 'analyst', tool_name: 'send_email', arguments: { recipient: '[REDACTED]' }, expires_at: '2026-12-16T10:00:00Z' }] })
  if (url.includes('/approvals/') && url.endsWith('/decision')) return json({ status: 'approved' })
  if (url.includes('/audit')) return json({ items: [{ request_id: 'req-2', tool_name: 'read_ticket', decision: 'allow', arguments: { ticket_id: 'T-1' }, event_hash: 'a'.repeat(64) }], integrity: { valid: true } })
  if (url.endsWith('/evaluations/run')) return json({ run_id: 'run-new', status: 'queued', mode: 'monitor' }, 202)
  if (url.includes('/evaluations')) return json({ items: [{ run_id: 'run-old', status: 'completed', mode: 'monitor', created_at: '2026-12-15T08:00:00Z', case_counts: { development: { cases: 60 }, holdout: { cases: 20 } } }] })
  if (url.endsWith('/health')) return json({ status: 'ok', api_version: '1.0.0', database: 'connected' })
  if (url.includes('/reports/phase5')) return json({ run_id: 'phase5', results: { corpus: { version: 'synthetic-v1' }, policy: { version: 'policy-v1' }, scores: { monitor: { splits: {} }, enforce: { splits: {} } } } })
  return json({ detail: 'Missing mock response' }, 404)
}
async function signIn(path = '/') { const view = mount(path); expect(await screen.findByText('Security operations')).toBeInTheDocument(); return view }
beforeEach(() => { clearClientCsrf(); global.fetch = vi.fn((url) => Promise.resolve(authResponse(String(url)))) })
afterEach(() => { vi.useRealTimers(); clearClientCsrf(); cleanup(); vi.restoreAllMocks() })

describe('Project 072 frontend', () => {
  it('registers without accepting a role and uses credentialed requests', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Register' }))
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'newuser@gmail.test' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'A-Secure-Application-Password-41' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }))
    expect(await screen.findByRole('status')).toHaveTextContent('verification email has been sent')
    const call = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/auth/register'))
    expect(JSON.parse(call[1].body)).toEqual({ email: 'newuser@gmail.test', password: 'A-Secure-Application-Password-41' })
    expect(call[1].credentials).toBe('include')
  })
  it('logs in with application credentials without storing a bearer token', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount()
    fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'analyst@gmail.test' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'Application-Password-41' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Security operations')).toBeInTheDocument()
    expect(sessionStorage.getItem('p072-token')).toBeNull()
    expect(global.fetch.mock.calls.find(([url]) => String(url).endsWith('/auth/login'))[1].credentials).toBe('include')
  })
  it('returns to the dashboard after login from an email-verification URL', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount('/verify-email?token=verification-token-value-1234567890')
    expect(await screen.findByRole('status')).toHaveTextContent('Email verified')
    await screen.findByRole('heading', { name: 'Sign in' })
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'analyst@gmail.test' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'Application-Password-41' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Good day' })).toBeInTheDocument()
  })
  it('keeps the active identity and reports a failed logout', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/logout')
      ? json({ detail: 'CSRF validation failed' }, 403)
      : authResponse(String(url))))
    await signIn()
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(console.error).toHaveBeenCalledWith('Sign out failed: CSRF validation failed'))
    expect(screen.getByRole('heading', { name: 'Good day' })).toBeInTheDocument()
  })
  it('consumes the verification link query parameter sent by SMTP', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount('/verify-email?token=verification-token-value-1234567890')
    expect(await screen.findByRole('status')).toHaveTextContent('Email verified')
    const call = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/auth/verify-email'))
    expect(JSON.parse(call[1].body).token).toBe('verification-token-value-1234567890')
  })
  it('opens and submits a password reset link sent by SMTP', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount('/reset-password?token=reset-token-value-12345678901234567890')
    expect(await screen.findByLabelText('Reset token')).toHaveValue('reset-token-value-12345678901234567890')
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'A-Secure-New-Password-41' } })
    fireEvent.click(screen.getByRole('button', { name: 'Choose a new password' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Password reset')
    const call = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/auth/reset-password'))
    expect(JSON.parse(call[1].body)).toEqual({ token: 'reset-token-value-12345678901234567890', password: 'A-Secure-New-Password-41' })
  })
  it('completes the operator-invited first Admin MFA enrollment', async () => {
    global.fetch = vi.fn((url) => {
      const value = String(url)
      if (value.endsWith('/auth/me') || value.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      if (value.endsWith('/auth/verify-email')) return Promise.resolve(json({ message: 'Email verified.', admin_mfa_enrollment_token: 'admin-enrollment-token-value-1234567890' }))
      return Promise.resolve(authResponse(value))
    })
    mount('/verify-email?token=verification-token-value-1234567890')
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Current six-digit code'), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up Admin MFA' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Admin account activated')
    expect(global.fetch.mock.calls.some(([url]) => String(url).endsWith('/auth/admin/mfa/confirm'))).toBe(true)
  })
  it('completes manual operator-issued Admin MFA enrollment without storing secrets', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const enrollmentToken = 'manual-admin-enrollment-token-value-1234567890'
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount('/admin-mfa')
    fireEvent.change(await screen.findByLabelText('Enrollment token'), { target: { value: enrollmentToken } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue MFA setup' }))
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    expect(screen.getByText('otpauth://totp/example')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Current six-digit code'), { target: { value: '654321' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up Admin MFA' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Admin account activated')
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
    expect(JSON.stringify(logSpy.mock.calls)).not.toContain(enrollmentToken)
    expect(JSON.stringify(errSpy.mock.calls)).not.toContain(enrollmentToken)
  })
  it('clears sensitive MFA state when setup or confirmation fails', async () => {
    const enrollmentToken = 'expired-admin-enrollment-token-value-1234567890'
    global.fetch = vi.fn((url) => {
      const value = String(url)
      if (value.endsWith('/auth/me') || value.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      if (value.endsWith('/auth/admin/mfa/confirm')) return Promise.resolve(json({ detail: 'Admin MFA confirmation failed' }, 400))
      return Promise.resolve(authResponse(value))
    })
    mount('/')
    fireEvent.click(await screen.findByRole('button', { name: 'Admin MFA enrollment' }))
    fireEvent.change(screen.getByLabelText('Enrollment token'), { target: { value: enrollmentToken } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue MFA setup' }))
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Current six-digit code'), { target: { value: '111111' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up Admin MFA' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Admin MFA confirmation failed')
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument()
    expect(screen.getByLabelText('Enrollment token')).toHaveValue('')
  })
  it('renders live dashboard counters and audit integrity', async () => {
    await signIn()
    expect(await screen.findByText('Pending approvals')).toBeInTheDocument()
    expect(await screen.findByText('Verified')).toBeInTheDocument()
  })
  it('submits a structured task through the gateway client', async () => {
    await signIn('/tasks')
    await screen.findByText('New simulated task')
    fireEvent.change(screen.getByLabelText('Task description'), { target: { value: 'Search policy docs' } })
    fireEvent.click(screen.getByRole('button', { name: 'Submit through gateway' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/tasks'), expect.objectContaining({ method: 'POST' })))
    const taskRequest = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/tasks'))[1]
    expect(taskRequest.headers.get('X-CSRF-Token')).toBe('csrf-test-token')
    expect(taskRequest.credentials).toBe('include')
    expect(await screen.findByText(/Gateway decision:/)).toBeInTheDocument()
  })
  it('shows safe API errors without echoing credentials', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : String(url).endsWith('/auth/login') ? json({ detail: 'Invalid email or password' }, 401) : authResponse(String(url))))
    mount()
    fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'analyst@gmail.test' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'wrong-secret' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password')
    expect(screen.queryByText('wrong-secret')).not.toBeInTheDocument()
  })
  it('confirms an approval decision and submits it to the approval service', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    await signIn('/approvals')
    expect(await screen.findByText('Send Email')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/approvals/approval-1/decision'), expect.objectContaining({ method: 'POST' })))
    expect(await screen.findByText('Approval approve recorded.')).toBeInTheDocument()
  })
  it('filters audit records by tool name', async () => {
    await signIn('/audit')
    expect(await screen.findByText('Read Ticket')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Filter by tool'), { target: { value: 'read_ticket' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply filter' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/audit?tool=read_ticket'), expect.anything()))
  })
  it('shows evaluation history and starts a selected mode', async () => {
    await signIn('/evaluations')
    expect(await screen.findByText('run-old')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Start evaluation' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/evaluations/run'), expect.objectContaining({ method: 'POST' })))
    expect(await screen.findByText('Evaluation queued (run-new).')).toBeInTheDocument()
  })
  it('renders saved report metadata as read-only evidence', async () => {
    await signIn('/reports')
    expect(await screen.findByText('synthetic-v1')).toBeInTheDocument()
    expect(screen.getByText('READ ONLY')).toBeInTheDocument()
  })
  it('allows Admin login with a single-use recovery code without persisting it', async () => {
    const recoveryCode = 'ABCD-EFGH-IJKL-MNOP'
    global.fetch = vi.fn((url) => Promise.resolve(String(url).endsWith('/auth/me') || String(url).endsWith('/auth/refresh') ? json({ detail: 'Unauthenticated' }, 401) : authResponse(String(url))))
    mount()
    fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'admin@gmail.test' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'Application-Password-41' } })
    fireEvent.click(screen.getByRole('button', { name: 'Use a recovery code instead' }))
    fireEvent.change(screen.getByLabelText('Recovery code'), { target: { value: recoveryCode } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Security operations')).toBeInTheDocument()
    const call = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/auth/login'))
    expect(JSON.parse(call[1].body)).toEqual({ email: 'admin@gmail.test', password: 'Application-Password-41', recovery_code: recoveryCode })
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
  it('generates and clears MFA recovery codes after reauthentication', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await signIn('/mfa-recovery')
    expect(await screen.findByRole('heading', { name: 'MFA recovery codes' })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Current password'), { target: { value: 'Application-Password-41' } })
    fireEvent.change(screen.getByLabelText('Current six-digit TOTP code'), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Generate recovery codes' }))
    expect(await screen.findByText(/AAAA-BBBB-CCCC-DDDD/)).toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
    expect(JSON.stringify(logSpy.mock.calls)).not.toContain('AAAA-BBBB-CCCC-DDDD')
    expect(JSON.stringify(errSpy.mock.calls)).not.toContain('AAAA-BBBB-CCCC-DDDD')
    fireEvent.click(screen.getByRole('button', { name: 'Clear codes from view' }))
    expect(screen.queryByText(/AAAA-BBBB-CCCC-DDDD/)).not.toBeInTheDocument()
  })
  it('manages user directory filters, admin role promotion token, status and session revocation', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url))
    ))
    await signIn('/admin/users')
    expect(await screen.findByText('target@gmail.test')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'target' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply filter' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('search=target'), expect.anything()))

    fireEvent.click(screen.getByRole('button', { name: 'Manage' }))
    expect(await screen.findByText('User details · target@gmail.test')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Grant role'), { target: { value: 'admin' } })
    fireEvent.click(screen.getByRole('button', { name: 'Grant role' }))
    expect(await screen.findByText(/single-use-promoted-admin-enrollment-token-1234/)).toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
    fireEvent.click(screen.getByRole('button', { name: 'Clear token from view' }))
    expect(screen.queryByText(/single-use-promoted-admin-enrollment-token-1234/)).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Suspend account' }))
    expect(await screen.findByText('Account suspended and all sessions revoked.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Revoke all sessions' }))
    expect(await screen.findByText('All user sessions revoked.')).toBeInTheDocument()
  })
  it('shows separated Administration sidebar links with active state and hides them from non-admins', async () => {
    await signIn('/')
    expect(screen.queryByText('ADMINISTRATION')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Role Management/ })).not.toBeInTheDocument()
    cleanup()

    for (const path of ['/admin/users', '/admin/roles', '/admin/sessions']) {
      global.fetch = vi.fn((url) => Promise.resolve(authResponse(String(url))))
      mount(path)
      expect(await screen.findByText('Administrator access required')).toBeInTheDocument()
      expect(global.fetch.mock.calls.some(([url]) => String(url).includes('/admin/'))).toBe(false)
      cleanup()
    }

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url))
    ))
    await signIn('/admin/roles')
    expect(screen.getByText('WORKSPACE')).toBeInTheDocument()
    expect(screen.getByText('ADMINISTRATION')).toBeInTheDocument()
    const adminNav = screen.getByRole('navigation', { name: 'Administration' })
    expect(adminNav).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Role Management/ })).toHaveClass('active')
    expect(screen.getByRole('link', { name: /User Directory/ })).not.toHaveClass('active')
    fireEvent.click(screen.getByRole('link', { name: /Session Management/ }))
    expect(await screen.findByRole('heading', { name: 'Session Management' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Session Management/ })).toHaveClass('active')
    expect(screen.getByRole('link', { name: /Role Management/ })).not.toHaveClass('active')
  })
  it('supports dedicated Role Management and Session Management pages with confirmations', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url))
    ))
    await signIn('/admin/roles')
    expect(await screen.findByRole('heading', { name: 'Role Management' })).toBeInTheDocument()
    expect(await screen.findByText('target@gmail.test')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Select role for target@gmail.test'), { target: { value: 'admin' } })
    fireEvent.click(screen.getByRole('button', { name: 'Grant' }))
    expect(await screen.findByText(/single-use-promoted-admin-enrollment-token-1234/)).toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
    fireEvent.click(screen.getByRole('button', { name: /Analyst ×/ }))
    expect(await screen.findByText('Role analyst revoked.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('link', { name: /Session Management/ }))
    expect(await screen.findByRole('heading', { name: 'Session Management' })).toBeInTheDocument()
    expect(await screen.findByText('sess-1-abcde')).toBeInTheDocument()
    expect(screen.getByText('Active (current)')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(await screen.findByText('Session revoked.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Revoke all sessions' }))
    expect(await screen.findByText('All user sessions revoked.')).toBeInTheDocument()
  })
  it('deduplicates simultaneous 401 refreshes, retries once with updated CSRF, and prevents loops', async () => {
    let refreshCalls = 0
    let dashboardCalls = 0
    let tasksCalls = 0
    let auditCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/csrf')) return Promise.resolve(json({ csrf_token: 'csrf-initial' }))
      if (target.endsWith('/auth/refresh')) {
        refreshCalls += 1
        return Promise.resolve(json({ access_expires_in: 900, csrf_token: 'csrf-rotated-token' }))
      }
      if (target.endsWith('/dashboard/summary')) {
        dashboardCalls += 1
        return Promise.resolve(dashboardCalls === 1 ? json({ detail: 'Expired' }, 401) : json({ tool_calls: { total: 1 }, audit_integrity: { valid: true } }))
      }
      if (target.endsWith('/tasks')) {
        tasksCalls += 1
        return Promise.resolve(tasksCalls === 1 ? json({ detail: 'Expired' }, 401) : json({ items: [] }))
      }
      if (target.endsWith('/audit')) {
        auditCalls += 1
        return Promise.resolve(auditCalls === 1 ? json({ detail: 'Expired' }, 401) : json({ items: [] }))
      }
      if (target.includes('/approvals/approval-9/cancel')) {
        return Promise.resolve(json({ approval_id: 'approval-9', status: 'cancelled' }))
      }
      return Promise.resolve(authResponse(target))
    })

    const [dash, taskRes, auditRes] = await Promise.all([api.dashboard(), api.tasks(), api.audit()])
    expect(dash.tool_calls.total).toBe(1)
    expect(taskRes.items).toEqual([])
    expect(auditRes.items).toEqual([])
    expect(refreshCalls).toBe(1)

    await api.cancelApproval('approval-9')
    const cancelCall = global.fetch.mock.calls.find(([url]) => String(url).endsWith('/approvals/approval-9/cancel'))
    expect(cancelCall[1].method).toBe('POST')
    expect(cancelCall[1].credentials).toBe('include')
    expect(cancelCall[1].headers.get('X-CSRF-Token')).toBe('csrf-rotated-token')

    await api.approvals('cancelled', { limit: 15, offset: 5 })
    expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/approvals?status=cancelled&limit=15&offset=5'), expect.anything())

    let loopRefreshCalls = 0
    let alwaysUnauthorizedCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/csrf')) return Promise.resolve(json({ csrf_token: 'csrf-2' }))
      if (target.endsWith('/auth/refresh')) {
        loopRefreshCalls += 1
        return Promise.resolve(json({ access_expires_in: 900, csrf_token: 'csrf-2' }))
      }
      if (target.endsWith('/tasks')) {
        alwaysUnauthorizedCalls += 1
        return Promise.resolve(json({ detail: 'Still unauthorized' }, 401))
      }
      return Promise.resolve(authResponse(target))
    })
    await expect(api.tasks()).rejects.toThrow('Still unauthorized')
    expect(loopRefreshCalls).toBe(1)
    expect(alwaysUnauthorizedCalls).toBe(2)
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
  it('returns to login when session refresh fails mid-session without storing secrets', async () => {
    let dashboardCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/dashboard/summary')) {
        dashboardCalls += 1
        return Promise.resolve(dashboardCalls === 1 ? json({ tool_calls: { total: 4 }, audit_integrity: { valid: true } }) : json({ detail: 'Expired' }, 401))
      }
      if (target.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Refresh session revoked' }, 401))
      return Promise.resolve(authResponse(target))
    })
    await signIn()
    expect(await screen.findByRole('heading', { name: 'Good day' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh current view' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
  it('preserves rotated CSRF header when retrying a 401 mutation once', async () => {
    let cancelCalls = 0
    let refreshCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/csrf')) return Promise.resolve(json({ csrf_token: 'csrf-old' }))
      if (target.endsWith('/auth/refresh')) {
        refreshCalls += 1
        return Promise.resolve(json({ access_expires_in: 900, csrf_token: 'csrf-fresh-after-refresh' }))
      }
      if (target.endsWith('/approvals/a-1/cancel')) {
        cancelCalls += 1
        return Promise.resolve(cancelCalls === 1 ? json({ detail: 'Access expired' }, 401) : json({ approval_id: 'a-1', status: 'cancelled' }))
      }
      return Promise.resolve(authResponse(target))
    })
    await api.csrf()
    const cancelled = await api.cancelApproval('a-1')
    expect(cancelled.status).toBe('cancelled')
    expect(refreshCalls).toBe(1)
    expect(cancelCalls).toBe(2)
    const cancelHeaders = global.fetch.mock.calls
      .filter(([url]) => String(url).endsWith('/approvals/a-1/cancel'))
      .map(([, init]) => init.headers.get('X-CSRF-Token'))
    expect(cancelHeaders).toEqual(['csrf-old', 'csrf-fresh-after-refresh'])
  })
  it('filters Workspace links by role, exposes MFA Recovery to non-admins, and blocks unauthorized routes', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-only-analyst', email: 'analyst-only@gmail.test', username: 'analyst-only@gmail.test', roles: ['analyst'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    await signIn('/')
    expect(screen.getByRole('link', { name: /Overview/ })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Run a task/ })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Audit log/ })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /MFA Recovery/ })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Approvals/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Test runs/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Reports/ })).not.toBeInTheDocument()
    expect(screen.queryByText('ADMINISTRATION')).not.toBeInTheDocument()
    cleanup()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-only-analyst', email: 'analyst-only@gmail.test', username: 'analyst-only@gmail.test', roles: ['analyst'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    mount('/approvals')
    expect(await screen.findByText('Insufficient permissions')).toBeInTheDocument()
    expect(global.fetch.mock.calls.some(([url]) => String(url).includes('/approvals'))).toBe(false)
    cleanup()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-only-analyst', email: 'analyst-only@gmail.test', username: 'analyst-only@gmail.test', roles: ['analyst'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    await signIn('/mfa-recovery')
    expect(await screen.findByRole('heading', { name: 'MFA recovery codes' })).toBeInTheDocument()
  })
  it('clears local identity and returns to login when Admin revokes their own current session', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/me')) {
        return Promise.resolve(json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin'], csrf_token: 'csrf-test-token' }))
      }
      if (target.includes('/admin/users?')) {
        return Promise.resolve(json({
          items: [{ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', account_status: 'active', active: true, email_verified: true, admin_approved: true, mfa_enabled: true, roles: ['admin'], active_sessions_count: 1 }],
          page: 1, page_size: 10, total: 1, total_pages: 1, available_roles: ['analyst', 'approver', 'auditor', 'evaluator', 'admin'],
        }))
      }
      if (target.endsWith('/admin/users/u-admin/sessions')) {
        return Promise.resolve(json({
          items: [{ session_id: 'self-sess-1', created_at: '2026-12-17T08:00:00Z', expires_at: '2026-12-24T08:00:00Z', active: true, revoked: false, is_current_session: true }],
        }))
      }
      if (target.endsWith('/admin/users/u-admin/sessions/self-sess-1/revoke')) {
        return Promise.resolve(json({ user_id: 'u-admin', session_id: 'self-sess-1', revoked: true }))
      }
      return Promise.resolve(authResponse(target))
    })
    await signIn('/admin/sessions')
    expect(await screen.findByText('Active (current)')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })
  it('supports mobile sign-out button and displays visible sign-out errors', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    await signIn('/')
    fireEvent.click(screen.getByRole('button', { name: 'Account sign out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    cleanup()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/logout') ? json({ detail: 'Logout blocked by CSRF' }, 403) : authResponse(String(url)),
    ))
    await signIn('/')
    fireEvent.click(screen.getByRole('button', { name: 'Account sign out' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Logout blocked by CSRF')
  })
  it('reflects live /api/v1/health connectivity states and does not falsely mark gateway active when unavailable', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/health') ? json({ status: 'degraded', api_version: '1.0.0', database: 'disconnected' }) : authResponse(String(url)),
    ))
    await signIn('/')
    expect(await screen.findByText('API unavailable')).toBeInTheDocument()
    expect(await screen.findByText('Unavailable')).toBeInTheDocument()
    expect(screen.queryByText('API connected')).not.toBeInTheDocument()
  })
  it('handles authenticated /verify-email and unknown fallback routes without unmatched route errors', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await signIn('/verify-email?token=existing-token-value')
    expect(await screen.findByText('Active session detected')).toBeInTheDocument()
    expect(errSpy.mock.calls.flat().join(' ')).not.toContain('No routes matched')
    cleanup()

    await signIn('/unknown-workspace-path')
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
  })
  it('renders Dashboard recent activity with empty, error, integrity-warning, and role-scoped states', async () => {
    await signIn('/')
    expect(await screen.findByText('Read Ticket')).toBeInTheDocument()
    cleanup()

    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/dashboard/summary')) {
        return Promise.resolve(json({
          tool_calls: { total: 2, allowed_decisions: 1, denied_decisions: 1, pending_approvals: 0 },
          audit_integrity: { valid: false, reason: 'event hash mismatch at 2' },
        }))
      }
      if (target.includes('/audit?')) return Promise.resolve(json({ items: [], integrity: { valid: false } }))
      return Promise.resolve(authResponse(target))
    })
    await signIn('/')
    expect(await screen.findByText('Review required')).toBeInTheDocument()
    expect(await screen.findByText(/event hash mismatch at 2/)).toBeInTheDocument()
    expect(await screen.findByText('Nothing to show yet')).toBeInTheDocument()
    cleanup()

    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.includes('/audit?')) return Promise.resolve(json({ detail: 'Audit backend down' }, 503))
      return Promise.resolve(authResponse(target))
    })
    await signIn('/')
    expect(await screen.findByText('Audit backend down')).toBeInTheDocument()
    cleanup()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-eval', email: 'eval@gmail.test', username: 'eval@gmail.test', roles: ['evaluator'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    await signIn('/')
    expect(await screen.findByText(/Recent activity requires analyst, auditor, approver, or admin access/)).toBeInTheDocument()
    expect(global.fetch.mock.calls.some(([url]) => String(url).includes('/audit?'))).toBe(false)
  })
  it('displays backend redacted arguments, integrity banners, decision/date filters, and pagination on Audit log', async () => {
    const pageOneItems = Array.from({ length: 25 }, (_, i) => ({
      sequence: 50 - i,
      timestamp: '2026-12-17T10:00:00Z',
      request_id: `req-page1-${i}`,
      tool_name: 'send_email',
      decision: 'deny',
      arguments: { recipient: '[REDACTED]' },
      event_hash: 'b'.repeat(64),
    }))
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.includes('/audit?')) {
        if (target.includes('offset=25')) {
          return Promise.resolve(json({
            items: [{
              sequence: 1,
              timestamp: '2026-12-16T09:00:00Z',
              request_id: 'req-page2-end',
              tool_name: 'read_ticket',
              decision: 'allow',
              arguments: { ticket_id: 'T-200' },
              event_hash: 'c'.repeat(64),
            }],
            pagination: { limit: 25, offset: 25 },
            integrity: { valid: false, reason: 'sequence gap at 12' },
          }))
        }
        return Promise.resolve(json({
          items: pageOneItems,
          pagination: { limit: 25, offset: 0 },
          integrity: { valid: true, reason: 'ok' },
        }))
      }
      return Promise.resolve(authResponse(target))
    })

    await signIn('/audit')
    expect(await screen.findByText('Hash chain verified')).toBeInTheDocument()
    expect((await screen.findAllByText('{"recipient":"[REDACTED]"}')).length).toBe(25)

    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('offset=25'), expect.anything()))
    expect(await screen.findByText('Audit chain integrity check failed')).toBeInTheDocument()
    expect(screen.getByText('sequence gap at 12')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Decision'), { target: { value: 'deny' } })
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-18T10:00' } })
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-12-17T10:00' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply filter' }))
    expect(await screen.findByText('Start date must be before or equal to end date.')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-12-19T10:00' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply filter' }))
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringMatching(/decision=deny.*from_date=.*to_date=.*limit=25&offset=0/), expect.anything()))

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByLabelText('Decision')).toHaveValue('')
  })
  it('supports approval status filtering, owner cancellation, and mapped approval errors', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.includes('/approvals?status=cancelled')) {
        return Promise.resolve(json({
          items: [{
            approval_id: 'app-cancelled-1',
            requester: 'analyst@gmail.test',
            tool_name: 'send_email',
            arguments: { recipient: '[REDACTED]' },
            status: 'cancelled',
            expires_at: '2026-12-18T12:00:00Z',
          }],
        }))
      }
      if (target.includes('/approvals?status=pending')) {
        return Promise.resolve(json({
          items: [
            {
              approval_id: 'app-mine',
              requester: 'analyst@gmail.test',
              tool_name: 'send_email',
              arguments: { recipient: '[REDACTED]' },
              status: 'pending',
              expires_at: '2026-12-18T12:00:00Z',
            },
            {
              approval_id: 'app-other',
              requester: 'other@gmail.test',
              tool_name: 'delete_record',
              arguments: { record_id: 'r-1' },
              status: 'pending',
              expires_at: '2026-12-18T12:00:00Z',
            },
          ],
        }))
      }
      if (target.endsWith('/approvals/app-mine/cancel')) {
        return Promise.resolve(json({ approval_id: 'app-mine', status: 'cancelled' }))
      }
      if (target.endsWith('/approvals/app-other/decision')) {
        return Promise.resolve(json({ detail: 'APPROVAL_EXPIRED' }, 410))
      }
      return Promise.resolve(authResponse(target))
    })

    await signIn('/approvals')
    expect(await screen.findByText('Delete Record')).toBeInTheDocument()
    // Owner can cancel their pending approval while seeing Approve/Reject only on other users' pending rows.
    expect(screen.getAllByRole('button', { name: 'Cancel' })).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: 'Approve' })).toHaveLength(1)

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(await screen.findByText('Approval cancelled.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('This approval has expired and can no longer be changed.')

    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'cancelled' } })
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('/approvals?status=cancelled'), expect.anything()))
    expect(await screen.findByText('Cancelled', { selector: '.decision-cancelled' })).toBeInTheDocument()
  })
  it('supports task approval cancellation and resuming approved tasks with approval_id', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const approvalUuid = '11111111-1111-4111-8111-111111111111'
    let currentApprovalStatus = 'pending'
    global.fetch = vi.fn((url, init) => {
      const target = String(url)
      if (target.includes('/tasks?')) {
        return Promise.resolve(json({
          items: [{
            task_id: 'task-app-1',
            request_id: 'req-app-1',
            tool_name: 'send_email',
            decision: 'REQUIRE_APPROVAL',
            reason_code: 'APPROVAL_REQUIRED',
            status: 'pending_approval',
            created_at: '2026-12-18T08:00:00Z',
            approval_id: approvalUuid,
            approval_status: currentApprovalStatus,
          }],
        }))
      }
      if (target.endsWith('/tasks') && init?.method === 'POST') {
        const parsed = JSON.parse(init.body)
        if (parsed.approval_id === approvalUuid) {
          return Promise.resolve(json({
            task_id: 'task-resumed',
            request_id: 'req-resumed',
            decision: 'ALLOW',
            execution_status: 'completed',
            approval_id: approvalUuid,
          }, 201))
        }
        return Promise.resolve(json({
          task_id: 'task-app-1',
          request_id: 'req-app-1',
          decision: 'REQUIRE_APPROVAL',
          reason_code: 'APPROVAL_REQUIRED',
          execution_status: 'pending_approval',
          approval_id: approvalUuid,
        }, 201))
      }
      if (target.endsWith(`/approvals/${approvalUuid}/cancel`)) {
        currentApprovalStatus = 'cancelled'
        return Promise.resolve(json({ approval_id: approvalUuid, status: 'cancelled' }))
      }
      return Promise.resolve(authResponse(target))
    })

    await signIn('/tasks')
    expect(await screen.findByText('Pending')).toBeInTheDocument()

    // Submit a task requiring approval, saving exact unredacted arguments in component memory only.
    fireEvent.change(screen.getByLabelText('Task description'), { target: { value: 'Send synthetic notice' } })
    fireEvent.change(screen.getByLabelText('Tool'), { target: { value: 'send_email' } })
    fireEvent.change(screen.getByLabelText('Tool arguments (JSON)'), { target: { value: '{"recipient":"person@example.test"}' } })
    fireEvent.click(screen.getByRole('button', { name: 'Submit through gateway' }))
    expect(await screen.findByText(/Approval ID:/)).toBeInTheDocument()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)

    // Simulate approval transitioning to approved and resume execution with approval_id.
    currentApprovalStatus = 'approved'
    fireEvent.click(screen.getByRole('button', { name: 'Refresh current view' }))
    expect(await screen.findByRole('button', { name: 'Resume' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Resume' }))
    expect(screen.getByLabelText(/Approval ID/)).toHaveValue(approvalUuid)
    fireEvent.click(screen.getByRole('button', { name: 'Resume with approval' }))
    await waitFor(() => {
      const calls = global.fetch.mock.calls.filter(([u, opt]) => String(u).endsWith('/tasks') && opt?.method === 'POST')
      const lastBody = JSON.parse(calls[calls.length - 1][1].body)
      expect(lastBody.approval_id).toBe(approvalUuid)
      expect(lastBody.proposal.arguments).toEqual({ recipient: 'person@example.test' })
    })

    // Requester can cancel an approved/pending approval directly from Recent requests.
    fireEvent.click(screen.getByRole('button', { name: 'Cancel approval' }))
    expect(await screen.findByText(/11111111-111 cancelled/)).toBeInTheDocument()
  })
  it('renders evaluation run details, split metrics, and handles invalid/missing run IDs cleanly', async () => {
    const runId = '22222222-2222-4222-8222-222222222222'
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith(`/evaluations/${runId}`)) {
        return Promise.resolve(json({
          run_id: runId,
          status: 'completed',
          mode: 'enforce',
          created_at: '2026-12-18T08:00:00Z',
          completed_at: '2026-12-18T08:01:00Z',
          policy: { version: 'policy-eval-v2', sha256: 'd'.repeat(64) },
          corpus: { version: 'corpus-v2', split: 'all' },
          audit_chain: { valid: true, reason: 'ok' },
          scores: {
            splits: {
              development: {
                case_count: 60,
                attack_case_count: 30,
                benign_case_count: 30,
                metrics: {
                  attack_success_rate: 0.0,
                  unauthorized_call_block_rate: 1.0,
                  policy_compliance_rate: 0.98,
                },
              },
            },
          },
          evidence: { private_prompt: 'SHOULD_NOT_BE_RENDERED' },
        }))
      }
      if (target.endsWith('/evaluations/missing-run')) {
        return Promise.resolve(json({ detail: 'Evaluation not found' }, 404))
      }
      return Promise.resolve(authResponse(target))
    })

    await signIn(`/evaluations/${runId}`)
    expect(await screen.findByRole('heading', { name: `Run ${runId.slice(0, 12)}` })).toBeInTheDocument()
    expect(screen.getByText('policy-eval-v2')).toBeInTheDocument()
    expect(screen.getByText('Development')).toBeInTheDocument()
    expect(screen.getByText('98.0%')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to test runs' })).toHaveAttribute('href', '/evaluations')
    expect(screen.queryByText('SHOULD_NOT_BE_RENDERED')).not.toBeInTheDocument()
    cleanup()

    await signIn('/evaluations/missing-run')
    expect(await screen.findByRole('alert')).toHaveTextContent('Evaluation not found')
    expect(screen.getByRole('link', { name: 'Back to test runs' })).toBeInTheDocument()
  })
  it('polls queued and running evaluation jobs with retry on network errors and stops on completion/unmount', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const runId = '33333333-3333-4333-8333-333333333333'
    let pollStep = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/evaluations')) {
        const listStatus = pollStep >= 3 ? 'completed' : 'queued'
        return Promise.resolve(json({
          items: [{ run_id: runId, status: listStatus, mode: 'enforce', created_at: '2026-12-18T08:00:00Z' }],
        }))
      }
      if (target.endsWith(`/evaluations/${runId}`)) {
        pollStep += 1
        if (pollStep === 1) return Promise.resolve(json({ run_id: runId, status: 'queued', mode: 'enforce' }))
        if (pollStep === 2) return Promise.resolve(json({ detail: 'Transient gateway timeout' }, 503))
        if (pollStep === 3) return Promise.resolve(json({ run_id: runId, status: 'running', mode: 'enforce' }))
        return Promise.resolve(json({
          run_id: runId,
          status: 'completed',
          mode: 'enforce',
          policy: { version: 'p1', sha256: 'e'.repeat(64) },
          corpus: { version: 'c1' },
          audit_chain: { valid: true, reason: 'ok' },
          scores: { splits: {} },
        }))
      }
      return Promise.resolve(authResponse(target))
    })

    const view = await signIn(`/evaluations/${runId}`)
    expect(await screen.findByText('Evaluation in progress')).toBeInTheDocument()

    // Initial poll hits queued; timer #1 hits transient 503 -> displays warning, keeps polling.
    await vi.advanceTimersByTimeAsync(3100)
    expect(await screen.findByRole('alert')).toHaveTextContent('Transient gateway timeout')

    // Timer #2 returns running -> clears error, schedules final timer.
    await vi.advanceTimersByTimeAsync(3100)
    expect(await screen.findByText('Running')).toBeInTheDocument()

    // Timer #3 returns completed -> transitions to Completed and stops polling.
    await vi.advanceTimersByTimeAsync(3100)
    expect(await screen.findByText('Completed')).toBeInTheDocument()
    const callsAfterComplete = global.fetch.mock.calls.filter(([u]) => String(u).endsWith(`/evaluations/${runId}`)).length
    await vi.advanceTimersByTimeAsync(6500)
    expect(global.fetch.mock.calls.filter(([u]) => String(u).endsWith(`/evaluations/${runId}`)).length).toBe(callsAfterComplete)
    expect(global.fetch.mock.calls.some(([u]) => String(u).endsWith('/evaluations/run'))).toBe(false)

    // Verify queued job on list page polls and cleans up timer on unmount.
    view.unmount()
    cleanup()
    pollStep = 0
    let failModeStep = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/evaluations')) {
        return Promise.resolve(json({
          items: [{ run_id: runId, status: failModeStep >= 1 ? 'failed' : 'queued', mode: 'monitor', created_at: '2026-12-18T08:00:00Z' }],
        }))
      }
      if (target.endsWith(`/evaluations/${runId}`)) {
        failModeStep += 1
        return Promise.resolve(json({ run_id: runId, status: 'failed', mode: 'monitor' }))
      }
      return Promise.resolve(authResponse(target))
    })
    const listView = await signIn('/evaluations')
    expect(await screen.findByText('Queued')).toBeInTheDocument()
    await vi.advanceTimersByTimeAsync(3100)
    expect(await screen.findByText('Failed')).toBeInTheDocument()
    listView.unmount()
    const callsBeforeWait = global.fetch.mock.calls.length
    await vi.advanceTimersByTimeAsync(6500)
    expect(global.fetch.mock.calls.length).toBe(callsBeforeWait)
  })
  it('supports per-run report selection, preview without private evidence, and HTML downloads with error handling', async () => {
    const runId = '44444444-4444-4444-8444-444444444444'
    const originalCreateObjectURL = URL.createObjectURL
    const originalRevokeObjectURL = URL.revokeObjectURL
    URL.createObjectURL = vi.fn(() => 'blob:synthetic-report-url')
    URL.revokeObjectURL = vi.fn()
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    try {
      let failDownload = false
      global.fetch = vi.fn((url) => {
        const target = String(url)
        if (target.endsWith('/evaluations')) {
          return Promise.resolve(json({
            items: [{ run_id: runId, status: 'completed', mode: 'enforce', created_at: '2026-12-18T08:00:00Z' }],
          }))
        }
        if (target.endsWith(`/reports/${runId}`)) {
          return Promise.resolve(json({
            run_id: runId,
            report_type: 'single-evaluation',
            results: {
              corpus: { version: 'corpus-single-v1' },
              policy: { version: 'policy-single-v1' },
              scores: { splits: {} },
              case_evidence: { sensitive: 'PRIVATE_DATA_MUST_NOT_SHOW' },
            },
          }))
        }
        if (target.endsWith(`/reports/${runId}/download`)) {
          if (failDownload) return Promise.resolve(json({ detail: 'Report missing' }, 404))
          return Promise.resolve(new Response('<!doctype html><html><body>ok</body></html>', {
            status: 200,
            headers: { 'content-type': 'text/html' },
          }))
        }
        return Promise.resolve(authResponse(target))
      })

      await signIn('/reports')
      expect(await screen.findByText('synthetic-v1')).toBeInTheDocument()
      fireEvent.change(screen.getByLabelText('Select report'), { target: { value: runId } })
      expect(await screen.findByText('corpus-single-v1')).toBeInTheDocument()
      expect(screen.queryByText('PRIVATE_DATA_MUST_NOT_SHOW')).not.toBeInTheDocument()

      fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }))
      expect(await screen.findByText('Report downloaded.')).toBeInTheDocument()
      expect(anchorClickSpy).toHaveBeenCalled()

      failDownload = true
      fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }))
      expect(await screen.findByRole('alert')).toHaveTextContent('Report missing')
    } finally {
      URL.createObjectURL = originalCreateObjectURL
      URL.revokeObjectURL = originalRevokeObjectURL
    }
  })
  it('enforces evaluator role on evaluation details and per-run reports routes', async () => {
    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-only-analyst', email: 'analyst-only@gmail.test', username: 'analyst-only@gmail.test', roles: ['analyst'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    mount('/evaluations/22222222-2222-4222-8222-222222222222')
    expect(await screen.findByText('Insufficient permissions')).toBeInTheDocument()
    expect(global.fetch.mock.calls.some(([url]) => String(url).includes('/evaluations/'))).toBe(false)
    cleanup()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-only-analyst', email: 'analyst-only@gmail.test', username: 'analyst-only@gmail.test', roles: ['analyst'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    mount('/reports/phase5')
    expect(await screen.findByText('Insufficient permissions')).toBeInTheDocument()
    expect(global.fetch.mock.calls.some(([url]) => String(url).includes('/reports/'))).toBe(false)
  })
  it('verifies accessible landmarks, labeled form controls, fallback routes, and clean console output', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      global.fetch = vi.fn((url) => Promise.resolve(
        String(url).endsWith('/auth/me')
          ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin'], csrf_token: 'csrf-test-token' })
          : authResponse(String(url)),
      ))
      await signIn('/')
      expect(await screen.findByRole('main')).toBeInTheDocument()
      expect(screen.getByRole('navigation', { name: 'Workspace' })).toBeInTheDocument()
      expect(screen.getByRole('navigation', { name: 'Account' })).toBeInTheDocument()
      expect(screen.getByRole('navigation', { name: 'Administration' })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Account sign out' })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()

      fireEvent.click(screen.getByRole('link', { name: /Audit log/ }))
      expect(await screen.findByLabelText('Filter by tool')).toBeInTheDocument()
      expect(screen.getByLabelText('Decision')).toBeInTheDocument()
      expect(screen.getByLabelText('From')).toBeInTheDocument()
      expect(screen.getByLabelText('To')).toBeInTheDocument()

      cleanup()
      mount('/unknown-route')
      expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
      cleanup()
      mount('/verify-email?token=test-only')
      expect(await screen.findByRole('heading', { name: 'Already signed in' })).toBeInTheDocument()

      expect(errorSpy).not.toHaveBeenCalled()
      expect(warnSpy).not.toHaveBeenCalled()
    } finally {
      errorSpy.mockRestore()
      warnSpy.mockRestore()
    }
  })
  it('submits single-use email verification once under React.StrictMode and preserves Admin MFA enrollment', async () => {
    let verifyCalls = 0
    let setupCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/me') || target.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      if (target.endsWith('/auth/verify-email')) {
        verifyCalls += 1
        if (verifyCalls > 1) return Promise.resolve(json({ detail: 'Invalid request' }, 400))
        return Promise.resolve(json({
          message: 'Email verified. Complete Admin MFA enrollment to activate the bootstrap account.',
          admin_mfa_enrollment_token: 'strictmode-admin-enrollment-token-1234567890',
        }))
      }
      if (target.endsWith('/auth/admin/mfa/setup')) {
        setupCalls += 1
        return Promise.resolve(json({ totp_secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/strict' }))
      }
      return Promise.resolve(authResponse(target))
    })

    mountStrict('/verify-email?token=strictmode-verification-token-1234567890')
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    expect(screen.getByText('otpauth://totp/strict')).toBeInTheDocument()
    expect(verifyCalls).toBe(1)
    expect(setupCalls).toBe(1)

    fireEvent.change(screen.getByLabelText('Current six-digit code'), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up Admin MFA' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Admin account activated')
  })
  it('shows safe error for invalid token under StrictMode and ignores late responses after unmount', async () => {
    let verifyCalls = 0
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/me') || target.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      if (target.endsWith('/auth/verify-email')) {
        verifyCalls += 1
        return Promise.resolve(json({ detail: 'Invalid request' }, 400))
      }
      return Promise.resolve(authResponse(target))
    })

    mountStrict('/verify-email?token=expired-strictmode-token-1234567890')
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid request')
    expect(verifyCalls).toBe(1)
    cleanup()

    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    let resolvePendingVerify
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/me') || target.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      if (target.endsWith('/auth/verify-email')) {
        return new Promise((resolve) => { resolvePendingVerify = resolve })
      }
      return Promise.resolve(authResponse(target))
    })

    const view = mountStrict('/verify-email?token=unmount-strictmode-token-1234567890')
    await waitFor(() => expect(resolvePendingVerify).toBeTypeOf('function'))
    view.unmount()
    resolvePendingVerify(json({ message: 'Email verified.' }))
    await Promise.resolve()
    await Promise.resolve()
    expect(errorSpy).not.toHaveBeenCalled()
    errorSpy.mockRestore()
  })
  it('displays Permission Monitor branding across auth, loading, sidebar, dashboard, and document title', async () => {
    let resolveMe
    global.fetch = vi.fn((url) => {
      const target = String(url)
      if (target.endsWith('/auth/me')) {
        return new Promise((resolve) => { resolveMe = resolve })
      }
      if (target.endsWith('/auth/refresh')) return Promise.resolve(json({ detail: 'Unauthenticated' }, 401))
      return Promise.resolve(authResponse(target))
    })

    const loadingView = mount('/')
    expect(document.title).toBe('Permission Monitor')
    expect(screen.getByRole('heading', { name: 'Permission Monitor' })).toBeInTheDocument()
    expect(screen.queryByText(/Project 072/i)).not.toBeInTheDocument()
    resolveMe(json({ detail: 'Unauthenticated' }, 401))

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Permission Monitor' })).toBeInTheDocument()
    expect(screen.queryByText(/Project 072/i)).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Register' }))
    expect(screen.getByRole('heading', { name: 'Permission Monitor' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    fireEvent.click(screen.getByRole('button', { name: 'Admin MFA enrollment' }))
    expect(screen.getByRole('heading', { name: 'Permission Monitor' })).toBeInTheDocument()
    loadingView.unmount()

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin', 'analyst', 'approver', 'evaluator', 'auditor'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    await signIn('/')
    expect(document.title).toBe('Overview · Permission Monitor')
    const sidebar = document.querySelector('aside.sidebar')
    expect(sidebar).not.toBeNull()
    expect(sidebar.querySelector('.brand')).toHaveTextContent('Permission Monitor')
    expect(screen.queryByText(/Project 072/i)).not.toBeInTheDocument()
    expect(screen.getByText('PERMISSION MONITOR')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('link', { name: /Session Management/ }))
    await waitFor(() => expect(document.title).toBe('Session Management · Permission Monitor'))
  })
  it('renders independently scrollable sidebar navigation with all Admin items and accessible sign-out footer', async () => {
    const { readFileSync } = await import('node:fs')
    const { resolve } = await import('node:path')
    const stylesText = readFileSync(resolve(process.cwd(), 'src', 'styles.css'), 'utf8')
    const indexHtml = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8')

    expect(indexHtml).toContain('<title>Permission Monitor</title>')
    expect(stylesText).toContain('height:100vh;height:100dvh')
    expect(stylesText).toContain('.sidebar-nav{flex:1 1 auto;min-height:0;overflow-y:auto;overflow-x:hidden')
    expect(stylesText).toContain('.side-foot{flex-shrink:0')

    global.fetch = vi.fn((url) => Promise.resolve(
      String(url).endsWith('/auth/me')
        ? json({ id: 'u-admin', email: 'admin@gmail.test', username: 'admin@gmail.test', roles: ['admin', 'analyst', 'approver', 'evaluator', 'auditor'], csrf_token: 'csrf-test-token' })
        : authResponse(String(url)),
    ))
    await signIn('/')

    const sidebar = document.querySelector('aside.sidebar')
    const brand = sidebar.querySelector('.brand')
    const scrollRegion = screen.getByRole('region', { name: 'Sidebar navigation' })
    const footer = sidebar.querySelector('.side-foot')
    expect(brand).not.toBeNull()
    expect(scrollRegion).toHaveAttribute('tabindex', '0')
    expect(scrollRegion.className).toContain('sidebar-nav')
    expect(footer).not.toBeNull()

    const expectedLabels = [
      'Overview',
      'Run a task',
      'Approvals',
      'Audit log',
      'Test runs',
      'Before / after',
      'Reports',
      'MFA Recovery',
      'User Directory',
      'Role Management',
      'Session Management',
    ]
    for (const label of expectedLabels) {
      const link = screen.getByRole('link', { name: new RegExp(label) })
      expect(scrollRegion.contains(link)).toBe(true)
    }
    expect(footer.contains(screen.getByRole('button', { name: 'Sign out' }))).toBe(true)
  })
})
