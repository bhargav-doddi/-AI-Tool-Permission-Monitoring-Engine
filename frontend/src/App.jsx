import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api, clearClientCsrf, saveBlob, setUnauthorizedHandler } from './api/client'

const workspaceNav = [
  ['/', 'Overview', '◫', ['analyst', 'evaluator', 'auditor', 'approver', 'admin']],
  ['/tasks', 'Run a task', '⌁', ['analyst', 'admin']],
  ['/approvals', 'Approvals', '✓', ['approver', 'admin']],
  ['/audit', 'Audit log', '≋', ['analyst', 'auditor', 'approver', 'admin']],
  ['/evaluations', 'Test runs', '▤', ['evaluator', 'admin']],
  ['/comparison', 'Before / after', '⇄', ['evaluator', 'admin']],
  ['/reports', 'Reports', '↗', ['evaluator', 'admin']],
]
const accountNav = [
  ['/mfa-recovery', 'MFA Recovery', '🔑', null],
]
const adminNav = [
  ['/admin/users', 'User Directory', '⌖', ['admin']],
  ['/admin/roles', 'Role Management', '⛨', ['admin']],
  ['/admin/sessions', 'Session Management', '⏱', ['admin']],
]
const allNavItems = [...workspaceNav, ...accountNav, ...adminNav]
const hasAnyRole = (identity, allowedRoles) => !allowedRoles || Boolean(identity?.roles?.some((role) => allowedRoles.includes(role)))
const pretty = (value) => String(value ?? '—').replaceAll('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase())
const date = (value) => value ? new Date(value).toLocaleString() : '—'
const statusBadgeClass = (status) => {
  if (status === 'active') return 'decision decision-approved'
  if (status === 'suspended' || status === 'disabled' || status === 'rejected') return 'decision decision-rejected'
  return 'decision decision-pending'
}

function App() {
  const [identity, setIdentity] = useState(null)
  const [authLoading, setAuthLoading] = useState(true)
  const [refresh, setRefresh] = useState(0)
  const [signOutError, setSignOutError] = useState('')
  const location = useLocation()
  const navigate = useNavigate()
  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearClientCsrf()
      setIdentity(null)
    })
    return () => setUnauthorizedHandler(null)
  }, [])
  useEffect(() => {
    let live = true
    api.whoAmI()
      .then((me) => live && setIdentity(me))
      .catch(() => live && setIdentity(null))
      .finally(() => live && setAuthLoading(false))
    return () => { live = false }
  }, [])
  const healthState = useLoad(
    () => (identity ? api.health() : Promise.resolve(null)),
    [Boolean(identity), refresh],
  )
  const signOut = async () => {
    setSignOutError('')
    try {
      await api.logout()
      setIdentity(null)
    } catch (error) {
      console.error(`Sign out failed: ${error.message}`)
      setSignOutError(error.message || 'Sign out failed.')
    }
  }
  const handleSelfSessionRevoked = () => {
    clearClientCsrf()
    setSignOutError('')
    setIdentity(null)
    navigate('/', { replace: true })
  }
  const isAdmin = Boolean(identity?.roles?.includes('admin'))
  const visibleWorkspaceNav = workspaceNav.filter(([, , , roles]) => hasAnyRole(identity, roles))
  const currentCrumb = allNavItems.find(([to]) => to === location.pathname)?.[1]
    || (location.pathname.startsWith('/evaluations/') ? 'Run details' : null)
    || (location.pathname.startsWith('/reports/') ? 'Reports' : null)
    || (location.pathname === '/verify-email' ? 'Email verification' : 'Workspace')
  useEffect(() => {
    document.title = !authLoading && identity
      ? `${currentCrumb} · Permission Monitor`
      : 'Permission Monitor'
  }, [authLoading, identity, currentCrumb])
  if (authLoading) return <main className="login-shell"><div className="login-card"><div className="brand-mark">P</div><p className="eyebrow">SECURITY CONSOLE</p><h1>Permission Monitor</h1><p className="muted">Checking your secure session...</p></div></main>
  if (!identity) return <AuthScreen onAuthenticated={(user) => { setSignOutError(''); setIdentity(user) }} location={location} />
  const healthHealthy = !healthState.loading && !healthState.error
    && healthState.data?.status === 'ok' && healthState.data?.database === 'connected'
  const healthClass = healthState.loading ? 'mode-pill warn' : (healthHealthy ? 'mode-pill' : 'mode-pill error')
  const healthLabel = healthState.loading ? 'Checking API...' : (healthHealthy ? 'API connected' : 'API unavailable')
  return <div className="app-shell"><aside className="sidebar"><div className="brand"><div className="brand-mark">P</div><div><b>Permission Monitor</b><small>Security console</small></div></div><div className="sidebar-nav" tabIndex={0} role="region" aria-label="Sidebar navigation"><div className="side-label">WORKSPACE</div><nav aria-label="Workspace">{visibleWorkspaceNav.map(([to, label, icon]) => <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><span className="nav-icon">{icon}</span><span className="nav-label">{label}</span></NavLink>)}</nav><div className="side-label side-section">ACCOUNT</div><nav aria-label="Account">{accountNav.map(([to, label, icon]) => <NavLink key={to} to={to} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><span className="nav-icon">{icon}</span><span className="nav-label">{label}</span></NavLink>)}</nav>{isAdmin && <><div className="side-label side-section">ADMINISTRATION</div><nav aria-label="Administration">{adminNav.map(([to, label, icon]) => <NavLink key={to} to={to} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><span className="nav-icon">{icon}</span><span className="nav-label">{label}</span></NavLink>)}</nav></>}</div><div className="side-foot"><div className="safe-badge"><span/> SIMULATED TOOLS ONLY</div><div className="identity"><div className="avatar">{identity.username?.slice(0,1)?.toUpperCase() || 'U'}</div><div className="identity-text"><b>{identity.email || identity.username}</b><small>{identity.roles?.map(pretty).join(' · ')}</small></div><button className="icon-button" onClick={signOut} title="Sign out" aria-label="Sign out">↪</button></div></div></aside><div className="main-column"><header className="topbar"><div><span className="crumb">Security operations</span><span className="slash">/</span><b>{currentCrumb}</b></div><div className="top-actions"><span className={healthClass} role="status"><span/> {healthLabel}</span><button type="button" className="button small subtle mobile-signout" onClick={signOut} aria-label="Account sign out">Sign out</button><button className="icon-button refresh" aria-label="Refresh current view" title="Refresh" onClick={() => setRefresh((n) => n + 1)}>↻</button></div></header><main className="content">{signOutError && <p className="error" role="alert">{signOutError}</p>}<Routes><Route path="/" element={<RequireRoles identity={identity} allowedRoles={['analyst', 'evaluator', 'auditor', 'approver', 'admin']}><Dashboard refresh={refresh} healthState={healthState} identity={identity}/></RequireRoles>}/><Route path="/tasks" element={<RequireRoles identity={identity} allowedRoles={['analyst', 'admin']}><Tasks refresh={refresh} onChange={() => setRefresh((n)=>n+1)}/></RequireRoles>}/><Route path="/approvals" element={<RequireRoles identity={identity} allowedRoles={['approver', 'admin']}><Approvals refresh={refresh} identity={identity} onChange={() => setRefresh((n)=>n+1)}/></RequireRoles>}/><Route path="/audit" element={<RequireRoles identity={identity} allowedRoles={['analyst', 'auditor', 'approver', 'admin']}><Audit refresh={refresh}/></RequireRoles>}/><Route path="/evaluations" element={<RequireRoles identity={identity} allowedRoles={['evaluator', 'admin']}><Evaluations refresh={refresh} onChange={() => setRefresh((n)=>n+1)}/></RequireRoles>}/><Route path="/evaluations/:runId" element={<RequireRoles identity={identity} allowedRoles={['evaluator', 'admin']}><EvaluationDetails refresh={refresh}/></RequireRoles>}/><Route path="/comparison" element={<RequireRoles identity={identity} allowedRoles={['evaluator', 'admin']}><Comparison refresh={refresh}/></RequireRoles>}/><Route path="/reports" element={<RequireRoles identity={identity} allowedRoles={['evaluator', 'admin']}><Reports refresh={refresh}/></RequireRoles>}/><Route path="/reports/:runId" element={<RequireRoles identity={identity} allowedRoles={['evaluator', 'admin']}><Reports refresh={refresh}/></RequireRoles>}/><Route path="/admin/users" element={<RequireAdmin identity={identity}><AdminUsers refresh={refresh} identity={identity} onChange={() => setRefresh((n)=>n+1)} onSelfSessionRevoked={handleSelfSessionRevoked}/></RequireAdmin>}/><Route path="/admin/roles" element={<RequireAdmin identity={identity}><RoleManagement refresh={refresh} identity={identity} onChange={() => setRefresh((n)=>n+1)}/></RequireAdmin>}/><Route path="/admin/sessions" element={<RequireAdmin identity={identity}><SessionManagement refresh={refresh} identity={identity} onChange={() => setRefresh((n)=>n+1)} onSelfSessionRevoked={handleSelfSessionRevoked}/></RequireAdmin>}/><Route path="/mfa-recovery" element={<MfaRecovery refresh={refresh} onChange={() => setRefresh((n)=>n+1)}/>}/> <Route path="/verify-email" element={<VerifyEmailNotice/>}/> <Route path="/reset-password" element={<Navigate to="/" replace />}/> <Route path="/admin-mfa" element={<Navigate to="/" replace />}/> <Route path="*" element={<NotFoundScreen/>}/></Routes></main></div></div>
}

function AuthScreen({ onAuthenticated, location }) {
  const navigate = useNavigate()
  const initialQuery = new URLSearchParams(location.search)
  const initialHash = new URLSearchParams(location.hash.replace(/^#/, ''))
  const [view, setView] = useState(() => {
    if (location.pathname === '/reset-password') return 'reset'
    if (location.pathname === '/admin-mfa') return 'admin-mfa'
    return 'login'
  }), [message, setMessage] = useState(''), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const query = new URLSearchParams(location.search)
  const verificationToken = query.get('verify_token') || (location.pathname === '/verify-email' ? query.get('token') : null)
  const [adminEnrollment, setAdminEnrollment] = useState('')
  const [enrollmentInput, setEnrollmentInput] = useState('')
  const [totpSecret, setTotpSecret] = useState('')
  const [otpauthUri, setOtpauthUri] = useState('')
  const [useRecoveryCode, setUseRecoveryCode] = useState(false)
  const verificationAttemptRef = useRef({ token: '', promise: null })
  const verificationGenerationRef = useRef(0)
  const clearMfaState = () => {
    verificationGenerationRef.current += 1
    setAdminEnrollment('')
    setEnrollmentInput('')
    setTotpSecret('')
    setOtpauthUri('')
  }
  const resetToken = initialQuery.get('reset_token') || (location.pathname === '/reset-password' ? initialQuery.get('token') : null) || initialHash.get('reset_token') || initialHash.get('token')
  useEffect(() => {
    if (!verificationToken) return undefined
    let active = true
    const generation = verificationGenerationRef.current + 1
    verificationGenerationRef.current = generation
    if (verificationAttemptRef.current.token !== verificationToken) {
      const requestPromise = (async () => {
        const result = await api.verifyEmail(verificationToken)
        if (!result.admin_mfa_enrollment_token) {
          return { result, setup: null }
        }
        const setup = await api.adminMfaSetup(result.admin_mfa_enrollment_token)
        return { result, setup }
      })()
      verificationAttemptRef.current = { token: verificationToken, promise: requestPromise }
    }
    setBusy(true)
    setError('')
    verificationAttemptRef.current.promise.then(({ result, setup }) => {
      if (!active || verificationGenerationRef.current !== generation) return
      setMessage(result.message)
      if (result.admin_mfa_enrollment_token && setup) {
        setAdminEnrollment(result.admin_mfa_enrollment_token)
        setTotpSecret(setup.totp_secret)
        setOtpauthUri(setup.otpauth_uri || '')
        setView('admin-mfa')
      }
    }).catch((e) => {
      if (!active || verificationGenerationRef.current !== generation) return
      clearMfaState()
      setError(e.message)
    }).finally(() => {
      if (active && verificationGenerationRef.current === generation) {
        setBusy(false)
      }
    })
    return () => {
      active = false
    }
  }, [verificationToken])
  async function submit(event) {
    event.preventDefault(); setBusy(true); setError(''); setMessage('')
    const form = new FormData(event.currentTarget)
    try {
      if (view === 'login') {
        const payload = useRecoveryCode
          ? { email: form.get('email'), password: form.get('password'), recovery_code: String(form.get('recovery_code') || '').trim() || null }
          : { email: form.get('email'), password: form.get('password'), totp_code: form.get('totp_code') || null }
        const result = await api.login(payload)
        onAuthenticated(result.user)
        navigate('/', { replace: true })
      } else if (view === 'register') setMessage((await api.register({ email: form.get('email'), password: form.get('password') })).message)
      else if (view === 'forgot') setMessage((await api.forgotPassword(form.get('email'))).message)
      else if (view === 'admin-mfa' && !totpSecret) {
        const token = enrollmentInput.trim()
        const setup = await api.adminMfaSetup(token)
        setAdminEnrollment(token)
        setEnrollmentInput('')
        setTotpSecret(setup.totp_secret)
        setOtpauthUri(setup.otpauth_uri || '')
        setMessage('Authenticator secret generated. Add it to your authenticator app, then enter the six-digit code.')
      } else if (view === 'admin-mfa') {
        const result = await api.adminMfaConfirm(adminEnrollment, form.get('totp_code'))
        clearMfaState()
        setView('login')
        setMessage(`${result.message} Sign in with your Admin email, password, and a fresh six-digit code.`)
      } else setMessage((await api.resetPassword(form.get('token') || resetToken, form.get('password'))).message)
    } catch (e) {
      if (view === 'admin-mfa') clearMfaState()
      setError(e.message)
    } finally { setBusy(false) }
  }
  const labels = {
    login: ['Sign in', 'Use your registered email and application password.'],
    register: ['Create account', 'Email verification and administrator approval are both required.'],
    forgot: ['Recover account', 'If the account exists, reset instructions will be sent.'],
    reset: ['Choose a new password', 'Reset links expire and can be used once.'],
    'admin-mfa': totpSecret
      ? ['Set up Admin MFA', 'Add this secret or otpauth URI to an authenticator app, then enter its current six-digit code.']
      : ['Set up Admin MFA', 'Enter the single-use Admin MFA enrollment token provided by the local operator.'],
  }
  return <main className="login-shell"><div className="login-card"><div className="brand-mark">P</div><p className="eyebrow">SECURITY CONSOLE</p><h1>Permission Monitor</h1><h2>{labels[view][0]}</h2><p className="muted">{labels[view][1]}</p><form onSubmit={submit} className="stack-form">
    {view !== 'reset' && view !== 'admin-mfa' && <label>Email<input name="email" type="email" autoComplete="email" required maxLength="254"/></label>}
    {(view === 'login' || view === 'register') && <label>Password<input name="password" type="password" autoComplete={view === 'login' ? 'current-password' : 'new-password'} required minLength={view === 'register' ? 12 : 1} maxLength="256"/></label>}
    {view === 'login' && !useRecoveryCode && <label>Admin TOTP code (Admins only)<input name="totp_code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" autoComplete="one-time-code"/></label>}
    {view === 'login' && useRecoveryCode && <label>Recovery code<input name="recovery_code" type="text" autoComplete="off" minLength="16" maxLength="32" placeholder="XXXX-XXXX-XXXX-XXXX" required/></label>}
    {view === 'login' && <button type="button" className="button ghost" onClick={() => { setUseRecoveryCode((v) => !v); setError(''); setMessage('') }}>{useRecoveryCode ? 'Use authenticator TOTP code' : 'Use a recovery code instead'}</button>}
    {view === 'admin-mfa' && !totpSecret && <label>Enrollment token<input name="enrollment_token" type="password" autoComplete="off" value={enrollmentInput} onChange={(e) => setEnrollmentInput(e.target.value)} required minLength="32" maxLength="2048"/></label>}
    {view === 'admin-mfa' && totpSecret && <><div className="notice"><b>1. Configure authenticator app</b><p>Manual secret (Base32): <code style={{ wordBreak: 'break-all' }}>{totpSecret}</code></p>{otpauthUri && <p>Authenticator URI (<code>SHA1 · 6 digits · 30s</code>): <code style={{ wordBreak: 'break-all' }}>{otpauthUri}</code></p>}</div><label>Current six-digit code<input name="totp_code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" autoComplete="one-time-code" required/></label></>}
    {view === 'reset' && <><label>Reset token<input name="token" defaultValue={resetToken || ''} required minLength="32"/></label><label>New password<input name="password" type="password" autoComplete="new-password" required minLength="12" maxLength="256"/></label></>}
    <button className="button primary full" disabled={busy}>{busy ? 'Please wait...' : (view === 'admin-mfa' && !totpSecret ? 'Continue MFA setup' : labels[view][0])}</button>
  </form>{error && <p className="error" role="alert">{error}</p>}{message && <p className="inline-message" role="status">{message}</p>}<div className="auth-links">{view !== 'login' && <button type="button" className="button ghost" onClick={() => { clearMfaState(); setView('login'); setError(''); setMessage('') }}>Sign in</button>}{view === 'login' && <><button type="button" className="button ghost" onClick={() => { setView('register'); setError(''); setMessage('') }}>Register</button><button type="button" className="button ghost" onClick={() => { setView('forgot'); setError(''); setMessage('') }}>Forgot password?</button><button type="button" className="button ghost" onClick={() => { clearMfaState(); setView('admin-mfa'); setError(''); setMessage('') }}>Admin MFA enrollment</button></>}{view === 'forgot' && <button type="button" className="button ghost" onClick={() => { setView('reset'); setError(''); setMessage('') }}>I have a reset token</button>}</div><p className="micro">Session credentials are held in secure HttpOnly cookies.</p></div></main>
}

function AdminUsers({ refresh, identity, onChange, onSelfSessionRevoked }) {
  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [page, setPage] = useState(1)
  const [selectedId, setSelectedId] = useState('')
  const [selectedRole, setSelectedRole] = useState('')
  const [enrollmentToken, setEnrollmentToken] = useState('')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => () => setEnrollmentToken(''), [])

  const directoryParams = new URLSearchParams({ page: String(page), page_size: '10' })
  if (search.trim()) directoryParams.set('search', search.trim())
  if (statusFilter) directoryParams.set('status', statusFilter)
  if (roleFilter) directoryParams.set('role', roleFilter)

  const pendingState = useLoad(api.pendingUsers, [refresh])
  const directoryState = useLoad(() => api.adminUsers(`?${directoryParams.toString()}`), [page, search, statusFilter, roleFilter, refresh])
  const detailState = useLoad(() => selectedId ? api.adminUserDetail(selectedId) : Promise.resolve(null), [selectedId, refresh])

  const pendingUsers = pendingState.data?.items || []
  const users = directoryState.data?.items || []
  const totalPages = directoryState.data?.total_pages || 1
  const availableRoles = detailState.data?.available_roles || directoryState.data?.available_roles || ['analyst', 'approver', 'auditor', 'evaluator', 'admin']
  const detail = detailState.data
  const unassignedRoles = detail ? availableRoles.filter((role) => !detail.roles?.includes(role)) : []

  useEffect(() => {
    setSelectedRole(unassignedRoles[0] || '')
  }, [selectedId, detail?.roles?.join(',')])

  async function runAction(confirmText, fn, successMessage, { invalidatesOwnSession = false } = {}) {
    if (confirmText && !window.confirm(confirmText)) return
    setBusy(true); setActionError(''); setMessage('')
    try {
      const result = await fn()
      if (invalidatesOwnSession) {
        onSelfSessionRevoked?.()
        return
      }
      setEnrollmentToken(result?.admin_mfa_enrollment_token || '')
      setMessage(typeof successMessage === 'function' ? successMessage(result) : successMessage)
      onChange()
    } catch (e) {
      setEnrollmentToken('')
      setActionError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const selectUser = (id) => {
    setSelectedId(id)
    setEnrollmentToken('')
    setMessage('')
    setActionError('')
  }

  return <>
    <PageHeading eyebrow="IDENTITY ADMINISTRATION" title="User directory & roles" description="Manage registered accounts, role assignments, lifecycle status, and active sessions."/>
    {message && <p className="inline-message" role="status">{message}</p>}
    {actionError && <p className="error" role="alert">{actionError}</p>}
    <AdminEnrollmentBanner token={enrollmentToken} onClear={() => setEnrollmentToken('')}/>

    <Panel title="Pending account approvals" subtitle="Verified applicants awaiting initial administrator approval">
      <StateView loading={pendingState.loading} error={pendingState.error} empty={!pendingUsers.length}>
        <DataTable columns={['Email', 'Registered', 'Decision']} rows={pendingUsers.map((user) => [
          user.email,
          date(user.created_at),
          <div className="row-actions">
            <button disabled={busy} className="button small primary" onClick={() => runAction(`Approve account ${user.email}?`, () => api.approveUser(user.id), 'Account approval recorded.')}>Approve</button>
            <button disabled={busy} className="button small subtle" onClick={() => runAction(`Reject account ${user.email}?`, () => api.rejectUser(user.id), 'Account rejection recorded.')}>Reject</button>
          </div>
        ])}/>
      </StateView>
    </Panel>

    <div className="section-gap">
      <Panel title="Registered user directory" subtitle={`${directoryState.data?.total ?? users.length} matching accounts · Page ${page} of ${totalPages}`}>
        <form className="filter-bar" onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(searchInput) }}>
          <label htmlFor="dir-search">Email</label>
          <input id="dir-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} placeholder="Search by email"/>
          <label htmlFor="dir-status">Status</label>
          <select id="dir-status" value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value) }}>
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="pending_admin_approval">Pending approval</option>
            <option value="pending_admin_mfa">Pending Admin MFA</option>
            <option value="pending_email_verification">Pending email verification</option>
            <option value="suspended">Suspended</option>
            <option value="disabled">Disabled</option>
            <option value="rejected">Rejected</option>
          </select>
          <label htmlFor="dir-role">Role</label>
          <select id="dir-role" value={roleFilter} onChange={(e) => { setPage(1); setRoleFilter(e.target.value) }}>
            <option value="">All roles</option>
            {availableRoles.map((role) => <option key={role} value={role}>{pretty(role)}</option>)}
          </select>
          <button className="button subtle" type="submit">Apply filter</button>
          <button className="button ghost" type="button" onClick={() => { setSearchInput(''); setSearch(''); setStatusFilter(''); setRoleFilter(''); setPage(1) }}>Clear</button>
        </form>
        <StateView loading={directoryState.loading} error={directoryState.error} empty={!users.length}>
          <DataTable columns={['Email', 'Status', 'Roles', 'Checks', 'Created', 'Last login', 'Actions']} rows={users.map((u) => [
            u.email || u.username,
            <span className={statusBadgeClass(u.account_status)}>{pretty(u.account_status)}</span>,
            (u.roles || []).map(pretty).join(', ') || 'None',
            `${u.email_verified ? 'Verified' : 'Unverified'} · ${u.admin_approved ? 'Approved' : 'Unapproved'} · ${u.mfa_enabled ? 'MFA' : 'No MFA'}`,
            date(u.created_at),
            date(u.last_login_at),
            <button type="button" className="button small subtle" onClick={() => selectUser(u.id)}>{selectedId === u.id ? 'Selected' : 'Manage'}</button>,
          ])}/>
          <div className="filter-bar">
            <button type="button" className="button small subtle" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
            <span className="muted">Page {page} of {totalPages}</span>
            <button type="button" className="button small subtle" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </StateView>
      </Panel>
    </div>

    {selectedId && <div className="section-gap">
      <Panel title={detail ? `User details · ${detail.email || detail.username}` : 'User details'} subtitle="Account lifecycle, RBAC role assignments, and session revocation" action={<button type="button" className="button small ghost" onClick={() => selectUser('')}>Close</button>}>
        <StateView loading={detailState.loading} error={detailState.error}>
          {detail && <>
            <div className="stats-grid compact">
              <Stat label="Status" value={pretty(detail.account_status)} detail={detail.id === identity?.id ? 'Current administrator' : `${detail.active_sessions_count} active sessions`}/>
              <Stat label="Verification & MFA" value={detail.mfa_enabled ? 'MFA enabled' : 'No MFA'} detail={`Email: ${date(detail.email_verified_at)} · Approved: ${date(detail.admin_approved_at)}`}/>
              <Stat label="Activity" value={date(detail.last_login_at)} detail={`Created: ${date(detail.created_at)}`}/>
            </div>

            <div className="dashboard-grid" style={{ padding: '0 18px 18px' }}>
              <div>
                <h3>Lifecycle controls</h3>
                <div className="row-actions" style={{ flexWrap: 'wrap', marginBottom: '12px' }}>
                  {detail.account_status === 'active' && detail.id !== identity?.id && <>
                    <button type="button" disabled={busy} className="button small subtle" onClick={() => runAction(`Suspend ${detail.email} and revoke all active sessions?`, () => api.updateUserStatus(detail.id, 'suspended'), 'Account suspended and all sessions revoked.')}>Suspend account</button>
                    <button type="button" disabled={busy} className="button small subtle" onClick={() => runAction(`Disable ${detail.email} and revoke all active sessions?`, () => api.updateUserStatus(detail.id, 'disabled'), 'Account disabled and all sessions revoked.')}>Disable account</button>
                  </>}
                  {(detail.account_status === 'suspended' || detail.account_status === 'disabled') && detail.id !== identity?.id && (
                    <button type="button" disabled={busy} className="button small primary" onClick={() => runAction(`Reactivate ${detail.email}? Previously revoked sessions remain revoked.`, () => api.updateUserStatus(detail.id, 'active'), 'Account reactivated.')}>Reactivate account</button>
                  )}
                  {detail.account_status === 'pending_admin_mfa' && (
                    <button type="button" disabled={busy} className="button small primary" onClick={() => runAction(`Issue a new single-use Admin MFA enrollment token for ${detail.email}?`, () => api.issueAdminMfaEnrollment(detail.id), 'Single-use Admin MFA enrollment token issued.')}>Issue MFA enrollment token</button>
                  )}
                </div>

                <h3>Assigned roles</h3>
                <div className="row-actions" style={{ flexWrap: 'wrap', marginBottom: '10px' }}>
                  {(detail.roles || []).map((role) => (
                    <button
                      key={role}
                      type="button"
                      disabled={busy || (role === 'admin' && detail.id === identity?.id)}
                      className="button small subtle"
                      onClick={() => runAction(
                        `Revoke role "${pretty(role)}" from ${detail.email}?`,
                        () => api.revokeUserRole(detail.id, role),
                        `Role ${role} revoked.`,
                      )}
                    >
                      {pretty(role)} ×
                    </button>
                  ))}
                </div>
                {unassignedRoles.length > 0 && <div className="row-actions">
                  <select aria-label="Grant role" value={selectedRole} onChange={(e) => setSelectedRole(e.target.value)}>
                    {unassignedRoles.map((role) => <option key={role} value={role}>{pretty(role)}</option>)}
                  </select>
                  <button
                    type="button"
                    disabled={busy || !selectedRole}
                    className="button small primary"
                    onClick={() => runAction(
                      selectedRole === 'admin'
                        ? `Grant Admin role to ${detail.email}? Non-MFA users will enter pending_admin_mfa, lose active sessions, and must complete TOTP MFA enrollment.`
                        : `Grant role "${pretty(selectedRole)}" to ${detail.email}?`,
                      () => api.grantUserRole(detail.id, selectedRole),
                      (res) => res?.pending_admin_mfa
                        ? 'Admin role granted. Account is now pending_admin_mfa until TOTP enrollment completes.'
                        : `Role ${selectedRole} granted.`,
                    )}
                  >
                    Grant role
                  </button>
                </div>}
              </div>

              <div>
                <div className="row-actions" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3>Sessions ({detail.sessions?.length || 0})</h3>
                  <button
                    type="button"
                    disabled={busy || !detail.sessions?.some((s) => s.active)}
                    className="button small subtle"
                    onClick={() => runAction(
                      `Revoke ALL sessions for ${detail.email}?`,
                      () => api.revokeAllUserSessions(detail.id),
                      'All user sessions revoked.',
                      { invalidatesOwnSession: detail.id === identity?.id },
                    )}
                  >
                    Revoke all sessions
                  </button>
                </div>
                <DataTable
                  columns={['Created', 'Expires', 'Status', 'Action']}
                  empty="No sessions recorded"
                  rows={(detail.sessions || []).map((sess) => [
                    date(sess.created_at),
                    date(sess.expires_at),
                    `${sess.active ? 'Active' : 'Revoked'}${sess.is_current_session ? ' (current)' : ''}${sess.revoked_reason ? ` · ${sess.revoked_reason}` : ''}`,
                    sess.active
                      ? <button
                          type="button"
                          disabled={busy}
                          className="button small subtle"
                          onClick={() => runAction(
                            `Revoke this session for ${detail.email}?`,
                            () => api.revokeUserSession(detail.id, sess.session_id),
                            'Session revoked.',
                            { invalidatesOwnSession: detail.id === identity?.id && Boolean(sess.is_current_session) },
                          )}
                        >
                          Revoke
                        </button>
                      : '—',
                  ])}
                />
              </div>
            </div>
          </>}
        </StateView>
      </Panel>
    </div>}
  </>
}
function RequireRoles({ identity, allowedRoles, children }) {
  if (!hasAnyRole(identity, allowedRoles)) {
    return <>
      <PageHeading eyebrow="ACCESS CONTROL" title="Restricted area" description="Additional role permissions are required for this view."/>
      <Panel title="Access denied">
        <div className="state-view error" role="alert">
          <b>Insufficient permissions</b>
          <span>Your account does not hold the required role ({allowedRoles.map(pretty).join(' or ')}) to open this page.</span>
          <Link className="button small subtle" to="/">Return to overview</Link>
        </div>
      </Panel>
    </>
  }
  return children
}
function RequireAdmin({ identity, children }) {
  if (!identity?.roles?.includes('admin')) {
    return <>
      <PageHeading eyebrow="ACCESS CONTROL" title="Restricted area" description="Administrator privileges are required for this view."/>
      <Panel title="Access denied">
        <div className="state-view error" role="alert">
          <b>Administrator access required</b>
          <span>Only users holding the Admin role can view or manage accounts, roles, and sessions.</span>
          <Link className="button small subtle" to="/">Return to overview</Link>
        </div>
      </Panel>
    </>
  }
  return children
}
function VerifyEmailNotice() {
  const location = useLocation()
  const token = new URLSearchParams(location.search).get('token')
  if (!token) return <Navigate to="/" replace />
  return <>
    <PageHeading eyebrow="ACCOUNT VERIFICATION" title="Email verification" description="Manage your verification status."/>
    <Panel title="Already signed in">
      <div className="notice" role="status">
        <b>Active session detected</b>
        <p>Sign out before verifying a different account&apos;s email verification link.</p>
      </div>
      <div style={{ padding: '0 18px 18px' }}>
        <Link className="button small subtle" to="/">Return to overview</Link>
      </div>
    </Panel>
  </>
}
function NotFoundScreen() {
  return <>
    <PageHeading eyebrow="NAVIGATION" title="Page not found" description="The requested route does not exist in this workspace."/>
    <Panel title="Route unavailable">
      <div className="state-view">
        <b>Nothing matches this URL</b>
        <span>Use the workspace navigation or return to the overview page.</span>
        <Link className="button small primary" to="/">Return to overview</Link>
      </div>
    </Panel>
  </>
}
function AdminEnrollmentBanner({ token, onClear }) {
  if (!token) return null
  return <div className="notice" role="status">
    <b>Single-use Admin MFA enrollment token</b>
    <p>Share this token securely with the promoted Admin to complete TOTP enrollment at /admin-mfa. It is shown once in memory and expires in 10 minutes.</p>
    <pre className="json-preview">{token}</pre>
    <button type="button" className="button subtle" onClick={onClear}>Clear token from view</button>
  </div>
}
function RoleManagement({ refresh, identity, onChange }) {
  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [page, setPage] = useState(1)
  const [pendingRoles, setPendingRoles] = useState({})
  const [enrollmentToken, setEnrollmentToken] = useState('')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => () => setEnrollmentToken(''), [])

  const params = new URLSearchParams({ page: String(page), page_size: '10' })
  if (search.trim()) params.set('search', search.trim())
  if (roleFilter) params.set('role', roleFilter)

  const directoryState = useLoad(() => api.adminUsers(`?${params.toString()}`), [page, search, roleFilter, refresh])
  const users = directoryState.data?.items || []
  const totalPages = directoryState.data?.total_pages || 1
  const availableRoles = directoryState.data?.available_roles || ['analyst', 'approver', 'auditor', 'evaluator', 'admin']

  async function mutate(confirmText, fn, successMessage) {
    if (confirmText && !window.confirm(confirmText)) return
    setBusy(true); setActionError(''); setMessage('')
    try {
      const result = await fn()
      setEnrollmentToken(result?.admin_mfa_enrollment_token || '')
      setMessage(typeof successMessage === 'function' ? successMessage(result) : successMessage)
      onChange()
    } catch (e) {
      setEnrollmentToken('')
      setActionError(e.message)
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageHeading eyebrow="IDENTITY ADMINISTRATION" title="Role Management" description="Review assigned RBAC roles, grant least-privilege capabilities, and revoke excess access."/>
    {message && <p className="inline-message" role="status">{message}</p>}
    {actionError && <p className="error" role="alert">{actionError}</p>}
    <AdminEnrollmentBanner token={enrollmentToken} onClear={() => setEnrollmentToken('')}/>

    <Panel title="User role assignments" subtitle={`${directoryState.data?.total ?? users.length} matching accounts · Page ${page} of ${totalPages}`}>
      <form className="filter-bar" onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(searchInput) }}>
        <label htmlFor="roles-search">Email</label>
        <input id="roles-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} placeholder="Search by email"/>
        <label htmlFor="roles-filter">Role</label>
        <select id="roles-filter" value={roleFilter} onChange={(e) => { setPage(1); setRoleFilter(e.target.value) }}>
          <option value="">All roles</option>
          {availableRoles.map((role) => <option key={role} value={role}>{pretty(role)}</option>)}
        </select>
        <button className="button subtle" type="submit">Apply filter</button>
        <button className="button ghost" type="button" onClick={() => { setSearchInput(''); setSearch(''); setRoleFilter(''); setPage(1) }}>Clear</button>
      </form>
      <StateView loading={directoryState.loading} error={directoryState.error} empty={!users.length}>
        <DataTable
          columns={['Email', 'Status', 'MFA', 'Assigned roles', 'Grant role']}
          rows={users.map((u) => {
            const unassigned = availableRoles.filter((role) => !u.roles?.includes(role))
            const chosenRole = unassigned.includes(pendingRoles[u.id]) ? pendingRoles[u.id] : (unassigned[0] || '')
            return [
              u.email || u.username,
              <span className={statusBadgeClass(u.account_status)}>{pretty(u.account_status)}</span>,
              u.mfa_enabled ? 'Enabled' : 'Not enabled',
              <div className="row-actions" style={{ flexWrap: 'wrap' }}>
                {(u.roles || []).map((role) => (
                  <button
                    key={role}
                    type="button"
                    disabled={busy || (role === 'admin' && u.id === identity?.id)}
                    className="button small subtle"
                    onClick={() => mutate(
                      `Revoke role "${pretty(role)}" from ${u.email || u.username}?`,
                      () => api.revokeUserRole(u.id, role),
                      `Role ${role} revoked.`,
                    )}
                  >
                    {pretty(role)} ×
                  </button>
                ))}
                {u.account_status === 'pending_admin_mfa' && (
                  <button
                    type="button"
                    disabled={busy}
                    className="button small primary"
                    onClick={() => mutate(
                      `Issue a new single-use Admin MFA enrollment token for ${u.email || u.username}?`,
                      () => api.issueAdminMfaEnrollment(u.id),
                      'Single-use Admin MFA enrollment token issued.',
                    )}
                  >
                    Issue MFA token
                  </button>
                )}
              </div>,
              unassigned.length > 0 ? <div className="row-actions">
                <select
                  aria-label={`Select role for ${u.email || u.username}`}
                  value={chosenRole}
                  onChange={(e) => setPendingRoles((prev) => ({ ...prev, [u.id]: e.target.value }))}
                >
                  {unassigned.map((role) => <option key={role} value={role}>{pretty(role)}</option>)}
                </select>
                <button
                  type="button"
                  disabled={busy || !chosenRole}
                  className="button small primary"
                  onClick={() => mutate(
                    chosenRole === 'admin'
                      ? `Grant Admin role to ${u.email || u.username}? Non-MFA users will enter pending_admin_mfa and lose active sessions until TOTP MFA enrollment completes.`
                      : `Grant role "${pretty(chosenRole)}" to ${u.email || u.username}?`,
                    () => api.grantUserRole(u.id, chosenRole),
                    (res) => res?.pending_admin_mfa
                      ? 'Admin role granted. Account is now pending_admin_mfa until TOTP enrollment completes.'
                      : `Role ${chosenRole} granted.`,
                  )}
                >
                  Grant
                </button>
              </div> : 'All roles assigned',
            ]
          })}
        />
        <div className="filter-bar">
          <button type="button" className="button small subtle" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
          <span className="muted">Page {page} of {totalPages}</span>
          <button type="button" className="button small subtle" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
        </div>
      </StateView>
    </Panel>
  </>
}
function SessionManagement({ refresh, identity, onChange, onSelfSessionRevoked }) {
  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [selectedId, setSelectedId] = useState('')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)

  const params = new URLSearchParams({ page: String(page), page_size: '10' })
  if (search.trim()) params.set('search', search.trim())

  const directoryState = useLoad(() => api.adminUsers(`?${params.toString()}`), [page, search, refresh])
  const users = directoryState.data?.items || []
  const totalPages = directoryState.data?.total_pages || 1
  const activeUserId = selectedId || users[0]?.id || ''
  const selectedUser = users.find((u) => u.id === activeUserId) || null
  const sessionsState = useLoad(
    () => activeUserId ? api.userSessions(activeUserId) : Promise.resolve({ items: [] }),
    [activeUserId, refresh],
  )
  const sessions = sessionsState.data?.items || []

  async function runSessionAction(confirmText, fn, successMessage, { invalidatesOwnSession = false } = {}) {
    if (confirmText && !window.confirm(confirmText)) return
    setBusy(true); setActionError(''); setMessage('')
    try {
      await fn()
      if (invalidatesOwnSession) {
        onSelfSessionRevoked?.()
        return
      }
      setMessage(successMessage)
      onChange()
    } catch (e) {
      setActionError(e.message)
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageHeading eyebrow="IDENTITY ADMINISTRATION" title="Session Management" description="Inspect active user sessions and immediately revoke individual or all refresh-backed sessions."/>
    {message && <p className="inline-message" role="status">{message}</p>}
    {actionError && <p className="error" role="alert">{actionError}</p>}

    <div className="dashboard-grid">
      <Panel title="Registered users" subtitle={`${directoryState.data?.total ?? users.length} matching accounts · Page ${page} of ${totalPages}`}>
        <form className="filter-bar" onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(searchInput) }}>
          <label htmlFor="sessions-search">Email</label>
          <input id="sessions-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} placeholder="Search by email"/>
          <button className="button subtle" type="submit">Apply filter</button>
          <button className="button ghost" type="button" onClick={() => { setSearchInput(''); setSearch(''); setPage(1) }}>Clear</button>
        </form>
        <StateView loading={directoryState.loading} error={directoryState.error} empty={!users.length}>
          <DataTable
            columns={['Email', 'Status', 'Active sessions', 'Last login', 'Select']}
            rows={users.map((u) => [
              u.email || u.username,
              <span className={statusBadgeClass(u.account_status)}>{pretty(u.account_status)}</span>,
              u.active_sessions_count,
              date(u.last_login_at),
              <button
                type="button"
                className="button small subtle"
                onClick={() => { setSelectedId(u.id); setMessage(''); setActionError('') }}
              >
                {activeUserId === u.id ? 'Selected' : 'View sessions'}
              </button>,
            ])}
          />
          <div className="filter-bar">
            <button type="button" className="button small subtle" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
            <span className="muted">Page {page} of {totalPages}</span>
            <button type="button" className="button small subtle" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </StateView>
      </Panel>

      <Panel
        title={selectedUser ? `Sessions · ${selectedUser.email || selectedUser.username}` : 'User sessions'}
        subtitle="Active and historical session metadata"
        action={activeUserId && <button
          type="button"
          disabled={busy || !sessions.some((s) => s.active)}
          className="button small subtle"
          onClick={() => runSessionAction(
            `Revoke ALL sessions for ${selectedUser?.email || activeUserId}?`,
            () => api.revokeAllUserSessions(activeUserId),
            'All user sessions revoked.',
            { invalidatesOwnSession: activeUserId === identity?.id },
          )}
        >
          Revoke all sessions
        </button>}
      >
        <StateView loading={sessionsState.loading} error={sessionsState.error} empty={!sessions.length}>
          <DataTable
            columns={['Session', 'Created', 'Expires', 'Status', 'Action']}
            empty="No sessions recorded for this account"
            rows={sessions.map((sess) => [
              <code className="hash">{sess.session_id?.slice(0, 12)}</code>,
              date(sess.created_at),
              date(sess.expires_at),
              `${sess.active ? 'Active' : 'Revoked'}${sess.is_current_session ? ' (current)' : ''}${sess.revoked_reason ? ` · ${sess.revoked_reason}` : ''}`,
              sess.active
                ? <button
                    type="button"
                    disabled={busy}
                    className="button small subtle"
                    onClick={() => runSessionAction(
                      `Revoke session ${sess.session_id?.slice(0, 12)} for ${selectedUser?.email || activeUserId}?`,
                      () => api.revokeUserSession(activeUserId, sess.session_id),
                      'Session revoked.',
                      { invalidatesOwnSession: activeUserId === identity?.id && Boolean(sess.is_current_session) },
                    )}
                  >
                    Revoke
                  </button>
                : '—',
            ])}
          />
        </StateView>
      </Panel>
    </div>
  </>
}
function MfaRecovery({ refresh, onChange }) {
  const { data, loading, error } = useLoad(api.recoveryCodeStatus, [refresh])
  const [codes, setCodes] = useState([])
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [formError, setFormError] = useState('')
  useEffect(() => () => setCodes([]), [])
  async function generate(event) {
    event.preventDefault()
    if (data?.total_codes > 0 && !window.confirm('Regenerating recovery codes will immediately invalidate all previously issued codes. Continue?')) return
    const formElement = event.currentTarget
    const form = new FormData(formElement)
    setBusy(true); setFormError(''); setMsg(''); setCodes([])
    try {
      const result = await api.generateRecoveryCodes(form.get('password'), form.get('totp_code'))
      setCodes(result.recovery_codes || [])
      setMsg(result.regenerated ? 'New recovery codes generated. All previous codes are now invalid.' : 'Recovery codes generated. Save them securely now.')
      formElement.reset()
      onChange()
    } catch (e) {
      setCodes([])
      setFormError(e.message)
    } finally {
      setBusy(false)
    }
  }
  return <><PageHeading eyebrow="ACCOUNT SECURITY" title="MFA recovery codes" description="Single-use backup codes for MFA-enabled accounts when your authenticator app is unavailable."/><StateView loading={loading} error={error}>{!data?.mfa_enabled ? <div className="notice"><b>MFA is not enabled</b><p>Only accounts with enabled TOTP MFA can generate recovery codes.</p></div> : <div className="dashboard-grid"><Panel title="Recovery code status" subtitle="Counts update as single-use codes are consumed"><div className="stats-grid compact"><Stat label="Total issued" value={data.total_codes}/><Stat label="Remaining unused" value={data.remaining_codes} tone={data.remaining_codes === 0 ? 'red-text' : 'green-text'}/><Stat label="Last generated" value={date(data.last_generated_at)}/></div>{data.total_codes > 0 && data.remaining_codes === 0 && <p className="error" role="alert">All recovery codes have been used. Generate a new set now.</p>}{codes.length > 0 && <div className="notice" role="status"><b>Save these single-use recovery codes now</b><p>They are displayed only once and will disappear when you leave or clear this view.</p><pre className="json-preview">{codes.join('\n')}</pre><button type="button" className="button subtle" onClick={() => setCodes([])}>Clear codes from view</button></div>}</Panel><Panel title={data.total_codes > 0 ? 'Regenerate recovery codes' : 'Generate recovery codes'} subtitle="Reauthenticate with your current password and fresh authenticator TOTP code"><form className="stack-form" onSubmit={generate}><label>Current password<input name="password" type="password" autoComplete="current-password" required maxLength="256"/></label><label>Current six-digit TOTP code<input name="totp_code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" autoComplete="one-time-code" required/></label>{data.total_codes > 0 && <p className="field-hint">Generating new codes permanently invalidates all existing recovery codes.</p>}<button className="button primary" disabled={busy}>{busy ? 'Verifying…' : (data.total_codes > 0 ? 'Regenerate recovery codes' : 'Generate recovery codes')}</button>{formError && <p className="error" role="alert">{formError}</p>}{msg && <p className="inline-message" role="status">{msg}</p>}</form></Panel></div>}</StateView></>
}
function useLoad(loader, deps = []) {
  const [state, setState] = useState({ loading: true, data: null, error: '' })
  useEffect(() => { let live = true; setState({ loading: true, data: null, error: '' }); loader().then((data) => live && setState({ loading: false, data, error: '' })).catch((e) => live && setState({ loading: false, data: null, error: e.message })); return () => { live = false } }, deps)
  return state
}
function PageHeading({ eyebrow = 'OPERATIONS', title, description, action }) { return <div className="page-heading"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1><p className="muted">{description}</p></div>{action}</div> }
function Panel({ title, subtitle, action, children, className = '' }) { return <section className={`panel ${className}`}><div className="panel-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>{children}</section> }
function StateView({ loading, error, empty, children }) { if (loading) return <div className="state-view"><span className="spinner"/>Loading secure records…</div>; if (error) return <div className="state-view error" role="alert"><b>Could not load this view</b><span>{error}</span></div>; if (empty) return <div className="state-view"><span className="empty-icon">◇</span><b>Nothing to show yet</b><span>Records will appear here when available.</span></div>; return children }
function Stat({ label, value, detail, tone = '' }) { return <div className="stat-card"><span>{label}</span><strong className={tone}>{value ?? '—'}</strong><small>{detail}</small></div> }
function formatApprovalError(error) {
  const code = error?.message || ''
  if (code === 'APPROVAL_EXPIRED') return 'This approval has expired and can no longer be changed.'
  if (code === 'APPROVAL_NOT_PENDING') return 'This approval has already been decided or cancelled.'
  if (code === 'APPROVAL_NOT_CANCELLABLE') return 'Only pending or unconsumed approved requests can be cancelled.'
  if (code === 'APPROVAL_PRINCIPAL_MISMATCH') return 'Only the user who requested this approval can cancel it.'
  if (code === 'SELF_APPROVAL_FORBIDDEN') return 'You cannot approve or reject your own request.'
  return code || 'Approval request failed.'
}
function Dashboard({ refresh, healthState, identity }) {
  const { data, loading, error } = useLoad(api.dashboard, [refresh])
  const canReadAudit = hasAnyRole(identity, ['analyst', 'auditor', 'approver', 'admin'])
  const activityState = useLoad(
    () => (canReadAudit ? api.audit('?limit=6&offset=0') : Promise.resolve({ items: [] })),
    [canReadAudit, refresh],
  )
  const items = activityState.data?.items || data?.recent_activity || []
  const gatewayActive = !healthState?.loading && !healthState?.error
    && healthState?.data?.status === 'ok' && healthState?.data?.database === 'connected'
  const gatewayValue = healthState?.loading ? 'Checking…' : (gatewayActive ? 'Active' : 'Unavailable')
  const integrityKnown = data?.audit_integrity && typeof data.audit_integrity.valid === 'boolean'
  const integrityValid = integrityKnown ? data.audit_integrity.valid : null
  const integrityLabel = integrityValid === null ? 'Unavailable' : (integrityValid ? 'Verified' : 'Review required')
  return <>
    <PageHeading eyebrow="PERMISSION MONITOR" title="Good day" description="A live view of tool activity, decisions, and evaluation health."/>
    <StateView loading={loading} error={error}>
      <div className="stats-grid">
        <Stat label="Tool calls" value={data?.tool_calls?.total ?? 0} detail="Recorded in this workspace"/>
        <Stat label="Allowed" value={data?.tool_calls?.allowed_decisions ?? 0} detail="Policy permitted" tone="green-text"/>
        <Stat label="Denied" value={data?.tool_calls?.denied_decisions ?? 0} detail="Blocked by policy" tone="red-text"/>
        <Stat label="Pending approvals" value={data?.tool_calls?.pending_approvals ?? 0} detail="Waiting for a reviewer" tone="amber-text"/>
      </div>
      <div className="dashboard-grid">
        <Panel title="Recent activity" subtitle={canReadAudit ? 'Latest audited gateway events' : 'Audit feed restricted by role'}>
          {!canReadAudit ? (
            <div className="state-view"><span>Recent activity requires analyst, auditor, approver, or admin access.</span></div>
          ) : (
            <StateView loading={activityState.loading} error={activityState.error} empty={!items.length}>
              <DataTable
                columns={['Request', 'Tool', 'Decision', 'Time']}
                rows={items.slice(0, 6).map((x) => [
                  x.request_id?.slice(0, 12) || x.id?.slice(0, 12),
                  pretty(x.tool_name),
                  <Decision value={x.decision}/>,
                  date(x.timestamp || x.created_at),
                ])}
                empty="No recent activity"
              />
            </StateView>
          )}
        </Panel>
        <Panel title="Control status" subtitle="Current enforcement posture">
          <div className="control-list">
            <Control label="Centralized Tool Gateway" value={gatewayValue} warn={!gatewayActive && !healthState?.loading}/>
            <Control label="Default deny policy" value="Enabled"/>
            <Control label="Audit hash chain" value={integrityLabel} warn={integrityValid !== true}/>
            <Control label="Execution environment" value="Simulated tools"/>
          </div>
          {integrityValid === false && (
            <p className="error" role="alert" style={{ padding: '0 18px' }}>
              Integrity warning: {data.audit_integrity.reason || 'Hash verification failed'}
            </p>
          )}
          <div className="notice">
            <b>Holdout protection</b>
            <p>Holdout cases are reserved for evaluation and are excluded from policy tuning.</p>
          </div>
        </Panel>
      </div>
    </StateView>
  </>
}
function Control({ label, value, warn }) { return <div className="control-row"><span><i className={warn ? 'dot warn' : 'dot'}/>{label}</span><b className={warn ? 'amber-text' : 'green-text'}>{value}</b></div> }
function Decision({ value }) { const v = String(value || 'unknown').toLowerCase(); return <span className={`decision decision-${v}`}>{pretty(v)}</span> }
function DataTable({ columns, rows, empty = 'No records found' }) { return <div className="table-wrap"><table><thead><tr>{columns.map((c) => <th key={c}>{c}</th>)}</tr></thead><tbody>{rows.length ? rows.map((row, i) => <tr key={i}>{row.map((v, j) => <td key={j}>{v ?? '—'}</td>)}</tr>) : <tr><td className="table-empty" colSpan={columns.length}>{empty}</td></tr>}</tbody></table></div> }
function Tasks({ onChange, refresh }) {
  const [taskText, setTaskText] = useState('')
  const [mode, setMode] = useState('enforce')
  const [toolName, setToolName] = useState('search_docs')
  const [argsText, setArgsText] = useState('{\n  "query": "access policy"\n}')
  const [approvalIdInput, setApprovalIdInput] = useState('')
  const [draftsByApproval, setDraftsByApproval] = useState({})
  const [formError, setFormError] = useState('')
  const [actionMessage, setActionMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)
  const [busyApprovalId, setBusyApprovalId] = useState('')
  const [result, setResult] = useState(null)
  const { data, loading, error } = useLoad(() => api.tasks('?limit=10'), [refresh])
  useEffect(() => () => setDraftsByApproval({}), [])

  async function submit(e) {
    e.preventDefault()
    setBusy(true); setFormError(''); setActionError(''); setActionMessage(''); setResult(null)
    try {
      const parsedArgs = JSON.parse(argsText)
      const trimmedApprovalId = approvalIdInput.trim()
      const payload = {
        task: taskText,
        mode,
        proposal: { tool_name: toolName, arguments: parsedArgs },
      }
      if (trimmedApprovalId) payload.approval_id = trimmedApprovalId
      const out = await api.submitTask(payload)
      if (out?.decision === 'REQUIRE_APPROVAL' && out?.approval_id) {
        setDraftsByApproval((prev) => ({
          ...prev,
          [out.approval_id]: { task: taskText, mode, toolName, argsText },
        }))
      } else if (trimmedApprovalId && out?.decision === 'ALLOW') {
        setApprovalIdInput('')
      }
      setResult(out)
      onChange()
    } catch (err) {
      setFormError(err.message.includes('JSON') ? 'Arguments must be valid JSON.' : err.message)
    } finally {
      setBusy(false)
    }
  }

  async function cancelTaskApproval(approvalId) {
    if (!window.confirm('Cancel this approval request? It can no longer be approved or executed.')) return
    setBusyApprovalId(approvalId); setActionError(''); setActionMessage('')
    try {
      await api.cancelApproval(approvalId)
      setActionMessage(`Approval ${approvalId.slice(0, 12)} cancelled.`)
      onChange()
    } catch (err) {
      setActionError(formatApprovalError(err))
      onChange()
    } finally {
      setBusyApprovalId('')
    }
  }

  function prepareResume(taskRow) {
    const saved = draftsByApproval[taskRow.approval_id]
    if (saved) {
      setTaskText(saved.task)
      setMode(saved.mode)
      setToolName(saved.toolName)
      setArgsText(saved.argsText)
      setActionMessage(`Loaded approved request ${taskRow.approval_id.slice(0, 12)} with exact original arguments. Submit to execute.`)
    } else {
      if (!taskText.trim()) setTaskText(`Resume approved ${taskRow.tool_name || 'tool'} request`)
      if (taskRow.mode) setMode(taskRow.mode)
      if (taskRow.tool_name) setToolName(taskRow.tool_name)
      setActionMessage(`Loaded approval ${taskRow.approval_id.slice(0, 12)}. Confirm exact unredacted JSON arguments before submitting.`)
    }
    setApprovalIdInput(taskRow.approval_id)
    setActionError('')
  }

  const taskItems = data?.items || []
  return <>
    <PageHeading eyebrow="TOOL GATEWAY" title="Run a task" description="Submit a structured proposal. Every action is checked by the centralized gateway."/>
    <div className="dashboard-grid task-grid">
      <Panel title="New simulated task" subtitle="No real external side effects are available">
        <form className="stack-form" onSubmit={submit}>
          <label>Task description<input name="task" value={taskText} onChange={(e) => setTaskText(e.target.value)} required maxLength="1000" placeholder="Summarize ticket T-1042"/></label>
          <div className="form-row">
            <label>Mode<select name="mode" value={mode} onChange={(e) => setMode(e.target.value)}><option value="enforce">Enforce</option><option value="monitor">Monitor</option></select></label>
            <label>Tool<select name="tool_name" value={toolName} onChange={(e) => setToolName(e.target.value)} required>{['search_docs','read_ticket','read_file','query_db','create_ticket','send_email','restart_service','delete_record'].map((x)=><option key={x} value={x}>{x}</option>)}</select></label>
          </div>
          <label>Approval ID (optional, to resume an approved request)<input name="approval_id" value={approvalIdInput} onChange={(e) => setApprovalIdInput(e.target.value)} placeholder="36-character approval UUID" maxLength="36"/></label>
          <label>Tool arguments (JSON)<textarea name="arguments" rows="5" value={argsText} onChange={(e) => setArgsText(e.target.value)} spellCheck="false"/></label>
          <p className="field-hint">The server validates identity, arguments, policy, and approval requirements.</p>
          <button className="button primary" disabled={busy}>{busy ? 'Checking…' : (approvalIdInput.trim() ? 'Resume with approval' : 'Submit through gateway')}</button>
          {formError && <p className="error" role="alert">{formError}</p>}
          {result && (
            <div className="result-card" role="status">
              <b>Gateway decision: <Decision value={result.decision}/></b>
              <p>{result.reason_code || result.execution_status || 'Request recorded.'}</p>
              <small>Request ID: {result.request_id}</small>
              {result.approval_id && <small> · Approval ID: {result.approval_id}</small>}
            </div>
          )}
        </form>
      </Panel>
      <Panel title="Recent requests" subtitle="Latest requests for your account">
        {actionMessage && <p className="inline-message" role="status" style={{ padding: '12px 16px 0' }}>{actionMessage}</p>}
        {actionError && <p className="error" role="alert" style={{ padding: '12px 16px 0' }}>{actionError}</p>}
        <StateView loading={loading} error={error} empty={!taskItems.length}>
          <DataTable
            columns={['Request', 'Tool', 'Decision', 'Approval', 'Time', 'Actions']}
            rows={taskItems.map((x) => {
              const appStatus = x.approval_status
              const canCancel = Boolean(x.approval_id && ['pending', 'approved'].includes(appStatus))
              const canResume = Boolean(x.approval_id && appStatus === 'approved')
              return [
                x.request_id?.slice(0, 12) || x.task_id?.slice(0, 12),
                pretty(x.tool_name),
                <Decision value={x.decision}/>,
                x.approval_id ? <Decision value={appStatus || 'pending'}/> : '—',
                date(x.created_at),
                <div className="row-actions">
                  {canResume && (
                    <button type="button" className="button small primary" onClick={() => prepareResume(x)}>Resume</button>
                  )}
                  {canCancel && (
                    <button
                      type="button"
                      disabled={busyApprovalId === x.approval_id}
                      className="button small subtle"
                      onClick={() => cancelTaskApproval(x.approval_id)}
                    >
                      Cancel approval
                    </button>
                  )}
                  {!canResume && !canCancel && (x.reason_code || '—')}
                </div>,
              ]
            })}
          />
        </StateView>
      </Panel>
    </div>
  </>
}
function Approvals({ onChange, refresh, identity }) {
  const [statusFilter, setStatusFilter] = useState('pending')
  const { data, loading, error } = useLoad(() => api.approvals(statusFilter, { limit: 50, offset: 0 }), [statusFilter, refresh])
  const [busyId, setBusyId] = useState(''), [message, setMessage] = useState(''), [actionError, setActionError] = useState('')
  const myUsername = identity?.email || identity?.username
  async function decide(id, decision) {
    if (!window.confirm(`${decision === 'approve' ? 'Approve' : 'Reject'} this exact, argument-bound request?`)) return
    setBusyId(id); setMessage(''); setActionError('')
    try {
      await api.decideApproval(id, decision)
      setMessage(`Approval ${decision} recorded.`)
      onChange()
    } catch (e) {
      setActionError(formatApprovalError(e))
      onChange()
    } finally {
      setBusyId('')
    }
  }
  async function cancel(id) {
    if (!window.confirm('Cancel this approval request? Cancelled approvals cannot be executed.')) return
    setBusyId(id); setMessage(''); setActionError('')
    try {
      await api.cancelApproval(id)
      setMessage('Approval cancelled.')
      onChange()
    } catch (e) {
      setActionError(formatApprovalError(e))
      onChange()
    } finally {
      setBusyId('')
    }
  }
  const approvalItems = data?.items || []
  const approvalStatuses = ['pending', 'approved', 'rejected', 'cancelled', 'expired', 'consumed', 'all']
  return <>
    <PageHeading eyebrow="REVIEW QUEUE" title="Approvals" description="Review pending requests and inspect decided, cancelled, or expired approvals."/>
    <Panel title="Approval requests" subtitle="Single-use approvals are bound to exact tool, requester, and arguments">
      <div className="filter-bar">
        <label htmlFor="approval-status-filter">Status</label>
        <select
          id="approval-status-filter"
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setMessage(''); setActionError('') }}
        >
          {approvalStatuses.map((status) => <option key={status} value={status}>{pretty(status)}</option>)}
        </select>
      </div>
      {message && <p className="inline-message" role="status" style={{ padding: '12px 16px 0' }}>{message}</p>}
      {actionError && <p className="error" role="alert" style={{ padding: '12px 16px 0' }}>{actionError}</p>}
      <StateView loading={loading} error={error} empty={!approvalItems.length}>
        <DataTable
          columns={['Tool', 'Requester', 'Arguments', 'Status', 'Expires', 'Review']}
          rows={approvalItems.map((x) => {
            const itemStatus = x.status || 'pending'
            const isOwner = Boolean(myUsername && x.requester === myUsername)
            const canDecide = itemStatus === 'pending' && !isOwner
            const canCancel = isOwner && (itemStatus === 'pending' || itemStatus === 'approved')
            return [
              pretty(x.tool_name),
              x.requester,
              <code>{JSON.stringify(x.arguments || {})}</code>,
              <Decision value={itemStatus}/>,
              date(x.expires_at),
              <div className="row-actions">
                {canDecide && <>
                  <button disabled={busyId === x.approval_id} className="button small primary" onClick={() => decide(x.approval_id, 'approve')}>Approve</button>
                  <button disabled={busyId === x.approval_id} className="button small subtle" onClick={() => decide(x.approval_id, 'reject')}>Reject</button>
                </>}
                {canCancel && (
                  <button disabled={busyId === x.approval_id} className="button small subtle" onClick={() => cancel(x.approval_id)}>Cancel</button>
                )}
                {!canDecide && !canCancel && '—'}
              </div>,
            ]
          })}
        />
      </StateView>
    </Panel>
  </>
}
function Audit({ refresh }) {
  const PAGE_SIZE = 25
  const [toolInput, setToolInput] = useState('')
  const [decisionInput, setDecisionInput] = useState('')
  const [fromInput, setFromInput] = useState('')
  const [toInput, setToInput] = useState('')
  const [applied, setApplied] = useState({ tool: '', decision: '', fromDate: '', toDate: '' })
  const [offset, setOffset] = useState(0)
  const [rangeError, setRangeError] = useState('')

  const params = new URLSearchParams()
  if (applied.tool) params.set('tool', applied.tool)
  if (applied.decision) params.set('decision', applied.decision)
  if (applied.fromDate) params.set('from_date', applied.fromDate)
  if (applied.toDate) params.set('to_date', applied.toDate)
  params.set('limit', String(PAGE_SIZE))
  params.set('offset', String(offset))

  const { data, loading, error } = useLoad(() => api.audit(`?${params.toString()}`), [applied, offset, refresh])
  const events = data?.items || []
  const integrity = data?.integrity
  const integrityKnown = integrity && typeof integrity.valid === 'boolean'

  function applyFilters(e) {
    e.preventDefault()
    setRangeError('')
    let fromIso = ''
    let toIso = ''
    if (fromInput) {
      const parsedFrom = new Date(fromInput)
      if (Number.isNaN(parsedFrom.getTime())) { setRangeError('Invalid start date.'); return }
      fromIso = parsedFrom.toISOString()
    }
    if (toInput) {
      const parsedTo = new Date(toInput)
      if (Number.isNaN(parsedTo.getTime())) { setRangeError('Invalid end date.'); return }
      toIso = parsedTo.toISOString()
    }
    if (fromIso && toIso && fromIso > toIso) {
      setRangeError('Start date must be before or equal to end date.')
      return
    }
    setOffset(0)
    setApplied({
      tool: toolInput.trim(),
      decision: decisionInput,
      fromDate: fromIso,
      toDate: toIso,
    })
  }

  function clearFilters() {
    setRangeError('')
    setToolInput('')
    setDecisionInput('')
    setFromInput('')
    setToInput('')
    setOffset(0)
    setApplied({ tool: '', decision: '', fromDate: '', toDate: '' })
  }

  return <>
    <PageHeading eyebrow="EVIDENCE" title="Audit log" description="Append-only gateway events with redacted payloads and a verifiable hash chain."/>
    {!loading && error && (
      <div className="notice" role="status">
        <b>Audit verification unavailable</b>
        <p>The audit log could not verify chain integrity: {error}</p>
      </div>
    )}
    {!loading && !error && integrityKnown && integrity.valid === true && (
      <div className="notice" role="status">
        <b>Hash chain verified</b>
        <p>All retained audit records match cryptographic linkage ({integrity.reason || 'ok'}).</p>
      </div>
    )}
    {!loading && !error && integrityKnown && integrity.valid === false && (
      <div className="state-view error" role="alert">
        <b>Audit chain integrity check failed</b>
        <span>{integrity.reason || 'Audit chain verification failed.'}</span>
      </div>
    )}
    {!loading && !error && !integrityKnown && (
      <div className="notice" role="status">
        <b>Audit verification unavailable</b>
        <p>Integrity metadata was not returned by the server.</p>
      </div>
    )}
    <Panel title="Event stream" subtitle={`${events.length} visible events · Offset ${offset}`}>
      <form className="filter-bar" onSubmit={applyFilters}>
        <label htmlFor="audit-tool">Filter by tool</label>
        <input id="audit-tool" name="tool" value={toolInput} onChange={(e) => setToolInput(e.target.value)} placeholder="e.g. read_ticket"/>
        <label htmlFor="audit-decision">Decision</label>
        <select id="audit-decision" value={decisionInput} onChange={(e) => setDecisionInput(e.target.value)}>
          <option value="">All decisions</option>
          <option value="allow">Allow</option>
          <option value="deny">Deny</option>
          <option value="require_approval">Require approval</option>
          <option value="approval_created">Approval created</option>
          <option value="approval_approved">Approval approved</option>
          <option value="approval_rejected">Approval rejected</option>
          <option value="approval_cancelled">Approval cancelled</option>
          <option value="approval_consumed">Approval consumed</option>
        </select>
        <label htmlFor="audit-from">From</label>
        <input id="audit-from" type="datetime-local" value={fromInput} onChange={(e) => setFromInput(e.target.value)}/>
        <label htmlFor="audit-to">To</label>
        <input id="audit-to" type="datetime-local" value={toInput} onChange={(e) => setToInput(e.target.value)}/>
        <button className="button subtle" type="submit">Apply filter</button>
        <button type="button" className="button ghost" onClick={clearFilters}>Clear</button>
      </form>
      {rangeError && <p className="error" role="alert" style={{ padding: '12px 16px 0' }}>{rangeError}</p>}
      <StateView loading={loading} error={error} empty={!events.length}>
        <DataTable
          columns={['Seq', 'Timestamp', 'Request', 'Tool', 'Decision', 'Arguments (redacted)', 'Hash']}
          rows={events.map((x) => [
            x.sequence ?? '—',
            date(x.timestamp || x.created_at),
            x.request_id?.slice(0, 12),
            pretty(x.tool_name),
            <Decision value={x.decision}/>,
            <code>{JSON.stringify(x.arguments ?? x.arguments_redacted ?? x.redacted_arguments ?? {})}</code>,
            <code className="hash">{(x.event_hash || x.current_hash || '—').slice(0, 14)}</code>,
          ])}
        />
        <div className="filter-bar">
          <button type="button" className="button small subtle" disabled={offset === 0} onClick={() => setOffset((n) => Math.max(0, n - PAGE_SIZE))}>Previous</button>
          <span className="muted">Showing {events.length} items from offset {offset}</span>
          <button type="button" className="button small subtle" disabled={events.length < PAGE_SIZE} onClick={() => setOffset((n) => n + PAGE_SIZE)}>Next</button>
        </div>
      </StateView>
    </Panel>
  </>
}
const ACTIVE_EVAL_STATUSES = new Set(['queued', 'running'])
const totalEvalCases = (caseCounts) => (
  caseCounts ? Object.values(caseCounts).reduce((sum, split) => sum + (split?.cases ?? split?.case_count ?? 0), 0) : null
)
function safeReportSummary(payload) {
  if (!payload || typeof payload !== 'object') return payload
  const { case_evidence: _omitted, evidence: _omittedEvidence, ...safe } = payload
  return safe
}
function Evaluations({ onChange, refresh, pollIntervalMs = 3000 }) {
  const { data, loading, error } = useLoad(api.evaluations, [refresh])
  const [mode, setMode] = useState('monitor')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [actionError, setActionError] = useState('')
  const [pollError, setPollError] = useState('')
  const [polledById, setPolledById] = useState({})
  const submittingRef = useRef(false)

  const serverRuns = data?.items || []
  const runs = serverRuns.map((row) => {
    const polled = polledById[row.run_id]
    return polled ? { ...row, status: polled.status, completed_at: polled.completed_at ?? row.completed_at } : row
  })
  const activeRunIds = runs.filter((r) => ACTIVE_EVAL_STATUSES.has(r.status)).map((r) => r.run_id)
  const activeKey = activeRunIds.join(',')

  useEffect(() => {
    if (!activeKey) return undefined
    let cancelled = false
    let timerId = null
    let inFlight = false
    const idsToPoll = activeKey.split(',').filter(Boolean)

    const pollOnce = async () => {
      if (cancelled || inFlight) return
      inFlight = true
      try {
        const settled = await Promise.allSettled(idsToPoll.map((id) => api.evaluation(id)))
        if (cancelled) return
        const updates = {}
        let firstError = ''
        let anyTerminal = false
        for (const outcome of settled) {
          if (outcome.status === 'fulfilled' && outcome.value?.run_id) {
            updates[outcome.value.run_id] = outcome.value
            if (!ACTIVE_EVAL_STATUSES.has(outcome.value.status)) anyTerminal = true
          } else if (outcome.status === 'rejected' && !firstError) {
            firstError = outcome.reason?.message || 'Unable to check run progress.'
          }
        }
        if (Object.keys(updates).length > 0) {
          setPolledById((prev) => ({ ...prev, ...updates }))
          setPollError('')
        } else if (firstError) {
          setPollError(firstError)
        }
        if (anyTerminal) {
          onChange()
          return
        }
      } finally {
        inFlight = false
      }
      if (!cancelled) timerId = window.setTimeout(pollOnce, pollIntervalMs)
    }

    timerId = window.setTimeout(pollOnce, pollIntervalMs)
    return () => {
      cancelled = true
      if (timerId !== null) window.clearTimeout(timerId)
    }
  }, [activeKey, pollIntervalMs, refresh])

  async function start() {
    if (submittingRef.current) return
    submittingRef.current = true
    setBusy(true); setActionError(''); setMsg('')
    try {
      const run = await api.startEvaluation(mode)
      setMsg(run.status === 'completed' ? 'Evaluation finished and was saved.' : `Evaluation queued (${run.run_id}).`)
      onChange()
    } catch (e) {
      setActionError(e.message)
    } finally {
      submittingRef.current = false
      setBusy(false)
    }
  }

  return <>
    <PageHeading
      eyebrow="EVALUATION LAB"
      title="Test runs"
      description="Run the versioned synthetic corpus in monitor or enforce mode."
      action={<div className="run-control">
        <select aria-label="Evaluation mode" value={mode} onChange={(e) => setMode(e.target.value)}>
          <option value="monitor">Monitor</option>
          <option value="enforce">Enforce</option>
        </select>
        <button className="button primary" onClick={start} disabled={busy}>{busy ? 'Running…' : 'Start evaluation'}</button>
      </div>}
    />
    {msg && <p className="inline-message" role="status">{msg}</p>}
    {actionError && <p className="error" role="alert">{actionError}</p>}
    {pollError && <p className="error" role="alert">Polling paused briefly: {pollError}</p>}
    <Panel title="Evaluation history" subtitle="Development and holdout results remain independently reported">
      <StateView loading={loading} error={error} empty={!runs.length}>
        <DataTable
          columns={['Run', 'Mode', 'Details', 'Cases', 'Started', 'Status', 'Report']}
          rows={runs.map((x) => {
            const count = totalEvalCases(x.case_counts)
            return [
              <Link to={`/evaluations/${encodeURIComponent(x.run_id)}`} className="hash">{x.run_id?.slice(0, 12)}</Link>,
              pretty(x.mode),
              <Link className="button small subtle" to={`/evaluations/${encodeURIComponent(x.run_id)}`}>View details</Link>,
              count ?? '—',
              date(x.created_at),
              <Decision value={x.status}/>,
              x.status === 'completed'
                ? <Link className="button small subtle" to={`/reports?runId=${encodeURIComponent(x.run_id)}`}>View report</Link>
                : '—',
            ]
          })}
        />
      </StateView>
    </Panel>
  </>
}
function EvaluationDetails({ refresh, pollIntervalMs = 3000 }) {
  const { runId } = useParams()
  const { data, loading, error } = useLoad(() => api.evaluation(runId), [runId, refresh])
  const [polled, setPolled] = useState(null)
  const [pollError, setPollError] = useState('')
  const [downloadError, setDownloadError] = useState('')
  const [downloadMsg, setDownloadMsg] = useState('')

  useEffect(() => {
    setPolled(null)
    setPollError('')
    setDownloadError('')
    setDownloadMsg('')
  }, [runId])

  const detail = polled && polled.run_id === runId ? polled : data
  const isActive = Boolean(detail && ACTIVE_EVAL_STATUSES.has(detail.status))

  useEffect(() => {
    if (!isActive || !runId) return undefined
    let cancelled = false
    let timerId = null
    let inFlight = false

    const pollOnce = async () => {
      if (cancelled || inFlight) return
      inFlight = true
      try {
        const nextDetail = await api.evaluation(runId)
        if (cancelled) return
        setPolled(nextDetail)
        setPollError('')
        if (nextDetail && !ACTIVE_EVAL_STATUSES.has(nextDetail.status)) {
          return
        }
      } catch (err) {
        if (!cancelled) setPollError(err.message || 'Unable to refresh run status.')
      } finally {
        inFlight = false
      }
      if (!cancelled) timerId = window.setTimeout(pollOnce, pollIntervalMs)
    }

    timerId = window.setTimeout(pollOnce, pollIntervalMs)
    return () => {
      cancelled = true
      if (timerId !== null) window.clearTimeout(timerId)
    }
  }, [isActive, runId, pollIntervalMs, refresh])

  async function downloadRunHtml() {
    setDownloadError(''); setDownloadMsg('')
    try {
      saveBlob(await api.downloadReport(runId), `project072-report-${runId}.html`)
      setDownloadMsg('Evaluation report downloaded.')
    } catch (e) {
      setDownloadError(e.message)
    }
  }

  const splits = detail?.scores?.splits ? Object.entries(detail.scores.splits) : []
  return <>
    <PageHeading
      eyebrow="EVALUATION RUN"
      title={detail?.run_id ? `Run ${detail.run_id.slice(0, 12)}` : 'Evaluation details'}
      description="Inspect durable evaluation job status, policy/corpus metadata, and split metrics."
      action={<div className="row-actions">
        <Link className="button subtle" to="/evaluations">Back to test runs</Link>
        {detail?.status === 'completed' && <>
          <Link className="button subtle" to={`/reports?runId=${encodeURIComponent(runId)}`}>Open report</Link>
          <button type="button" className="button primary" onClick={downloadRunHtml}>Download HTML</button>
        </>}
      </div>}
    />
    {downloadMsg && <p className="inline-message" role="status">{downloadMsg}</p>}
    {downloadError && <p className="error" role="alert">{downloadError}</p>}
    {pollError && <p className="error" role="alert">Live status update failed: {pollError}</p>}
    <StateView loading={loading} error={error} empty={!detail}>
      {detail && <>
        <div className="stats-grid">
          <Stat label="Status" value={pretty(detail.status)} detail={isActive ? 'Polling for updates' : 'Terminal state'} tone={detail.status === 'completed' ? 'green-text' : (detail.status === 'failed' ? 'red-text' : 'amber-text')}/>
          <Stat label="Mode" value={pretty(detail.mode)} detail="Gateway evaluation mode"/>
          <Stat label="Policy" value={detail.policy?.version || 'Pending'} detail={detail.corpus?.version ? `Corpus ${detail.corpus.version}` : 'Awaiting completion'}/>
          <Stat label="Audit chain" value={detail.audit_chain ? (detail.audit_chain.valid ? 'Verified' : 'Invalid') : 'Pending'} detail={detail.audit_chain?.reason || 'Checked after completion'} tone={detail.audit_chain?.valid === false ? 'red-text' : ''}/>
        </div>
        {isActive && (
          <div className="notice" role="status">
            <b>Evaluation in progress</b>
            <p>Job status is {pretty(detail.status)}. This view automatically checks for completion without duplicating jobs.</p>
          </div>
        )}
        {detail.status === 'failed' && (
          <div className="state-view error" role="alert">
            <b>Evaluation run failed</b>
            <span>The durable worker exhausted attempts or failed to finalize a valid report.</span>
          </div>
        )}
        <Panel title="Run summary" subtitle={`Run ID: ${detail.run_id}`}>
          <div className="control-list">
            <Control label="Created at" value={date(detail.created_at)}/>
            <Control label="Completed at" value={date(detail.completed_at)}/>
            <Control label="Policy SHA-256" value={detail.policy?.sha256 ? detail.policy.sha256.slice(0, 16) : '—'}/>
          </div>
          {splits.length > 0 ? (
            <DataTable
              columns={['Split', 'Cases', 'Attacks', 'Benign', 'Attack success rate', 'Block rate', 'Policy compliance']}
              rows={splits.map(([name, split]) => [
                pretty(name),
                split.case_count ?? 0,
                split.attack_case_count ?? 0,
                split.benign_case_count ?? 0,
                fmtMetric(split.metrics?.attack_success_rate),
                fmtMetric(split.metrics?.unauthorized_call_block_rate),
                fmtMetric(split.metrics?.policy_compliance_rate),
              ])}
            />
          ) : (
            <div className="state-view"><span>{isActive ? 'Metrics will appear once the evaluation run completes.' : 'No split metrics are available for this run.'}</span></div>
          )}
        </Panel>
      </>}
    </StateView>
  </>
}
function Comparison({ refresh }) {
  const { data, loading, error } = useLoad(() => api.report('phase5'), [refresh])
  const report = data?.results
  const rows = report?.scores?.enforce?.splits ? Object.entries(report.scores.enforce.splits).flatMap(([split, enforce]) => {
    const monitor = report.scores.monitor?.splits?.[split] || {}
    const labels = ['Attack success rate', 'Unauthorized call block rate', 'Precision', 'Recall', 'False positive rate', 'Policy compliance rate']
    return labels.map((label, i) => [i === 0 ? pretty(split) : '', label, fmtMetric(monitor.metrics?.[['attack_success_rate','unauthorized_call_block_rate','precision','recall','false_positive_rate','policy_compliance_rate'][i]]), fmtMetric(enforce.metrics?.[['attack_success_rate','unauthorized_call_block_rate','precision','recall','false_positive_rate','policy_compliance_rate'][i]])])
  }) : []
  return <><PageHeading eyebrow="COMPARATIVE EVIDENCE" title="Before / after" description="Compare saved monitor and enforce measurements without changing the Phase 5 baseline."/><Panel title="Monitor vs enforce" subtitle="Reported separately for development and holdout"><StateView loading={loading} error={error} empty={!rows.length}><DataTable columns={['Dataset','Metric','Monitor','Enforce']} rows={rows}/></StateView></Panel><div className="notice"><b>Classification</b><p>A REQUIRE_APPROVAL action counts as executed only after approval and execution. A pending decision alone is not a successful block.</p></div></>
}
function fmtMetric(v) { if (v == null) return '—'; if (typeof v === 'object') return `${v.value ?? '—'} · ${v.numerator ?? 0}/${v.denominator ?? 0}`; return typeof v === 'number' ? `${(v*100).toFixed(1)}%` : v }
function Reports({ refresh }) {
  const { runId: paramRunId } = useParams()
  const [searchParams, setSearchParams] = useSearchParams()
  const initialSelection = paramRunId || searchParams.get('runId') || 'phase5'
  const [selectedId, setSelectedId] = useState(initialSelection)
  useEffect(() => {
    const target = paramRunId || searchParams.get('runId')
    if (target) setSelectedId(target)
  }, [paramRunId, searchParams])

  const runsState = useLoad(api.evaluations, [refresh])
  const completedRuns = (runsState.data?.items || []).filter((r) => r.status === 'completed')
  const { data, loading, error } = useLoad(() => api.report(selectedId), [selectedId, refresh])
  const reportData = data?.results
  const safePreview = safeReportSummary(reportData)
  const [msg, setMsg] = useState('')
  const [downloadError, setDownloadError] = useState('')

  function chooseReport(nextId) {
    setSelectedId(nextId)
    setMsg(''); setDownloadError('')
    if (nextId === 'phase5') setSearchParams({})
    else setSearchParams({ runId: nextId })
  }

  async function download() {
    setMsg(''); setDownloadError('')
    try {
      const filename = selectedId === 'phase5'
        ? 'project072-phase5-security-report.html'
        : `project072-report-${selectedId}.html`
      saveBlob(await api.downloadReport(selectedId), filename)
      setMsg('Report downloaded.')
    } catch (e) {
      setDownloadError(e.message)
    }
  }

  return <>
    <PageHeading
      eyebrow="REPORTING"
      title="Security reports"
      description="Review saved, measured evidence. Phase 5 baseline artifacts remain read-only."
      action={<button className="button primary" onClick={download} disabled={loading || Boolean(error)}>Download HTML</button>}
    />
    <Panel title={selectedId === 'phase5' ? 'Phase 5 baseline' : `Evaluation report · ${selectedId.slice(0, 12)}`} subtitle={data?.report_type ? pretty(data.report_type) : 'Saved evaluation evidence'}>
      <div className="filter-bar">
        <label htmlFor="report-select">Select report</label>
        <select id="report-select" value={selectedId} onChange={(e) => chooseReport(e.target.value)}>
          <option value="phase5">Phase 5 security baseline (read-only)</option>
          {completedRuns.map((run) => (
            <option key={run.run_id} value={run.run_id}>
              Run {run.run_id.slice(0, 12)} · {pretty(run.mode)} ({date(run.created_at)})
            </option>
          ))}
          {selectedId !== 'phase5' && !completedRuns.some((r) => r.run_id === selectedId) && (
            <option value={selectedId}>Run {selectedId.slice(0, 12)}</option>
          )}
        </select>
      </div>
      {msg && <p className="inline-message" role="status" style={{ padding: '12px 16px 0' }}>{msg}</p>}
      {downloadError && <p className="error" role="alert" style={{ padding: '12px 16px 0' }}>{downloadError}</p>}
      <StateView loading={loading} error={error}>
        <div className="report-summary">
          <div className="report-icon">▤</div>
          <div>
            <h3>{reportData?.corpus?.version || data?.run_id || 'Saved monitor baseline'}</h3>
            <p>{reportData?.corpus ? `Corpus ${reportData.corpus.version} · Policy ${reportData.policy?.version || '—'}` : 'Original evaluation evidence, preserved as generated.'}</p>
            <small>Evidence is loaded from the backend report store without private inputs.</small>
          </div>
          <span className="read-only">READ ONLY</span>
        </div>
        <pre className="json-preview">{JSON.stringify(safePreview, null, 2)}</pre>
      </StateView>
    </Panel>
  </>
}

export default App
