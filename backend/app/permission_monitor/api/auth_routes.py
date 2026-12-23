"""Real-user registration, verification, login, session, recovery, and admin APIs."""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from urllib.parse import quote
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DbSession

from ..identity.auth import ApiIdentity, get_db, get_identity, require_roles
from ..identity.email import EmailDeliveryUnavailable
from ..identity.service import (
    ACCESS_TOKEN_TTL, SESSION_TTL, authenticate_password, create_session, decide_account,
    confirm_admin_mfa, generate_mfa_recovery_codes, get_admin_user_detail,
    get_recovery_code_status, grant_user_role, issue_promoted_admin_enrollment,
    list_admin_users, list_user_sessions, logout_session, register_admin_enrollment_token,
    register_user, request_password_reset, reset_password, revoke_all_user_sessions,
    revoke_user_role, revoke_user_session, rotate_refresh_token, setup_admin_mfa,
    token_digest, update_account_status, verify_email, canonical_email,
)
from ..identity.tokens import (ADMIN_ENROLLMENT_TTL_SECONDS, decode_admin_enrollment_token,
                               issue_access_token, issue_admin_enrollment_token,
                               issue_csrf_token, verify_csrf_token)
from ..storage.backup_monitoring import render_admin_backup_summary
from ..storage.models import AdminAccountDecision, RefreshToken, RefreshTokenFamily, Session as UserSession, User
from .auth_schemas import (
    AccountDecisionRequest, AccountStatusRequest, AdminMfaConfirmRequest, AdminMfaSetupRequest,
    ForgotPasswordRequest, LoginRequest, RecoveryCodeGenerateRequest,
    RegisterRequest, ResetPasswordRequest, RoleMutationRequest, VerifyEmailRequest,
)
from .rate_limits import (
    RateLimitBucket,
    client_ip_bucket,
    enforce_request_limits,
)

router = APIRouter(prefix="/api/v1")
ACCESS_COOKIE = "p072_access"
REFRESH_COOKIE = "p072_refresh"
CSRF_COOKIE = "p072_csrf"


def _email_identity(value: str) -> str:
    try:
        return canonical_email(value)
    except ValueError:
        return value.strip().casefold()


def _admin_action_limit(request: Request, identity: ApiIdentity) -> None:
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "admin-action", (
        RateLimitBucket("user", identity.user_id, limits.admin_action_user),
    ))


def _cookie_options(request: Request) -> dict:
    return {"secure": request.app.state.settings.environment == "production",
            "samesite": request.app.state.settings.cookie_same_site.capitalize()}


def _set_csrf_cookie(response: Response, request: Request, session_id: str) -> str:
    csrf_token = issue_csrf_token(session_id, request.app.state.csrf_secret)
    response.set_cookie(CSRF_COOKIE, csrf_token, max_age=int(SESSION_TTL.total_seconds()),
                        httponly=False, path="/", **_cookie_options(request))
    return csrf_token


def _set_session_cookies(response: Response, request: Request, *, access: str, refresh: str,
                         session_id: str) -> str:
    options = _cookie_options(request)
    response.set_cookie(ACCESS_COOKIE, access, max_age=15 * 60, httponly=True, path="/", **options)
    response.set_cookie(REFRESH_COOKIE, refresh, max_age=int(SESSION_TTL.total_seconds()),
                        httponly=True, path="/api/v1/auth", **options)
    return _set_csrf_cookie(response, request, session_id)


def _clear_session_cookies(response: Response, request: Request) -> None:
    options = _cookie_options(request)
    response.delete_cookie(ACCESS_COOKIE, path="/", **options)
    response.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth", **options)
    response.delete_cookie(CSRF_COOKIE, path="/", **options)


@router.post("/auth/register", status_code=202)
def register(body: RegisterRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "registration", (
        client_ip_bucket(request, limits.register_ip),
        RateLimitBucket("email", _email_identity(body.email), limits.register_email),
    ))
    request_id = str(uuid.uuid4())
    try:
        register_user(db, email=body.email, password=body.password,
                      email_sender=request.app.state.email_sender, request_id=request_id,
                      bootstrap_invitation=body.admin_invitation)
    except EmailDeliveryUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except Exception:
        db.rollback()
        raise HTTPException(status_code=503, detail="Registration could not be completed") from None
    return {"message": "If the address is eligible, a verification email has been sent."}


@router.post("/auth/verify-email")
def verify(body: VerifyEmailRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "email-verification", (
        client_ip_bucket(request, limits.verify_ip),
        RateLimitBucket("token", body.token, limits.verify_token),
    ))
    try:
        user, bootstrap = verify_email(db, body.token, request_id=str(uuid.uuid4()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Verification service unavailable") from None
    result = {"status": user.account_status, "message": "Email verified. Administrator approval is required before login."}
    if bootstrap:
        now = datetime.now(timezone.utc)
        jti = secrets.token_urlsafe(24)
        register_admin_enrollment_token(
            db,
            user_id=user.id,
            jti=jti,
            issued_by_operator="email_verification",
            expires_at=now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
        )
        result["message"] = "Email verified. Complete Admin MFA enrollment to activate the bootstrap account."
        result["admin_mfa_enrollment_token"] = issue_admin_enrollment_token(
            settings=request.app.state.settings,
            private_key=request.app.state.jwt_private_key,
            user_id=user.id,
            jti=jti,
            issued_at=now,
        )
    return result


@router.post("/auth/login")
def login(body: LoginRequest, response: Response, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "login", (
        client_ip_bucket(request, limits.login_ip),
        RateLimitBucket("identity", _email_identity(body.email), limits.login_identity),
    ))
    request_id = str(uuid.uuid4())
    try:
        user = authenticate_password(db, email=body.email, password=body.password,
                                     totp_code=body.totp_code,
                                     recovery_code=body.recovery_code,
                                     mfa_key=request.app.state.mfa_encryption_key,
                                     request_id=request_id)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Authentication service unavailable") from None
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user.account_status != "active" or not user.active:
        messages = {
            "pending_email_verification": (403, "email_verification_required", "Verify your email before signing in"),
            "pending_admin_approval": (403, "admin_approval_pending", "Your account is awaiting administrator approval"),
            "rejected": (403, "account_rejected", "This account was not approved"),
            "suspended": (403, "account_suspended", "This account is suspended"),
            "disabled": (403, "account_disabled", "This account is unavailable"),
        }
        status, code, message = messages.get(user.account_status, (403, "account_unavailable", "This account is unavailable"))
        raise HTTPException(status_code=status, detail={"code": code, "message": message})
    session, _family, raw_refresh = create_session(db, user=user, request_id=request_id)
    access = issue_access_token(settings=request.app.state.settings, private_key=request.app.state.jwt_private_key,
                                 user_id=user.id, session_id=session.id)
    csrf_token = _set_session_cookies(response, request, access=access, refresh=raw_refresh, session_id=session.id)
    return {"user": {"id": user.id, "email": user.email, "roles": sorted(link.role.name for link in user.role_links)},
            "access_expires_in": 15 * 60,
            "csrf_token": csrf_token}


@router.post("/auth/refresh")
def refresh(response: Response, request: Request, db: DbSession = Depends(get_db)):
    raw = request.cookies.get(REFRESH_COOKIE)
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "refresh", (
        client_ip_bucket(request, limits.refresh_ip),
        RateLimitBucket("token", raw or "missing", limits.refresh_token),
    ))
    if not raw:
        raise HTTPException(status_code=401, detail="Refresh session unavailable")
    try:
        user, session, raw_new = rotate_refresh_token(db, raw, request_id=str(uuid.uuid4()))
    except ValueError as exc:
        response.status_code = 401
        _clear_session_cookies(response, request)
        return {"detail": str(exc)}
    access = issue_access_token(settings=request.app.state.settings, private_key=request.app.state.jwt_private_key,
                                 user_id=user.id, session_id=session.id)
    csrf_token = _set_session_cookies(response, request, access=access, refresh=raw_new, session_id=session.id)
    return {"access_expires_in": 15 * 60,
            "csrf_token": csrf_token}


@router.get("/auth/csrf")
def refresh_csrf_context(request: Request, response: Response, db: DbSession = Depends(get_db)):
    """Rehydrate the in-memory CSRF header after a browser reload on another origin."""
    raw = request.cookies.get(REFRESH_COOKIE)
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "csrf-context", (
        client_ip_bucket(request, limits.csrf_ip),
        RateLimitBucket("token", raw or "missing", limits.refresh_token),
    ))
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_digest == token_digest(raw or ""))) if raw else None
    family = db.get(RefreshTokenFamily, row.family_id) if row else None
    session = db.get(UserSession, family.session_id) if family else None
    user = db.get(User, family.user_id) if family else None
    now = datetime.now(timezone.utc)
    if (row is None or family is None or session is None or user is None or not user.active
            or user.account_status != "active" or user.email_verified_at is None or user.admin_approved_at is None
            or row.consumed_at is not None
            or row.revoked_at is not None or family.revoked_at is not None or session.revoked
            or row.expires_at.replace(tzinfo=row.expires_at.tzinfo or timezone.utc) <= now
            or family.absolute_expires_at.replace(tzinfo=family.absolute_expires_at.tzinfo or timezone.utc) <= now
            or session.expires_at.replace(tzinfo=session.expires_at.tzinfo or timezone.utc) <= now):
        raise HTTPException(status_code=401, detail="Refresh session unavailable")
    csrf_token = issue_csrf_token(session.id, request.app.state.csrf_secret)
    response.set_cookie(CSRF_COOKIE, csrf_token, max_age=int(SESSION_TTL.total_seconds()),
                        httponly=False, path="/", **_cookie_options(request))
    response.headers["Cache-Control"] = "no-store"
    return {"csrf_token": csrf_token}


@router.post("/auth/logout", status_code=204)
def logout(response: Response, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "logout", (
        client_ip_bucket(request, limits.refresh_ip),
        RateLimitBucket("token", request.cookies.get(REFRESH_COOKIE, "missing"), limits.refresh_token),
    ))
    csrf = request.cookies.get(CSRF_COOKIE, "")
    session_id = csrf.split(".", 1)[0] if csrf else None
    logout_session(db, session_id=session_id, refresh_token=request.cookies.get(REFRESH_COOKIE),
                   request_id=str(uuid.uuid4()))
    _clear_session_cookies(response, request)
    response.status_code = 204
    return response


@router.post("/auth/forgot-password", status_code=202)
def forgot(body: ForgotPasswordRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "password-reset-request", (
        client_ip_bucket(request, limits.reset_request_ip),
        RateLimitBucket("email", _email_identity(body.email), limits.reset_request_email),
    ))
    try:
        sent = request_password_reset(db, email=body.email, email_sender=request.app.state.email_sender,
                                      request_id=str(uuid.uuid4()))
    except EmailDeliveryUnavailable:
        sent = False
    except Exception:
        db.rollback()
        sent = False
    return {"message": "If the account exists and email delivery is configured, reset instructions will be sent.",
            "delivery_enabled": request.app.state.email_sender is not None}


@router.post("/auth/reset-password")
def reset(body: ResetPasswordRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "password-reset", (
        client_ip_bucket(request, limits.reset_ip),
        RateLimitBucket("token", body.token, limits.reset_token),
    ))
    try:
        reset_password(db, token=body.token, password=body.password, request_id=str(uuid.uuid4()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"message": "Password reset. Existing sessions have been revoked."}


@router.post("/auth/admin/mfa/setup")
def admin_mfa_setup(body: AdminMfaSetupRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "admin-mfa-setup", (
        client_ip_bucket(request, limits.mfa_ip),
        RateLimitBucket("token", body.enrollment_token, limits.mfa_token),
    ))
    try:
        claims = decode_admin_enrollment_token(settings=request.app.state.settings,
                                               public_key=request.app.state.jwt_public_key,
                                               public_keys=getattr(request.app.state, "jwt_public_keys", None),
                                               token=body.enrollment_token)
        secret, email = setup_admin_mfa(db, user_id=claims["sub"],
                                        jti=claims["jti"],
                                        mfa_key=request.app.state.mfa_encryption_key,
                                        key_id=request.app.state.settings.jwt_key_id)
    except Exception:
        raise HTTPException(status_code=400, detail="Admin MFA enrollment token is invalid or expired") from None
    label = quote(f"Project 072:{email or 'admin'}", safe="")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=Project%20072&algorithm=SHA1&digits=6&period=30"
    return {"totp_secret": secret, "otpauth_uri": uri}


@router.post("/auth/admin/mfa/confirm")
def admin_mfa_confirm(body: AdminMfaConfirmRequest, request: Request, db: DbSession = Depends(get_db)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "admin-mfa-confirm", (
        client_ip_bucket(request, limits.mfa_ip),
        RateLimitBucket("token", body.enrollment_token, limits.mfa_token),
    ))
    try:
        claims = decode_admin_enrollment_token(settings=request.app.state.settings,
                                               public_key=request.app.state.jwt_public_key,
                                               public_keys=getattr(request.app.state, "jwt_public_keys", None),
                                               token=body.enrollment_token)
        user = confirm_admin_mfa(db, user_id=claims["sub"], jti=claims["jti"],
                                 code=body.totp_code,
                                 mfa_key=request.app.state.mfa_encryption_key)
    except Exception:
        raise HTTPException(status_code=400, detail="Admin MFA confirmation failed") from None
    return {"status": user.account_status, "message": "Admin account activated. Sign in to continue."}


@router.get("/auth/me")
def who_am_i(response: Response, request: Request, identity: ApiIdentity = Depends(get_identity)):
    csrf_token = request.cookies.get(CSRF_COOKIE, "")
    if not verify_csrf_token(csrf_token, identity.session_id, request.app.state.csrf_secret):
        csrf_token = _set_csrf_cookie(response, request, identity.session_id)
    return {"id": identity.user_id, "email": identity.email, "username": identity.username,
            "roles": sorted(identity.roles), "authentication": "real-user", "production_ready": False,
            "csrf_token": csrf_token}


@router.get("/auth/mfa/recovery-codes")
def recovery_code_status(request: Request, db: DbSession = Depends(get_db),
                         identity: ApiIdentity = Depends(get_identity)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "mfa-recovery-status", (
        RateLimitBucket("user", identity.user_id, limits.sensitive_user),
    ))
    return get_recovery_code_status(db, user_id=identity.user_id)


@router.post("/auth/mfa/recovery-codes")
def create_recovery_codes(body: RecoveryCodeGenerateRequest, response: Response,
                          request: Request, db: DbSession = Depends(get_db),
                          identity: ApiIdentity = Depends(get_identity)):
    limits = request.app.state.settings.rate_limits
    enforce_request_limits(request, "mfa-recovery-generate", (
        client_ip_bucket(request, limits.mfa_ip),
        RateLimitBucket("user", identity.user_id, limits.sensitive_user),
    ))
    try:
        codes, regenerated = generate_mfa_recovery_codes(
            db,
            user_id=identity.user_id,
            session_id=identity.session_id,
            password=body.password,
            totp_code=body.totp_code,
            mfa_key=request.app.state.mfa_encryption_key,
            request_id=str(uuid.uuid4()),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    response.headers["Cache-Control"] = "no-store"
    return {
        "recovery_codes": codes,
        "total_codes": len(codes),
        "remaining_codes": len(codes),
        "regenerated": regenerated,
    }


def _admin_call(fn):
    try:
        return fn()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("/admin/users")
def admin_users_directory(
    request: Request,
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=254),
    status: str | None = Query(
        default=None,
        pattern="^(pending_email_verification|pending_admin_approval|pending_admin_mfa|active|rejected|suspended|disabled)$",
    ),
    role: str | None = Query(default=None, pattern="^(analyst|approver|auditor|evaluator|admin)$"),
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    return list_admin_users(
        db,
        page=page,
        page_size=page_size,
        search=search,
        status=status,
        role=role,
    )


@router.get("/admin/users/pending")
def pending_accounts(request: Request, db: DbSession = Depends(get_db),
                     _identity: ApiIdentity = Depends(require_roles("admin"))):
    _admin_action_limit(request, _identity)
    users = db.scalars(select(User).where(User.account_status == "pending_admin_approval")
                       .order_by(User.created_at.asc())).all()
    return {"items": [{"id": user.id, "email": user.email, "created_at": user.created_at.isoformat()}
                       for user in users]}


@router.get("/admin/users/{user_id}")
def admin_user_detail(
    user_id: str,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    return _admin_call(lambda: get_admin_user_detail(db, user_id=user_id, current_session_id=identity.session_id))


@router.post("/admin/users/{user_id}/approve")
def approve_account(user_id: str, body: AccountDecisionRequest, request: Request, db: DbSession = Depends(get_db),
                    identity: ApiIdentity = Depends(require_roles("admin"))):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    user = _admin_call(lambda: decide_account(db, target_id=user_id, admin=admin, decision="approve", reason=body.reason))
    return {"id": user.id, "status": user.account_status}


@router.post("/admin/users/{user_id}/reject")
def reject_account(user_id: str, body: AccountDecisionRequest, request: Request, db: DbSession = Depends(get_db),
                   identity: ApiIdentity = Depends(require_roles("admin"))):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    user = _admin_call(lambda: decide_account(db, target_id=user_id, admin=admin, decision="reject", reason=body.reason))
    return {"id": user.id, "status": user.account_status}


@router.patch("/admin/users/{user_id}/status")
def set_account_status(user_id: str, body: AccountStatusRequest, request: Request, db: DbSession = Depends(get_db),
                       identity: ApiIdentity = Depends(require_roles("admin"))):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    return _admin_call(
        lambda: update_account_status(
            db,
            target_id=user_id,
            actor=admin,
            status=body.status,
            reason=body.reason,
            request_id=str(uuid.uuid4()),
        )
    )


@router.post("/admin/users/{user_id}/roles")
def add_user_role(
    user_id: str,
    body: RoleMutationRequest,
    response: Response,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    result = _admin_call(
        lambda: grant_user_role(
            db,
            target_id=user_id,
            actor=admin,
            role_name=body.role,
            settings=request.app.state.settings,
            private_key=request.app.state.jwt_private_key,
            request_id=str(uuid.uuid4()),
        )
    )
    if "admin_mfa_enrollment_token" in result:
        response.headers["Cache-Control"] = "no-store"
    return result


@router.delete("/admin/users/{user_id}/roles/{role_name}")
def remove_user_role(
    user_id: str,
    role_name: str,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    return _admin_call(
        lambda: revoke_user_role(
            db,
            target_id=user_id,
            actor=admin,
            role_name=role_name,
            request_id=str(uuid.uuid4()),
        )
    )


@router.post("/admin/users/{user_id}/mfa-enrollment")
def issue_admin_mfa_enrollment(
    user_id: str,
    response: Response,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    token = _admin_call(
        lambda: issue_promoted_admin_enrollment(
            db,
            target_id=user_id,
            actor=admin,
            settings=request.app.state.settings,
            private_key=request.app.state.jwt_private_key,
            request_id=str(uuid.uuid4()),
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return {"user_id": user_id, "admin_mfa_enrollment_token": token}


@router.get("/admin/users/{user_id}/sessions")
def get_user_sessions(
    user_id: str,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    return {"items": _admin_call(lambda: list_user_sessions(db, target_id=user_id, current_session_id=identity.session_id))}


@router.post("/admin/users/{user_id}/sessions/{session_id}/revoke")
def revoke_single_user_session(
    user_id: str,
    session_id: str,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    return _admin_call(
        lambda: revoke_user_session(
            db,
            target_id=user_id,
            session_id=session_id,
            actor=admin,
            request_id=str(uuid.uuid4()),
        )
    )


@router.post("/admin/users/{user_id}/sessions/revoke-all")
def revoke_user_all_sessions(
    user_id: str,
    request: Request,
    db: DbSession = Depends(get_db),
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    _admin_action_limit(request, identity)
    admin = db.get(User, identity.user_id)
    return _admin_call(
        lambda: revoke_all_user_sessions(
            db,
            target_id=user_id,
            actor=admin,
            request_id=str(uuid.uuid4()),
        )
    )


@router.get("/admin/backups/status")
def admin_backup_status(
    request: Request,
    identity: ApiIdentity = Depends(require_roles("admin")),
):
    """Return scrubbed backup scheduling, retention, WAL, and restore-drill monitoring summary."""
    _admin_action_limit(request, identity)
    status_file = getattr(request.app.state.settings, "backup_monitoring_status_file", None)
    return render_admin_backup_summary(status_file)
