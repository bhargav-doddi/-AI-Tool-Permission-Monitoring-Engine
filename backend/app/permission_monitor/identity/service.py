"""Real-user account, verification, session, and recovery operations."""
from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from ..storage.models import (
    AdminAccountDecision, AdminBootstrapState, AdminMfaEnrollmentToken, AuthSecurityEvent,
    EmailVerificationToken, MfaCredential, MfaRecoveryCode, PasswordResetToken, RefreshToken,
    RefreshTokenFamily, Role, Session as UserSession, User, UserRole, utcnow,
)
from .email import EmailDeliveryUnavailable
from .passwords import hash_password, password_needs_rehash, validate_password, verify_password
from .mfa import (
    RECOVERY_CODE_COUNT, decrypt_secret, generate_recovery_codes,
    normalize_recovery_code, recovery_code_digest, verify_totp,
)
from .tokens import ADMIN_ENROLLMENT_TTL_SECONDS, issue_admin_enrollment_token

VERIFY_TTL = timedelta(hours=24)
RESET_TTL = timedelta(minutes=30)
SESSION_TTL = timedelta(days=7)
ACCESS_TOKEN_TTL = timedelta(minutes=15)
_dummy_hash = hash_password("not-a-real-user-password-value")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def canonical_email(value: str) -> str:
    email = value.strip().casefold()
    if email.count("@") != 1:
        raise ValueError("Enter a valid email address")
    local, domain = email.rsplit("@", 1)
    if not local or domain not in {"gmail.com", "googlemail.com"}:
        raise ValueError("Registration is limited to Gmail addresses")
    local = local.split("+", 1)[0].replace(".", "")
    if not local:
        raise ValueError("Enter a valid Gmail address")
    return f"{local}@gmail.com"


def token_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _event(db: Session, event_type: str, outcome: str, *, user_id: str | None = None,
           actor_id: str | None = None, session_id: str | None = None, request_id: str | None = None,
           metadata: dict | None = None) -> None:
    db.add(AuthSecurityEvent(
        id=str(uuid.uuid4()), event_type=event_type, outcome=outcome,
        actor_user_id=actor_id, subject_user_id=user_id, session_id=session_id,
        request_id=request_id, ip_digest=None,
        metadata_redacted=json.dumps(metadata or {}, sort_keys=True, separators=(",", ":")),
    ))


def _role(db: Session, name: str) -> Role:
    role = db.scalar(select(Role).where(Role.name == name))
    if role is None:
        role = Role(id=str(uuid.uuid4()), name=name)
        db.add(role)
        db.flush()
    return role


def register_user(db: Session, *, email: str, password: str, email_sender,
                  request_id: str, bootstrap_invitation: str | None = None) -> bool:
    if email_sender is None:
        raise EmailDeliveryUnavailable("Email verification delivery is not configured; registration was not created")
    address = canonical_email(email)
    validate_password(password)
    if db.scalar(select(User.id).where(User.email == address)) is not None:
        _event(db, "registration", "duplicate", request_id=request_id)
        db.commit()
        return False

    now = utcnow()
    bootstrap = None
    if bootstrap_invitation:
        digest = token_digest(bootstrap_invitation)
        bootstrap = db.scalar(select(AdminBootstrapState).where(
            AdminBootstrapState.invitation_digest == digest,
            AdminBootstrapState.email == address,
            AdminBootstrapState.consumed_at.is_(None),
            AdminBootstrapState.expires_at > now,
        ))
        if bootstrap is None:
            raise ValueError("Admin invitation is invalid or expired")

    user = User(id=str(uuid.uuid4()), username=address, email=address,
                password_hash=hash_password(password), active=False,
                account_status="pending_email_verification")
    db.add(user)
    role = _role(db, "admin" if bootstrap else "analyst")
    db.add(UserRole(user=user, role=role))
    raw_token = secrets.token_urlsafe(32)
    db.add(EmailVerificationToken(id=str(uuid.uuid4()), user_id=user.id,
                                  token_digest=token_digest(raw_token),
                                  created_at=now, expires_at=now + VERIFY_TTL))
    if bootstrap:
        bootstrap.consumed_at = now
        user.admin_approved_at = now
        db.flush()
        _event(db, "admin_bootstrap_invitation_consumed", "pending_email_verification",
               user_id=user.id, request_id=request_id,
               metadata={"operator": bootstrap.issued_by_operator})
    else:
        db.flush()
        _event(db, "registration", "verification_pending", user_id=user.id, request_id=request_id)
    try:
        db.flush()
        email_sender.send_verification(address, raw_token)
        db.commit()
    except IntegrityError:
        db.rollback()
        return False
    except Exception:
        db.rollback()
        raise
    return True


def verify_email(db: Session, token: str, *, request_id: str) -> tuple[User, bool]:
    now = utcnow()
    digest = token_digest(token)
    record = db.scalar(select(EmailVerificationToken).where(EmailVerificationToken.token_digest == digest))
    if record is None or record.consumed_at is not None or record.revoked_at is not None or _utc(record.expires_at) <= now:
        _event(db, "email_verification", "invalid_or_expired", request_id=request_id)
        db.commit()
        raise ValueError("Verification token is invalid or expired")
    consumed = db.execute(update(EmailVerificationToken).where(
        EmailVerificationToken.id == record.id,
        EmailVerificationToken.consumed_at.is_(None), EmailVerificationToken.revoked_at.is_(None),
        EmailVerificationToken.expires_at > now,
    ).values(consumed_at=now).execution_options(synchronize_session=False))
    if consumed.rowcount != 1:
        db.rollback()
        raise ValueError("Verification token is invalid or expired")
    user = db.get(User, record.user_id)
    if user is None or user.account_status != "pending_email_verification":
        db.rollback()
        raise ValueError("Verification token is invalid or expired")
    user.email_verified_at = now
    is_bootstrap_admin = "admin" in {link.role.name for link in user.role_links} and user.admin_approved_at is not None
    user.account_status = "pending_admin_mfa" if is_bootstrap_admin else "pending_admin_approval"
    _event(db, "email_verification", "verified", user_id=user.id, request_id=request_id)
    db.commit()
    return user, is_bootstrap_admin


def _verify_and_consume_totp(
    db: Session,
    *,
    user: User,
    credential: MfaCredential | None,
    totp_code: str,
    mfa_key: bytes | None,
    event_type: str,
    request_id: str | None = None,
    session_id: str | None = None,
) -> None:
    if credential is None or credential.enabled_at is None or mfa_key is None:
        _event(db, event_type, "mfa_unavailable", user_id=user.id, session_id=session_id, request_id=request_id)
        db.commit()
        raise PermissionError("MFA is unavailable")
    try:
        secret = decrypt_secret(credential.totp_secret_ciphertext, mfa_key)
        prior_counter = credential.last_accepted_counter
        accepted = verify_totp(secret, totp_code, last_counter=prior_counter)
    except Exception:
        accepted = None
    if accepted is None:
        _event(db, event_type, "admin_mfa_invalid", user_id=user.id, session_id=session_id, request_id=request_id)
        db.commit()
        raise PermissionError("Admin MFA code is invalid")
    counter_guard = (
        MfaCredential.last_accepted_counter.is_(None)
        if prior_counter is None
        else MfaCredential.last_accepted_counter == prior_counter
    )
    consumed = db.execute(
        update(MfaCredential)
        .where(
            MfaCredential.user_id == credential.user_id,
            MfaCredential.enabled_at.is_not(None),
            counter_guard,
        )
        .values(last_accepted_counter=accepted)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        _event(db, event_type, "admin_mfa_replay", user_id=user.id, session_id=session_id, request_id=request_id)
        db.commit()
        raise PermissionError("Admin MFA code has already been used")


def _consume_recovery_code(
    db: Session,
    *,
    user: User,
    credential: MfaCredential | None,
    recovery_code: str,
    request_id: str | None = None,
) -> None:
    if credential is None or credential.enabled_at is None:
        _event(db, "mfa_recovery_code", "unavailable", user_id=user.id, request_id=request_id)
        db.commit()
        raise PermissionError("MFA is not enabled")
    try:
        normalized = normalize_recovery_code(recovery_code)
    except ValueError:
        _event(db, "mfa_recovery_code", "failed", user_id=user.id, request_id=request_id,
               metadata={"reason": "invalid_format"})
        db.commit()
        raise PermissionError("Recovery code is invalid or already used") from None
    digest = recovery_code_digest(user.id, normalized)
    now = utcnow()
    consumed = db.execute(
        update(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user.id,
            MfaRecoveryCode.code_digest == digest,
            MfaRecoveryCode.used_at.is_(None),
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        existing = db.scalar(
            select(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == user.id,
                MfaRecoveryCode.code_digest == digest,
            )
        )
        reason = "already_used" if existing is not None else "invalid"
        _event(db, "mfa_recovery_code", "failed", user_id=user.id, request_id=request_id,
               metadata={"reason": reason})
        db.commit()
        raise PermissionError("Recovery code is invalid or already used")
    remaining = db.scalar(
        select(func.count())
        .select_from(MfaRecoveryCode)
        .where(MfaRecoveryCode.user_id == user.id, MfaRecoveryCode.used_at.is_(None))
    ) or 0
    _event(db, "mfa_recovery_code", "used", user_id=user.id, request_id=request_id,
           metadata={"remaining_codes": remaining})
    if remaining == 0:
        _event(db, "mfa_recovery_codes_exhausted", "exhausted", user_id=user.id, request_id=request_id,
               metadata={"remaining_codes": 0})
    db.commit()


def authenticate_password(db: Session, *, email: str, password: str, totp_code: str | None = None,
                          recovery_code: str | None = None, mfa_key: bytes | None = None,
                          request_id: str | None = None):
    try:
        address = canonical_email(email)
    except ValueError:
        address = "invalid@example.invalid"
    user = db.scalar(select(User).where(User.email == address))
    if user is None or not user.password_hash:
        verify_password(_dummy_hash, password)
        valid = False
    else:
        valid = verify_password(user.password_hash, password)
    if not valid or user is None:
        _event(db, "login", "invalid_credentials", request_id=request_id)
        db.commit()
        return None
    if not user.active or user.account_status != "active" or user.email_verified_at is None or user.admin_approved_at is None:
        _event(db, "login", user.account_status, user_id=user.id, request_id=request_id)
        db.commit()
        return user
    credential = db.get(MfaCredential, user.id)
    user_roles = set(db.scalars(select(Role.name).join(UserRole).where(UserRole.user_id == user.id)).all())
    requires_mfa = ("admin" in user_roles) or (credential is not None and credential.enabled_at is not None)
    if requires_mfa:
        if totp_code and recovery_code:
            raise PermissionError("Provide either a TOTP code or a recovery code, not both")
        if not totp_code and not recovery_code:
            _event(db, "login", "admin_mfa_required", user_id=user.id, request_id=request_id)
            db.commit()
            raise PermissionError("Admin MFA is required")
        if recovery_code:
            _consume_recovery_code(db, user=user, credential=credential, recovery_code=recovery_code,
                                   request_id=request_id)
        else:
            assert totp_code is not None
            _verify_and_consume_totp(db, user=user, credential=credential, totp_code=totp_code,
                                     mfa_key=mfa_key, event_type="login", request_id=request_id)
            db.commit()
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    return user


def get_recovery_code_status(db: Session, *, user_id: str) -> dict:
    credential = db.get(MfaCredential, user_id)
    mfa_enabled = credential is not None and credential.enabled_at is not None
    rows = db.scalars(
        select(MfaRecoveryCode)
        .where(MfaRecoveryCode.user_id == user_id)
        .order_by(MfaRecoveryCode.created_at.desc())
    ).all()
    remaining = sum(1 for row in rows if row.used_at is None)
    last_generated = _utc(rows[0].created_at).isoformat().replace("+00:00", "Z") if rows else None
    return {
        "mfa_enabled": mfa_enabled,
        "total_codes": len(rows),
        "remaining_codes": remaining,
        "last_generated_at": last_generated,
    }


def generate_mfa_recovery_codes(
    db: Session,
    *,
    user_id: str,
    session_id: str,
    password: str,
    totp_code: str,
    mfa_key: bytes | None,
    request_id: str,
) -> tuple[list[str], bool]:
    user = db.get(User, user_id)
    if (
        user is None
        or not user.active
        or user.account_status != "active"
        or user.email_verified_at is None
        or user.admin_approved_at is None
    ):
        raise PermissionError("Account is unavailable")
    credential = db.get(MfaCredential, user.id)
    if credential is None or credential.enabled_at is None:
        raise ValueError("MFA must be enabled before generating recovery codes")
    if not user.password_hash or not verify_password(user.password_hash, password):
        _event(
            db,
            "mfa_recovery_codes_reauth",
            "failed",
            user_id=user.id,
            actor_id=user.id,
            session_id=session_id,
            request_id=request_id,
            metadata={"reason": "invalid_password"},
        )
        db.commit()
        raise PermissionError("Reauthentication failed")
    _verify_and_consume_totp(
        db,
        user=user,
        credential=credential,
        totp_code=totp_code,
        mfa_key=mfa_key,
        event_type="mfa_recovery_codes_reauth",
        request_id=request_id,
        session_id=session_id,
    )
    prior_rows = db.scalars(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)).all()
    regenerated = len(prior_rows) > 0
    prior_unused = sum(1 for row in prior_rows if row.used_at is None)
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    now = utcnow()
    codes = generate_recovery_codes(RECOVERY_CODE_COUNT)
    for code in codes:
        normalized = normalize_recovery_code(code)
        db.add(
            MfaRecoveryCode(
                id=str(uuid.uuid4()),
                user_id=user.id,
                code_digest=recovery_code_digest(user.id, normalized),
                created_at=now,
            )
        )
    _event(
        db,
        "mfa_recovery_codes_regenerated" if regenerated else "mfa_recovery_codes_generated",
        "success",
        user_id=user.id,
        actor_id=user.id,
        session_id=session_id,
        request_id=request_id,
        metadata={"count": len(codes), "revoked_previous_count": prior_unused},
    )
    db.commit()
    return codes, regenerated


def issue_admin_invitation(db: Session, *, email: str, issued_by_operator: str) -> str:
    address = canonical_email(email)
    now = utcnow()
    active_admins = db.scalar(select(func.count()).select_from(User).join(UserRole).join(Role).where(
        UserRole.role_id == Role.id, Role.name == "admin", User.active.is_(True), User.account_status == "active"))
    if active_admins:
        raise ValueError("An active Admin already exists")
    bootstrap = db.get(AdminBootstrapState, 1)
    if bootstrap and bootstrap.completed_by_user_id is not None:
        raise ValueError("The first Admin bootstrap has already been completed")
    if bootstrap and bootstrap.consumed_at is None and _utc(bootstrap.expires_at) > now:
        raise ValueError("A valid Admin bootstrap invitation already exists")
    raw = secrets.token_urlsafe(32)
    if bootstrap is None:
        bootstrap = AdminBootstrapState(id=1, email=address, invitation_digest=token_digest(raw),
                                        issued_by_operator=issued_by_operator[:120], issued_at=now,
                                        expires_at=now + timedelta(hours=1))
        db.add(bootstrap)
    else:
        bootstrap.email = address
        bootstrap.invitation_digest = token_digest(raw)
        bootstrap.issued_by_operator = issued_by_operator[:120]
        bootstrap.issued_at = now
        bootstrap.expires_at = now + timedelta(hours=1)
        bootstrap.consumed_at = None
        bootstrap.completed_by_user_id = None
    _event(db, "admin_bootstrap_invitation_issued", "success",
           metadata={"operator": issued_by_operator[:120]})
    db.commit()
    return raw


def bootstrap_existing_admin(db: Session, *, email: str, secret: str,
                             issued_by_operator: str) -> User:
    if not isinstance(secret, str) or len(secret) < 43:
        raise ValueError("Admin bootstrap secret must contain at least 43 characters")
    if not issued_by_operator.strip():
        raise ValueError("Operator identity is required")

    address = canonical_email(email)
    now = utcnow()
    active_admins = db.scalar(select(func.count()).select_from(User).join(UserRole).join(Role).where(
        UserRole.role_id == Role.id, Role.name == "admin",
        User.active.is_(True), User.account_status == "active",
    ))
    if active_admins:
        raise ValueError("An active Admin already exists")

    user = db.scalar(select(User).where(User.email == address))
    if user is None:
        raise ValueError("The existing verified user account does not exist")
    if user.email_verified_at is None:
        raise ValueError("The existing user email is not verified")

    secret_digest = token_digest(secret)
    bootstrap = db.get(AdminBootstrapState, 1)
    if bootstrap is not None:
        if bootstrap.consumed_at is not None or bootstrap.completed_by_user_id is not None:
            raise ValueError("The Admin bootstrap secret has already been used")
        if _utc(bootstrap.expires_at) > now:
            if (
                bootstrap.email != address
                or not secrets.compare_digest(bootstrap.invitation_digest, secret_digest)
            ):
                raise ValueError("The Admin bootstrap secret is invalid")

    try:
        if bootstrap is None:
            bootstrap = AdminBootstrapState(
                id=1,
                email=address,
                invitation_digest=secret_digest,
                issued_by_operator=issued_by_operator[:120],
                issued_at=now,
                expires_at=now + timedelta(hours=1),
                consumed_at=now,
                completed_by_user_id=user.id,
            )
            db.add(bootstrap)
            db.flush()
        elif _utc(bootstrap.expires_at) > now:
            claimed = db.execute(update(AdminBootstrapState).where(
                AdminBootstrapState.id == 1,
                AdminBootstrapState.consumed_at.is_(None),
                AdminBootstrapState.email == address,
                AdminBootstrapState.invitation_digest == secret_digest,
            ).values(
                consumed_at=now,
                completed_by_user_id=user.id,
            ).execution_options(synchronize_session=False))
            if claimed.rowcount != 1:
                raise ValueError("The Admin bootstrap is already in progress")
        else:
            claimed = db.execute(update(AdminBootstrapState).where(
                AdminBootstrapState.id == 1,
                AdminBootstrapState.consumed_at.is_(None),
                AdminBootstrapState.expires_at <= now,
            ).values(
                email=address,
                invitation_digest=secret_digest,
                issued_by_operator=issued_by_operator[:120],
                issued_at=now,
                expires_at=now + timedelta(hours=1),
                consumed_at=now,
                completed_by_user_id=user.id,
            ).execution_options(synchronize_session=False))
            if claimed.rowcount != 1:
                raise ValueError("The Admin bootstrap is already in progress")

        role = _role(db, "admin")
        existing_roles = {link.role.name for link in user.role_links}
        if "admin" not in existing_roles:
            db.add(UserRole(user=user, role=role))
        user.admin_approved_at = now
        user.account_status = "pending_admin_mfa"
        user.active = False
        db.execute(update(UserSession).where(
            UserSession.user_id == user.id,
            UserSession.revoked.is_(False),
        ).values(revoked=True).execution_options(synchronize_session=False))
        _event(
            db,
            "first_admin_bootstrap",
            "success",
            user_id=user.id,
            metadata={"operator": issued_by_operator[:120]},
        )
        db.commit()
        return user
    except (IntegrityError, OperationalError) as exc:
        db.rollback()
        raise ValueError("The Admin bootstrap is already in progress") from exc
    except Exception:
        db.rollback()
        raise


def register_admin_enrollment_token(
    db: Session,
    *,
    user_id: str,
    jti: str,
    issued_by_operator: str,
    expires_at: datetime,
    commit: bool = True,
) -> AdminMfaEnrollmentToken:
    now = utcnow()
    db.execute(
        update(AdminMfaEnrollmentToken)
        .where(
            AdminMfaEnrollmentToken.user_id == user_id,
            AdminMfaEnrollmentToken.consumed_at.is_(None),
            AdminMfaEnrollmentToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
        .execution_options(synchronize_session=False)
    )
    record = AdminMfaEnrollmentToken(
        id=str(uuid.uuid4()),
        user_id=user_id,
        token_jti_digest=token_digest(jti),
        issued_by_operator=issued_by_operator[:120],
        created_at=now,
        expires_at=expires_at,
    )
    db.add(record)
    if commit:
        db.commit()
    return record


def reissue_admin_enrollment(
    db: Session,
    *,
    settings,
    private_key,
    email: str,
    secret: str,
    issued_by_operator: str,
) -> str:
    if not isinstance(issued_by_operator, str) or not issued_by_operator.strip():
        raise ValueError("Operator identity is required")
    operator = issued_by_operator.strip()[:120]
    if not isinstance(secret, str) or len(secret) < 43:
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "unauthorized",
            metadata={"operator": operator, "reason": "invalid_secret_format"},
        )
        db.commit()
        raise PermissionError("Admin enrollment reissue authorization failed")

    address = canonical_email(email)
    active_admins = db.scalar(select(func.count()).select_from(User).join(UserRole).join(Role).where(
        UserRole.role_id == Role.id, Role.name == "admin",
        User.active.is_(True), User.account_status == "active",
    ))
    if active_admins:
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            metadata={"operator": operator, "reason": "active_admin_exists"},
        )
        db.commit()
        raise ValueError("An active Admin already exists")

    bootstrap = db.get(AdminBootstrapState, 1)
    if (
        bootstrap is None
        or bootstrap.consumed_at is None
        or bootstrap.completed_by_user_id is None
    ):
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            metadata={"operator": operator, "reason": "bootstrap_not_completed"},
        )
        db.commit()
        raise ValueError("First Admin bootstrap has not been completed")

    if not secrets.compare_digest(bootstrap.invitation_digest, token_digest(secret)):
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "unauthorized",
            user_id=bootstrap.completed_by_user_id,
            metadata={"operator": operator, "reason": "authorization_failed"},
        )
        db.commit()
        raise PermissionError("Admin enrollment reissue authorization failed")

    user = db.scalar(select(User).where(User.email == address))
    if (
        user is None
        or bootstrap.completed_by_user_id != user.id
        or bootstrap.email != address
    ):
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            user_id=user.id if user else None,
            metadata={"operator": operator, "reason": "not_bootstrapped_admin"},
        )
        db.commit()
        raise ValueError("Target account is not the approved pending First Admin")

    user_roles = set(db.scalars(select(Role.name).join(UserRole).where(UserRole.user_id == user.id)).all())
    if "admin" not in user_roles:
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            user_id=user.id,
            metadata={"operator": operator, "reason": "missing_admin_role"},
        )
        db.commit()
        raise ValueError("Target account does not hold the admin role")

    if (
        user.account_status != "pending_admin_mfa"
        or user.active
        or user.email_verified_at is None
        or user.admin_approved_at is None
    ):
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            user_id=user.id,
            metadata={"operator": operator, "reason": f"invalid_status_{user.account_status}"},
        )
        db.commit()
        raise ValueError("Target account is not pending Admin MFA enrollment")

    credential = db.get(MfaCredential, user.id)
    if credential is not None and credential.enabled_at is not None:
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "rejected",
            user_id=user.id,
            metadata={"operator": operator, "reason": "mfa_already_enabled"},
        )
        db.commit()
        raise ValueError("Admin MFA is already enabled")

    now = utcnow()
    jti = secrets.token_urlsafe(24)
    try:
        register_admin_enrollment_token(
            db,
            user_id=user.id,
            jti=jti,
            issued_by_operator=operator,
            expires_at=now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
            commit=False,
        )
        token = issue_admin_enrollment_token(
            settings=settings,
            private_key=private_key,
            user_id=user.id,
            jti=jti,
            issued_at=now,
        )
        _event(
            db,
            "admin_mfa_enrollment_reissue",
            "issued",
            user_id=user.id,
            metadata={"operator": operator},
        )
        db.commit()
        return token
    except Exception:
        db.rollback()
        raise


def _active_enrollment_token(
    db: Session, *, user_id: str, jti: str, now: datetime
) -> AdminMfaEnrollmentToken:
    row = db.scalar(
        select(AdminMfaEnrollmentToken).where(
            AdminMfaEnrollmentToken.user_id == user_id,
            AdminMfaEnrollmentToken.token_jti_digest == token_digest(jti),
        )
    )
    if (
        row is None
        or row.revoked_at is not None
        or row.consumed_at is not None
        or _utc(row.expires_at) <= now
    ):
        raise ValueError("Admin MFA enrollment token is invalid or expired")
    return row


def setup_admin_mfa(db: Session, *, user_id: str, jti: str, mfa_key: bytes, key_id: str):
    from .mfa import encrypt_secret, new_totp_secret
    now = utcnow()
    _active_enrollment_token(db, user_id=user_id, jti=jti, now=now)
    user = db.get(User, user_id)
    user_roles = set(db.scalars(select(Role.name).join(UserRole).where(UserRole.user_id == user_id)).all()) if user else set()
    if (user is None or user.account_status != "pending_admin_mfa" or user.email_verified_at is None
            or user.admin_approved_at is None or "admin" not in user_roles):
        raise ValueError("Admin MFA enrollment is unavailable")
    credential = db.get(MfaCredential, user.id)
    if credential is not None and credential.enabled_at is not None:
        raise ValueError("Admin MFA is already enabled")
    if credential is None:
        secret = new_totp_secret()
        credential = MfaCredential(user_id=user.id, totp_secret_ciphertext=encrypt_secret(secret, mfa_key),
                                   encryption_key_id=key_id)
        db.add(credential)
    else:
        secret = decrypt_secret(credential.totp_secret_ciphertext, mfa_key)
    _event(db, "admin_mfa_setup", "success", user_id=user.id)
    db.commit()
    return secret, user.email


def confirm_admin_mfa(db: Session, *, user_id: str, jti: str, code: str, mfa_key: bytes) -> User:
    now = utcnow()
    token_row = _active_enrollment_token(db, user_id=user_id, jti=jti, now=now)
    user = db.get(User, user_id)
    credential = db.get(MfaCredential, user_id)
    user_roles = set(db.scalars(select(Role.name).join(UserRole).where(UserRole.user_id == user_id)).all()) if user else set()
    if (user is None or credential is None or credential.enabled_at is not None
            or user.account_status != "pending_admin_mfa"
            or "admin" not in user_roles):
        raise ValueError("Admin MFA enrollment is unavailable")
    secret = decrypt_secret(credential.totp_secret_ciphertext, mfa_key)
    prior_counter = credential.last_accepted_counter
    counter = verify_totp(secret, code, last_counter=prior_counter)
    if counter is None:
        raise ValueError("Admin MFA code is invalid")
    token_consumed = db.execute(update(AdminMfaEnrollmentToken).where(
        AdminMfaEnrollmentToken.id == token_row.id,
        AdminMfaEnrollmentToken.consumed_at.is_(None),
        AdminMfaEnrollmentToken.revoked_at.is_(None),
        AdminMfaEnrollmentToken.expires_at > now,
    ).values(consumed_at=now).execution_options(synchronize_session=False))
    if token_consumed.rowcount != 1:
        db.rollback()
        raise ValueError("Admin MFA enrollment token is invalid or expired")
    counter_guard = (MfaCredential.last_accepted_counter.is_(None) if prior_counter is None
                     else MfaCredential.last_accepted_counter == prior_counter)
    consumed = db.execute(update(MfaCredential).where(
        MfaCredential.user_id == user.id, MfaCredential.enabled_at.is_(None), counter_guard,
    ).values(last_accepted_counter=counter, enabled_at=now).execution_options(synchronize_session=False))
    if consumed.rowcount != 1:
        db.rollback()
        raise ValueError("Admin MFA code has already been used")
    user.account_status = "active"
    user.active = True
    bootstrap = db.get(AdminBootstrapState, 1)
    if bootstrap and bootstrap.consumed_at is not None and bootstrap.completed_by_user_id is None:
        bootstrap.completed_by_user_id = user.id
    _event(db, "admin_mfa_enabled", "success", user_id=user.id)
    db.commit()
    return user


def create_session(db: Session, *, user: User, request_id: str) -> tuple[UserSession, RefreshTokenFamily, str]:
    now = utcnow()
    session = UserSession(id=str(uuid.uuid4()), user_id=user.id, created_at=now,
                          expires_at=now + SESSION_TTL, revoked=False,
                          trust_level="standard", untrusted_content_seen=False)
    family = RefreshTokenFamily(id=str(uuid.uuid4()), user_id=user.id, session_id=session.id,
                                created_at=now, absolute_expires_at=now + SESSION_TTL)
    raw = secrets.token_urlsafe(48)
    refresh = RefreshToken(id=str(uuid.uuid4()), family_id=family.id, token_digest=token_digest(raw),
                           created_at=now, expires_at=now + SESSION_TTL)
    db.add(session)
    db.flush()
    db.add(family)
    db.flush()
    db.add(refresh)
    _event(db, "login", "success", user_id=user.id, session_id=session.id, request_id=request_id)
    db.commit()
    return session, family, raw


def rotate_refresh_token(db: Session, raw_token: str, *, request_id: str):
    now = utcnow()
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_digest == token_digest(raw_token)))
    if row is None:
        _event(db, "refresh", "invalid_token", request_id=request_id)
        db.commit()
        raise ValueError("Refresh token is invalid")
    family = db.get(RefreshTokenFamily, row.family_id)
    session = db.get(UserSession, family.session_id) if family else None
    if row.consumed_at is not None:
        if family:
            family.revoked_at = now
            family.revoked_reason = "refresh_reuse_detected"
        if session:
            session.revoked = True
        _event(db, "refresh_reuse", "family_revoked", user_id=family.user_id if family else None,
               session_id=family.session_id if family else None, request_id=request_id)
        db.commit()
        raise ValueError("Refresh token reuse detected; session revoked")
    if (family is None or session is None or _utc(row.expires_at) <= now
            or _utc(family.absolute_expires_at) <= now or family.revoked_at is not None
            or session.revoked or _utc(session.expires_at) <= now):
        raise ValueError("Refresh token is expired or revoked")
    user = db.get(User, family.user_id)
    if user is None or not user.active or user.account_status != "active":
        raise ValueError("Account is unavailable")
    consumed = db.execute(update(RefreshToken).where(
        RefreshToken.id == row.id, RefreshToken.consumed_at.is_(None), RefreshToken.revoked_at.is_(None),
        RefreshToken.expires_at > now,
    ).values(consumed_at=now).execution_options(synchronize_session=False))
    if consumed.rowcount != 1:
        family.revoked_at = now
        family.revoked_reason = "refresh_reuse_detected"
        session.revoked = True
        _event(db, "refresh_reuse", "family_revoked", user_id=family.user_id,
               session_id=family.session_id, request_id=request_id)
        db.commit()
        raise ValueError("Refresh token was already used")
    raw_new = secrets.token_urlsafe(48)
    new_row = RefreshToken(id=str(uuid.uuid4()), family_id=family.id,
                           token_digest=token_digest(raw_new), created_at=now,
                           expires_at=min(now + SESSION_TTL, _utc(family.absolute_expires_at)))
    db.add(new_row)
    db.flush()
    row.replaced_by_token_id = new_row.id
    _event(db, "refresh", "rotated", user_id=user.id, session_id=session.id, request_id=request_id)
    db.commit()
    return user, session, raw_new


def logout_session(db: Session, *, session_id: str | None, refresh_token: str | None,
                   request_id: str) -> None:
    now = utcnow()
    family = None
    if refresh_token:
        row = db.scalar(select(RefreshToken).where(RefreshToken.token_digest == token_digest(refresh_token)))
        if row:
            family = db.get(RefreshTokenFamily, row.family_id)
    if session_id:
        session = db.get(UserSession, session_id)
        if session:
            session.revoked = True
            if family is None:
                family = db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.session_id == session_id))
    if family:
        family.revoked_at = now
        family.revoked_reason = "logout"
        session = db.get(UserSession, family.session_id)
        if session:
            session.revoked = True
        _event(db, "logout", "success", user_id=family.user_id, session_id=family.session_id,
               request_id=request_id)
    db.commit()


def request_password_reset(db: Session, *, email: str, email_sender, request_id: str) -> bool:
    if email_sender is None:
        return False
    try:
        address = canonical_email(email)
    except ValueError:
        _event(db, "password_reset_request", "accepted", request_id=request_id)
        db.commit()
        return False
    user = db.scalar(select(User).where(User.email == address, User.active.is_(True), User.account_status == "active"))
    if user is None:
        _event(db, "password_reset_request", "accepted", request_id=request_id)
        db.commit()
        return False
    now = utcnow()
    raw = secrets.token_urlsafe(32)
    row = PasswordResetToken(id=str(uuid.uuid4()), user_id=user.id, token_digest=token_digest(raw),
                             created_at=now, expires_at=now + RESET_TTL)
    db.add(row)
    try:
        db.flush()
        email_sender.send_password_reset(address, raw)
        _event(db, "password_reset_request", "sent", user_id=user.id, request_id=request_id)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return True


def reset_password(db: Session, *, token: str, password: str, request_id: str) -> User:
    validate_password(password)
    now = utcnow()
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_digest == token_digest(token)))
    if row is None or row.consumed_at is not None or row.revoked_at is not None or _utc(row.expires_at) <= now:
        raise ValueError("Password reset token is invalid or expired")
    consumed = db.execute(update(PasswordResetToken).where(
        PasswordResetToken.id == row.id, PasswordResetToken.consumed_at.is_(None),
        PasswordResetToken.revoked_at.is_(None), PasswordResetToken.expires_at > now,
    ).values(consumed_at=now).execution_options(synchronize_session=False))
    if consumed.rowcount != 1:
        db.rollback()
        raise ValueError("Password reset token is invalid or expired")
    user = db.get(User, row.user_id)
    if user is None:
        db.rollback()
        raise ValueError("Password reset token is invalid or expired")
    user.password_hash = hash_password(password)
    for other in db.scalars(select(PasswordResetToken).where(
            PasswordResetToken.user_id == user.id, PasswordResetToken.id != row.id,
            PasswordResetToken.consumed_at.is_(None))):
        other.revoked_at = now
    for family in db.scalars(select(RefreshTokenFamily).where(
            RefreshTokenFamily.user_id == user.id, RefreshTokenFamily.revoked_at.is_(None))):
        family.revoked_at = now
        family.revoked_reason = "password_reset"
        session = db.get(UserSession, family.session_id)
        if session:
            session.revoked = True
    _event(db, "password_reset", "success", user_id=user.id, request_id=request_id)
    db.commit()
    return user


def decide_account(db: Session, *, target_id: str, admin: User, decision: str,
                   reason: str | None = None) -> User:
    if target_id == admin.id:
        raise PermissionError("Administrators cannot approve or reject their own account")
    target = db.get(User, target_id)
    if target is None:
        raise LookupError("Account not found")
    if target.account_status != "pending_admin_approval" or target.email_verified_at is None:
        raise ValueError("Account is not awaiting administrator approval")
    now = utcnow()
    target.account_status = "active" if decision == "approve" else "rejected"
    target.active = decision == "approve"
    target.admin_approved_at = now if decision == "approve" else None
    db.add(AdminAccountDecision(id=str(uuid.uuid4()), target_user_id=target.id, admin_user_id=admin.id,
                                decision=decision, decided_at=now,
                                reason_redacted=(reason or "")[:300] or None))
    _event(db, "admin_account_decision", decision, user_id=target.id, actor_id=admin.id,
           metadata={"reason_present": bool(reason)})
    db.commit()
    return target


SYSTEM_ROLES = ("analyst", "approver", "auditor", "evaluator", "admin")


def _iso(value: datetime | None) -> str | None:
    return _utc(value).isoformat().replace("+00:00", "Z") if value is not None else None


def _active_admin_count(db: Session) -> int:
    return int(
        db.scalar(
            select(func.count(func.distinct(User.id)))
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(Role.name == "admin", User.active.is_(True), User.account_status == "active")
        )
        or 0
    )


def _user_role_names(db: Session, user_id: str) -> list[str]:
    rows = db.scalars(
        select(Role.name).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user_id)
    ).all()
    return sorted(set(rows))


def _revoke_user_sessions(db: Session, *, user_id: str, reason: str, now: datetime) -> int:
    revoked_sessions = db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked.is_(False))
        .values(revoked=True)
        .execution_options(synchronize_session=False)
    )
    db.execute(
        update(RefreshTokenFamily)
        .where(RefreshTokenFamily.user_id == user_id, RefreshTokenFamily.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason)
        .execution_options(synchronize_session=False)
    )
    return int(revoked_sessions.rowcount or 0)


def _serialize_session(session: UserSession, family: RefreshTokenFamily | None,
                       *, current_session_id: str, now: datetime) -> dict:
    expires = _utc(session.expires_at)
    is_active = (not session.revoked) and (expires > now) and (family is None or family.revoked_at is None)
    return {
        "session_id": session.id,
        "created_at": _iso(session.created_at),
        "expires_at": _iso(session.expires_at),
        "revoked": bool(session.revoked or (family is not None and family.revoked_at is not None)),
        "active": is_active,
        "trust_level": session.trust_level,
        "untrusted_content_seen": bool(session.untrusted_content_seen),
        "revoked_at": _iso(family.revoked_at) if family is not None else None,
        "revoked_reason": family.revoked_reason if family is not None else None,
        "is_current_session": session.id == current_session_id,
    }


def list_admin_users(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    search: str | None = None,
    status: str | None = None,
    role: str | None = None,
) -> dict:
    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    filters = []
    if search and search.strip():
        term = search.strip().casefold()
        filters.append(func.lower(func.coalesce(User.email, "")).contains(term, autoescape=True))
    if status and status.strip():
        filters.append(User.account_status == status.strip())
    if role and role.strip():
        role_subquery = select(UserRole.user_id).join(Role, Role.id == UserRole.role_id).where(Role.name == role.strip())
        filters.append(User.id.in_(role_subquery))

    total = int(db.scalar(select(func.count()).select_from(User).where(*filters)) or 0)
    offset = (page - 1) * page_size
    users = db.scalars(
        select(User)
        .where(*filters)
        .order_by(User.created_at.desc(), User.id.asc())
        .offset(offset)
        .limit(page_size)
    ).all()

    user_ids = [u.id for u in users]
    roles_map: dict[str, list[str]] = {uid: [] for uid in user_ids}
    mfa_set: set[str] = set()
    last_login_map: dict[str, datetime] = {}
    active_sessions_map: dict[str, int] = {uid: 0 for uid in user_ids}
    now = utcnow()

    if user_ids:
        for uid, role_name in db.execute(
            select(UserRole.user_id, Role.name)
            .join(Role, Role.id == UserRole.role_id)
            .where(UserRole.user_id.in_(user_ids))
        ).all():
            roles_map[uid].append(role_name)
        for uid in db.scalars(
            select(MfaCredential.user_id).where(
                MfaCredential.user_id.in_(user_ids), MfaCredential.enabled_at.is_not(None)
            )
        ).all():
            mfa_set.add(uid)
        for uid, occurred_at in db.execute(
            select(AuthSecurityEvent.subject_user_id, func.max(AuthSecurityEvent.occurred_at))
            .where(
                AuthSecurityEvent.subject_user_id.in_(user_ids),
                AuthSecurityEvent.event_type == "login",
                AuthSecurityEvent.outcome == "success",
            )
            .group_by(AuthSecurityEvent.subject_user_id)
        ).all():
            if uid is not None and occurred_at is not None:
                last_login_map[uid] = occurred_at
        for sess in db.scalars(
            select(UserSession).where(UserSession.user_id.in_(user_ids), UserSession.revoked.is_(False))
        ).all():
            if _utc(sess.expires_at) > now:
                active_sessions_map[sess.user_id] = active_sessions_map.get(sess.user_id, 0) + 1

    items = [
        {
            "id": u.id,
            "email": u.email,
            "username": u.username,
            "account_status": u.account_status,
            "active": bool(u.active),
            "email_verified": u.email_verified_at is not None,
            "email_verified_at": _iso(u.email_verified_at),
            "admin_approved": u.admin_approved_at is not None,
            "admin_approved_at": _iso(u.admin_approved_at),
            "mfa_enabled": u.id in mfa_set,
            "roles": sorted(set(roles_map.get(u.id, []))),
            "active_sessions_count": active_sessions_map.get(u.id, 0),
            "created_at": _iso(u.created_at),
            "last_login_at": _iso(last_login_map.get(u.id)),
        }
        for u in users
    ]
    total_pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "available_roles": list(SYSTEM_ROLES),
    }


def list_user_sessions(db: Session, *, target_id: str, current_session_id: str) -> list[dict]:
    user = db.get(User, target_id)
    if user is None:
        raise LookupError("Account not found")
    rows = db.execute(
        select(UserSession, RefreshTokenFamily)
        .outerjoin(RefreshTokenFamily, RefreshTokenFamily.session_id == UserSession.id)
        .where(UserSession.user_id == target_id)
        .order_by(UserSession.created_at.desc())
    ).all()
    now = utcnow()
    return [_serialize_session(sess, family, current_session_id=current_session_id, now=now) for sess, family in rows]


def get_admin_user_detail(db: Session, *, user_id: str, current_session_id: str) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise LookupError("Account not found")
    roles = _user_role_names(db, user.id)
    cred = db.get(MfaCredential, user.id)
    mfa_enabled = cred is not None and cred.enabled_at is not None
    last_login = db.scalar(
        select(func.max(AuthSecurityEvent.occurred_at)).where(
            AuthSecurityEvent.subject_user_id == user.id,
            AuthSecurityEvent.event_type == "login",
            AuthSecurityEvent.outcome == "success",
        )
    )
    sessions = list_user_sessions(db, target_id=user.id, current_session_id=current_session_id)
    events = db.scalars(
        select(AuthSecurityEvent)
        .where(AuthSecurityEvent.subject_user_id == user.id)
        .order_by(AuthSecurityEvent.occurred_at.desc())
        .limit(15)
    ).all()
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "account_status": user.account_status,
        "active": bool(user.active),
        "email_verified": user.email_verified_at is not None,
        "email_verified_at": _iso(user.email_verified_at),
        "admin_approved": user.admin_approved_at is not None,
        "admin_approved_at": _iso(user.admin_approved_at),
        "mfa_enabled": mfa_enabled,
        "roles": roles,
        "active_sessions_count": sum(1 for item in sessions if item["active"]),
        "created_at": _iso(user.created_at),
        "updated_at": _iso(user.updated_at),
        "last_login_at": _iso(last_login),
        "available_roles": list(SYSTEM_ROLES),
        "sessions": sessions,
        "recent_events": [
            {
                "id": ev.id,
                "event_type": ev.event_type,
                "outcome": ev.outcome,
                "occurred_at": _iso(ev.occurred_at),
                "actor_user_id": ev.actor_user_id,
                "metadata": json.loads(ev.metadata_redacted or "{}"),
            }
            for ev in events
        ],
    }


def update_account_status(
    db: Session,
    *,
    target_id: str,
    actor: User,
    status: str,
    reason: str | None = None,
    request_id: str | None = None,
) -> dict:
    if target_id == actor.id:
        raise PermissionError("Administrators cannot change their own account status")
    target = db.get(User, target_id)
    if target is None:
        raise LookupError("Account not found")
    target_roles = set(_user_role_names(db, target.id))
    cred = db.get(MfaCredential, target.id)
    mfa_enabled = cred is not None and cred.enabled_at is not None

    if status == "active":
        if target.email_verified_at is None or target.admin_approved_at is None:
            raise ValueError("Verified and approved accounts are required for activation")
        if "admin" in target_roles and not mfa_enabled:
            raise ValueError("Administrator accounts must complete TOTP MFA enrollment before activation")
    elif target.account_status == "active" and target.active and "admin" in target_roles:
        if _active_admin_count(db) <= 1:
            raise ValueError("Cannot suspend or disable the last active Administrator")

    now = utcnow()
    previous_status = target.account_status
    target.account_status = status
    target.active = status == "active"
    revoked_sessions = 0
    if status != "active":
        revoked_sessions = _revoke_user_sessions(
            db, user_id=target.id, reason=f"account_{status}", now=now
        )
    db.add(
        AdminAccountDecision(
            id=str(uuid.uuid4()),
            target_user_id=target.id,
            admin_user_id=actor.id,
            decision=status,
            decided_at=now,
            reason_redacted=(reason or "")[:300] or None,
        )
    )
    _event(
        db,
        "admin_account_status",
        status,
        user_id=target.id,
        actor_id=actor.id,
        request_id=request_id,
        metadata={
            "previous_status": previous_status,
            "new_status": status,
            "revoked_sessions": revoked_sessions,
            "reason_present": bool(reason and reason.strip()),
        },
    )
    db.commit()
    return {"id": target.id, "status": target.account_status, "revoked_sessions": revoked_sessions}


def _issue_enrollment_token_for_pending_admin(
    db: Session,
    *,
    target: User,
    operator_id: str,
    settings,
    private_key,
    now: datetime,
) -> str:
    jti = secrets.token_urlsafe(24)
    register_admin_enrollment_token(
        db,
        user_id=target.id,
        jti=jti,
        issued_by_operator=operator_id,
        expires_at=now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
        commit=False,
    )
    return issue_admin_enrollment_token(
        settings=settings,
        private_key=private_key,
        user_id=target.id,
        jti=jti,
        issued_at=now,
    )


def grant_user_role(
    db: Session,
    *,
    target_id: str,
    actor: User,
    role_name: str,
    settings=None,
    private_key=None,
    request_id: str | None = None,
) -> dict:
    if role_name not in SYSTEM_ROLES:
        raise ValueError("Unsupported role")
    target = db.get(User, target_id)
    if target is None:
        raise LookupError("Account not found")
    if target.email_verified_at is None or target.admin_approved_at is None or target.account_status == "rejected":
        raise ValueError("Account must be email-verified and approved before managing roles")
    role_obj = _role(db, role_name)
    existing = db.scalar(
        select(UserRole).where(UserRole.user_id == target.id, UserRole.role_id == role_obj.id)
    )
    if existing is not None:
        raise ValueError("User already holds this role")

    now = utcnow()
    cred = db.get(MfaCredential, target.id)
    mfa_enabled = cred is not None and cred.enabled_at is not None
    enrollment_token: str | None = None
    revoked_sessions = 0

    if role_name == "admin" and not mfa_enabled:
        if target.account_status != "active" or not target.active:
            raise ValueError("Only active accounts can be promoted to Admin before MFA enrollment")
        target.account_status = "pending_admin_mfa"
        target.active = False
        revoked_sessions = _revoke_user_sessions(
            db, user_id=target.id, reason="admin_role_mfa_required", now=now
        )
        if settings is not None and private_key is not None:
            enrollment_token = _issue_enrollment_token_for_pending_admin(
                db,
                target=target,
                operator_id=f"admin:{actor.id}",
                settings=settings,
                private_key=private_key,
                now=now,
            )

    db.add(UserRole(user_id=target.id, role_id=role_obj.id))
    db.flush()
    roles = _user_role_names(db, target.id)
    _event(
        db,
        "admin_role_granted",
        "success",
        user_id=target.id,
        actor_id=actor.id,
        request_id=request_id,
        metadata={
            "role": role_name,
            "pending_admin_mfa": target.account_status == "pending_admin_mfa",
            "revoked_sessions": revoked_sessions,
        },
    )
    db.commit()
    result = {
        "id": target.id,
        "roles": roles,
        "account_status": target.account_status,
        "pending_admin_mfa": target.account_status == "pending_admin_mfa",
        "revoked_sessions": revoked_sessions,
    }
    if enrollment_token is not None:
        result["admin_mfa_enrollment_token"] = enrollment_token
    return result


def revoke_user_role(
    db: Session,
    *,
    target_id: str,
    actor: User,
    role_name: str,
    request_id: str | None = None,
) -> dict:
    if role_name not in SYSTEM_ROLES:
        raise ValueError("Unsupported role")
    target = db.get(User, target_id)
    if target is None:
        raise LookupError("Account not found")
    role_obj = db.scalar(select(Role).where(Role.name == role_name))
    link = (
        db.scalar(select(UserRole).where(UserRole.user_id == target.id, UserRole.role_id == role_obj.id))
        if role_obj is not None
        else None
    )
    if link is None:
        raise ValueError("User does not hold this role")
    if role_name == "admin":
        if target.id == actor.id:
            raise PermissionError("Administrators cannot remove their own admin role")
        if target.account_status == "active" and target.active and _active_admin_count(db) <= 1:
            raise ValueError("Cannot remove the admin role from the last active Administrator")

    now = utcnow()
    db.delete(link)
    db.flush()
    revoked_sessions = 0
    if role_name == "admin":
        db.execute(
            update(AdminMfaEnrollmentToken)
            .where(
                AdminMfaEnrollmentToken.user_id == target.id,
                AdminMfaEnrollmentToken.consumed_at.is_(None),
                AdminMfaEnrollmentToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )
        if target.account_status == "pending_admin_mfa":
            target.account_status = "suspended"
            target.active = False
        revoked_sessions = _revoke_user_sessions(
            db, user_id=target.id, reason="admin_role_revoked", now=now
        )
    roles = _user_role_names(db, target.id)
    _event(
        db,
        "admin_role_revoked",
        "success",
        user_id=target.id,
        actor_id=actor.id,
        request_id=request_id,
        metadata={"role": role_name, "revoked_sessions": revoked_sessions},
    )
    db.commit()
    return {
        "id": target.id,
        "roles": roles,
        "account_status": target.account_status,
        "revoked_sessions": revoked_sessions,
    }


def issue_promoted_admin_enrollment(
    db: Session,
    *,
    target_id: str,
    actor: User,
    settings,
    private_key,
    request_id: str | None = None,
) -> str:
    target = db.get(User, target_id)
    if target is None:
        raise LookupError("Account not found")
    roles = set(_user_role_names(db, target.id))
    cred = db.get(MfaCredential, target.id)
    if (
        "admin" not in roles
        or target.account_status != "pending_admin_mfa"
        or target.active
        or target.email_verified_at is None
        or target.admin_approved_at is None
        or (cred is not None and cred.enabled_at is not None)
    ):
        raise ValueError("Target account is not awaiting Admin MFA enrollment")
    now = utcnow()
    token = _issue_enrollment_token_for_pending_admin(
        db,
        target=target,
        operator_id=f"admin:{actor.id}",
        settings=settings,
        private_key=private_key,
        now=now,
    )
    _event(
        db,
        "admin_mfa_enrollment_issued",
        "issued",
        user_id=target.id,
        actor_id=actor.id,
        request_id=request_id,
    )
    db.commit()
    return token


def revoke_user_session(
    db: Session,
    *,
    target_id: str,
    session_id: str,
    actor: User,
    request_id: str | None = None,
) -> dict:
    user = db.get(User, target_id)
    if user is None:
        raise LookupError("Account not found")
    session = db.get(UserSession, session_id)
    if session is None or session.user_id != target_id:
        raise LookupError("Session not found")
    now = utcnow()
    session.revoked = True
    db.execute(
        update(RefreshTokenFamily)
        .where(RefreshTokenFamily.session_id == session.id, RefreshTokenFamily.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason="admin_session_revoked")
        .execution_options(synchronize_session=False)
    )
    _event(
        db,
        "admin_session_revoked",
        "success",
        user_id=user.id,
        actor_id=actor.id,
        session_id=session.id,
        request_id=request_id,
        metadata={"scope": "single"},
    )
    db.commit()
    return {"user_id": user.id, "session_id": session.id, "revoked": True}


def revoke_all_user_sessions(
    db: Session,
    *,
    target_id: str,
    actor: User,
    request_id: str | None = None,
) -> dict:
    user = db.get(User, target_id)
    if user is None:
        raise LookupError("Account not found")
    now = utcnow()
    count = _revoke_user_sessions(db, user_id=user.id, reason="admin_sessions_revoked_all", now=now)
    _event(
        db,
        "admin_sessions_revoked_all",
        "success",
        user_id=user.id,
        actor_id=actor.id,
        request_id=request_id,
        metadata={"revoked_sessions": count},
    )
    db.commit()
    return {"user_id": user.id, "revoked_sessions": count}
