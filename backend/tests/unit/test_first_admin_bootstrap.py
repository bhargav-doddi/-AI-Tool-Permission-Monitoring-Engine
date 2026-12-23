from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest
from sqlalchemy import func, select

from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import encrypt_secret
from permission_monitor.identity.service import (
    bootstrap_existing_admin,
    confirm_admin_mfa,
    issue_admin_invitation,
    reissue_admin_enrollment,
    register_admin_enrollment_token,
    setup_admin_mfa,
    token_digest,
)
from permission_monitor.identity.tokens import (
    ADMIN_ENROLLMENT_TTL_SECONDS,
    decode_admin_enrollment_token,
    issue_admin_enrollment_token,
)
from permission_monitor.storage.db import make_engine, make_session_factory, initialize_database
from permission_monitor.storage.models import (
    AdminBootstrapState,
    AdminMfaEnrollmentToken,
    AuthSecurityEvent,
    MfaCredential,
    Role,
    Session,
    User,
    UserRole,
)


SECRET = "A" * 43
OTHER_SECRET = "B" * 43


@pytest.fixture
def database(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'bootstrap.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    yield factory
    engine.dispose()


def _create_user(db, *, email, verified=True, active=True, status="active", role="analyst"):
    now = datetime.now(timezone.utc)
    user = User(
        id=f"user-{email}",
        username=email,
        email=email,
        active=active,
        account_status=status,
        email_verified_at=now if verified else None,
        admin_approved_at=now if active else None,
    )
    role_record = db.scalar(select(Role).where(Role.name == role))
    if role_record is None:
        role_record = Role(id=f"role-{role}", name=role)
        db.add(role_record)
    db.add(user)
    db.add(UserRole(user=user, role=role_record))
    db.commit()
    return user


def _preconfigure_state(db, *, email, secret):
    now = datetime.now(timezone.utc)
    db.add(AdminBootstrapState(
        id=1,
        email=email,
        invitation_digest=token_digest(secret),
        issued_by_operator="test-operator",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    ))
    db.commit()


def test_successful_promotion_of_existing_verified_user(database):
    with database() as db:
        existing = _create_user(db, email="exampleuser@gmail.com")
        session = Session(
            id="existing-session",
            user_id=existing.id,
            created_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            revoked=False,
        )
        db.add(session)
        db.commit()

        promoted = bootstrap_existing_admin(
            db,
            email="Example.User+tag@gmail.com",
            secret=SECRET,
            issued_by_operator="test-operator",
        )

        assert promoted.id == existing.id
        assert db.scalar(select(func.count()).select_from(User)) == 1
        assert promoted.account_status == "pending_admin_mfa"
        assert promoted.active is False
        assert promoted.admin_approved_at is not None
        assert {link.role.name for link in promoted.role_links} == {"analyst", "admin"}
        db.expire_all()
        assert db.get(Session, "existing-session").revoked is True
        state = db.get(AdminBootstrapState, 1)
        assert state.consumed_at is not None
        assert state.completed_by_user_id == existing.id
        event = db.scalar(select(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "first_admin_bootstrap",
        ))
        assert event is not None
        assert event.outcome == "success"
        assert event.subject_user_id == existing.id


def test_duplicate_active_admin_is_rejected(database):
    with database() as db:
        _create_user(db, email="active.admin@gmail.com", role="admin")
        _create_user(db, email="candidate@gmail.com")

        with pytest.raises(ValueError, match="active Admin"):
            bootstrap_existing_admin(
                db,
                email="candidate@gmail.com",
                secret=SECRET,
                issued_by_operator="test-operator",
            )

        assert db.get(AdminBootstrapState, 1) is None


def test_unverified_user_is_rejected(database):
    with database() as db:
        _create_user(db, email="unverified@gmail.com", verified=False, active=False, status="pending_email_verification")

        with pytest.raises(ValueError, match="not verified"):
            bootstrap_existing_admin(
                db,
                email="unverified@gmail.com",
                secret=SECRET,
                issued_by_operator="test-operator",
            )

        assert db.get(AdminBootstrapState, 1) is None


def test_invalid_secret_is_rejected(database):
    with database() as db:
        _create_user(db, email="candidate@gmail.com")
        _preconfigure_state(db, email="candidate@gmail.com", secret=SECRET)

        with pytest.raises(ValueError, match="secret is invalid"):
            bootstrap_existing_admin(
                db,
                email="candidate@gmail.com",
                secret=OTHER_SECRET,
                issued_by_operator="test-operator",
            )

        state = db.get(AdminBootstrapState, 1)
        assert state.consumed_at is None


def test_concurrent_bootstrap_only_succeeds_once(database, monkeypatch):
    with database() as db:
        _create_user(db, email="candidate@gmail.com")
        _preconfigure_state(db, email="candidate@gmail.com", secret=SECRET)

    barrier = Barrier(2)

    def synchronized_now():
        barrier.wait(timeout=5)
        return datetime.now(timezone.utc)

    monkeypatch.setattr(
        "permission_monitor.identity.service.utcnow",
        synchronized_now,
    )

    def run_bootstrap():
        with database() as db:
            return bootstrap_existing_admin(
                db,
                email="candidate@gmail.com",
                secret=SECRET,
                issued_by_operator="test-operator",
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(run_bootstrap) for _ in range(2)]
        results = []
        errors = []
        for future in futures:
            try:
                results.append(future.result(timeout=10))
            except ValueError as exc:
                errors.append(str(exc))

    assert len(results) == 1
    assert len(errors) == 1
    assert "already in progress" in errors[0]
    with database() as db:
        state = db.get(AdminBootstrapState, 1)
        assert state.consumed_at is not None
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "first_admin_bootstrap",
        )) == 1


def test_completed_bootstrap_cannot_be_reissued(database):
    with database() as db:
        _create_user(db, email="candidate@gmail.com")
        bootstrap_existing_admin(
            db,
            email="candidate@gmail.com",
            secret=SECRET,
            issued_by_operator="test-operator",
        )

        with pytest.raises(ValueError, match="already been completed"):
            issue_admin_invitation(
                db,
                email="other@gmail.com",
                issued_by_operator="test-operator",
            )


def _jwt_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _test_settings():
    return ApiSettings(database_url="sqlite:///:memory:")


def test_reissue_enrollment_token_tracks_jti_invalidates_prior_and_audits(database):
    private_key, public_key = _jwt_pair()
    settings = _test_settings()
    with database() as db:
        user = _create_user(db, email="candidate@gmail.com")
        bootstrap_existing_admin(
            db,
            email="candidate@gmail.com",
            secret=SECRET,
            issued_by_operator="test-operator",
        )
        old_jti = "old-jti-value-1234567890"
        now = datetime.now(timezone.utc)
        register_admin_enrollment_token(
            db,
            user_id=user.id,
            jti=old_jti,
            issued_by_operator="test-operator",
            expires_at=now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
        )
        old_token = issue_admin_enrollment_token(
            settings=settings, private_key=private_key, user_id=user.id, jti=old_jti, issued_at=now
        )

        new_token = reissue_admin_enrollment(
            db,
            settings=settings,
            private_key=private_key,
            email="Candidate+alias@gmail.com",
            secret=SECRET,
            issued_by_operator="recovery-operator",
        )
        assert new_token != old_token
        claims = decode_admin_enrollment_token(settings=settings, public_key=public_key, token=new_token)
        assert claims["sub"] == user.id
        assert claims["purpose"] == "admin_mfa_enrollment"
        assert claims["exp"] - claims["iat"] == ADMIN_ENROLLMENT_TTL_SECONDS
        assert jwt.get_unverified_header(new_token)["kid"] == settings.jwt_key_id

        old_row = db.scalar(select(AdminMfaEnrollmentToken).where(
            AdminMfaEnrollmentToken.token_jti_digest == token_digest(old_jti)
        ))
        new_row = db.scalar(select(AdminMfaEnrollmentToken).where(
            AdminMfaEnrollmentToken.token_jti_digest == token_digest(claims["jti"])
        ))
        assert old_row.revoked_at is not None
        assert new_row.revoked_at is None
        assert new_row.consumed_at is None

        # Bootstrap state stays consumed and unchanged.
        state = db.get(AdminBootstrapState, 1)
        assert state.consumed_at is not None and state.completed_by_user_id == user.id

        # Security event logged without leaking raw token or secret.
        event = db.scalar(select(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "admin_mfa_enrollment_reissue",
            AuthSecurityEvent.outcome == "issued",
        ))
        assert event is not None
        assert new_token not in event.metadata_redacted
        assert SECRET not in event.metadata_redacted

        # Prior token is rejected by setup_admin_mfa.
        with pytest.raises(ValueError, match="invalid or expired"):
            setup_admin_mfa(db, user_id=user.id, jti=old_jti, mfa_key=b"k" * 32, key_id="active")


def test_reissue_rejects_unauthorized_secret_and_invalid_states(database):
    private_key, _public_key = _jwt_pair()
    settings = _test_settings()
    with database() as db:
        user = _create_user(db, email="candidate@gmail.com")
        bootstrap_existing_admin(
            db, email="candidate@gmail.com", secret=SECRET, issued_by_operator="op1"
        )

        # Wrong authorization secret
        with pytest.raises(PermissionError, match="authorization failed"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret=OTHER_SECRET, issued_by_operator="op2",
            )
        unauth_event = db.scalar(select(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "admin_mfa_enrollment_reissue",
            AuthSecurityEvent.outcome == "unauthorized",
        ))
        assert unauth_event is not None

        # Short authorization secret
        with pytest.raises(PermissionError, match="authorization failed"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret="short", issued_by_operator="op2",
            )

        # Missing admin role
        role_link = next(link for link in user.role_links if link.role.name == "admin")
        db.delete(role_link)
        db.commit()
        db.expire(user)
        with pytest.raises(ValueError, match="admin role"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret=SECRET, issued_by_operator="op2",
            )
        admin_role = db.scalar(select(Role).where(Role.name == "admin"))
        db.add(UserRole(user=user, role=admin_role))
        db.commit()

        # Invalid account statuses
        for bad_status in ("pending_email_verification", "pending_admin_approval", "rejected", "suspended", "disabled"):
            user.account_status = bad_status
            db.commit()
            with pytest.raises(ValueError, match="not pending Admin MFA"):
                reissue_admin_enrollment(
                    db, settings=settings, private_key=private_key,
                    email="candidate@gmail.com", secret=SECRET, issued_by_operator="op2",
                )

        # Already-enabled MFA
        user.account_status = "pending_admin_mfa"
        db.add(MfaCredential(
            user_id=user.id,
            totp_secret_ciphertext=encrypt_secret("JBSWY3DPEHPK3PXP", b"k" * 32),
            encryption_key_id="active",
            enabled_at=datetime.now(timezone.utc),
        ))
        db.commit()
        with pytest.raises(ValueError, match="already enabled"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret=SECRET, issued_by_operator="op2",
            )

        # Active admin already exists
        user.account_status = "active"
        user.active = True
        db.commit()
        with pytest.raises(ValueError, match="active Admin already exists"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret=SECRET, issued_by_operator="op2",
            )


def test_reissue_rejects_when_bootstrap_not_completed(database):
    private_key, _public_key = _jwt_pair()
    settings = _test_settings()
    with database() as db:
        _create_user(db, email="candidate@gmail.com", active=False, status="pending_admin_mfa", role="admin")
        with pytest.raises(ValueError, match="bootstrap has not been completed"):
            reissue_admin_enrollment(
                db, settings=settings, private_key=private_key,
                email="candidate@gmail.com", secret=SECRET, issued_by_operator="op1",
            )
