from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest
from sqlalchemy import func, select

from permission_monitor.identity.mfa import (
    RECOVERY_CODE_COUNT,
    encrypt_secret,
    generate_recovery_codes,
    new_totp_secret,
    normalize_recovery_code,
    recovery_code_digest,
    totp_at,
)
from permission_monitor.identity.passwords import hash_password
from permission_monitor.identity.service import (
    authenticate_password,
    generate_mfa_recovery_codes,
    get_recovery_code_status,
)
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import (
    AuthSecurityEvent,
    MfaCredential,
    MfaRecoveryCode,
    Role,
    Session,
    User,
    UserRole,
)


PASSWORD = "Correct Horse Battery Staple 42!"
MFA_KEY = b"m" * 32


@pytest.fixture
def recovery_db(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'recovery.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    with factory() as db:
        now = datetime.now(timezone.utc)
        role = Role(id="role-admin", name="admin")
        user = User(
            id="admin-1",
            username="admin@gmail.com",
            email="admin@gmail.com",
            password_hash=hash_password(PASSWORD),
            active=True,
            account_status="active",
            email_verified_at=now,
            admin_approved_at=now,
        )
        secret = new_totp_secret()
        cred = MfaCredential(
            user_id=user.id,
            totp_secret_ciphertext=encrypt_secret(secret, MFA_KEY),
            encryption_key_id="active",
            enabled_at=now,
        )
        sess = Session(id="sess-1", user_id=user.id, expires_at=now + timedelta(hours=1))
        db.add_all([role, user, UserRole(user=user, role=role), cred, sess])
        db.commit()
    yield factory, secret
    engine.dispose()


def test_recovery_code_generation_normalization_and_user_bound_digests():
    codes = generate_recovery_codes()
    assert len(codes) == RECOVERY_CODE_COUNT
    assert len(set(codes)) == RECOVERY_CODE_COUNT
    for code in codes:
        assert len(code) == 19
        assert code.count("-") == 3
        normalized = normalize_recovery_code(code.lower().replace("-", " "))
        assert len(normalized) == 16
        assert recovery_code_digest("user-a", normalized) != recovery_code_digest("user-b", normalized)

    with pytest.raises(ValueError, match="format"):
        normalize_recovery_code("TOO-SHORT")
    with pytest.raises(ValueError, match="format"):
        normalize_recovery_code("0000-1111-8888-9999")


def test_concurrent_recovery_code_consumption_allows_only_one_use(recovery_db, monkeypatch):
    factory, secret = recovery_db
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: 1_760_000_000.0)
    counter = 1_760_000_000 // 30
    with factory() as db:
        codes, regenerated = generate_mfa_recovery_codes(
            db,
            user_id="admin-1",
            session_id="sess-1",
            password=PASSWORD,
            totp_code=totp_at(secret, counter),
            mfa_key=MFA_KEY,
            request_id="req-gen",
        )
        assert regenerated is False
        assert len(codes) == RECOVERY_CODE_COUNT

    target_code = codes[0]
    barrier = Barrier(2)

    def attempt_login():
        with factory() as db:
            barrier.wait(timeout=5)
            try:
                user = authenticate_password(
                    db,
                    email="admin@gmail.com",
                    password=PASSWORD,
                    recovery_code=target_code,
                    mfa_key=MFA_KEY,
                )
                return user is not None
            except PermissionError:
                return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt_login(), range(2)))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 1

    with factory() as db:
        status = get_recovery_code_status(db, user_id="admin-1")
        assert status["total_codes"] == RECOVERY_CODE_COUNT
        assert status["remaining_codes"] == RECOVERY_CODE_COUNT - 1
        assert db.scalar(select(func.count()).select_from(MfaRecoveryCode).where(
            MfaRecoveryCode.used_at.is_not(None)
        )) == 1
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "mfa_recovery_code",
            AuthSecurityEvent.outcome == "used",
        )) == 1
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "mfa_recovery_code",
            AuthSecurityEvent.outcome == "failed",
        )) == 1
