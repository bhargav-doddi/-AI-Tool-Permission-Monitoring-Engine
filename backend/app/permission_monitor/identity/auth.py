"""Cookie-backed real-user identity and server-side RBAC dependencies."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from jwt import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DbSession

from ..api.settings import ApiSettings
from ..storage.models import Session as UserSession, User
from .tokens import decode_access_token, verify_csrf_token


@dataclass(frozen=True)
class ApiIdentity:
    user_id: str
    username: str
    email: str
    roles: frozenset[str]
    session_id: str


def get_db(request: Request):
    db = request.app.state.session_factory()
    try:
        yield db
    except Exception:
        try:
            db.rollback()
        except SQLAlchemyError:
            # Preserve the original request exception even if connection cleanup fails.
            pass
        raise
    finally:
        db.close()


def get_identity(request: Request, db: DbSession = Depends(get_db)) -> ApiIdentity:
    settings: ApiSettings = request.app.state.settings
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    else:
        token = request.cookies.get("p072_access")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        claims = decode_access_token(
            settings=settings,
            public_key=request.app.state.jwt_public_key,
            public_keys=getattr(request.app.state, "jwt_public_keys", None),
            token=token,
        )
        session_id = claims["sid"]
        user_id = claims["sub"]
    except (InvalidTokenError, KeyError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid or expired session") from None

    session = db.get(UserSession, session_id)
    if session is None or session.user_id != user_id or session.revoked:
        raise HTTPException(status_code=401, detail="Session revoked or unavailable")
    expires = session.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session expired")
    user = db.get(User, user_id)
    if (user is None or not user.active or user.account_status != "active"
            or user.email_verified_at is None or user.admin_approved_at is None):
        raise HTTPException(status_code=401, detail="Account unavailable")
    roles = frozenset(link.role.name for link in user.role_links)
    return ApiIdentity(user.id, user.username, user.email or "", roles, session_id)


def require_roles(*allowed: str):
    def dependency(identity: ApiIdentity = Depends(get_identity)) -> ApiIdentity:
        if not identity.roles.intersection(allowed):
            raise HTTPException(status_code=403, detail="Forbidden")
        return identity
    return dependency
