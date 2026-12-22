"""Authentication primitives and user/session persistence.

Passwords: PBKDF2-HMAC-SHA256 with a per-user salt. API tokens: random values
stored only as SHA-256. Session cookies: HMAC-signed session ids backed by a
revocable ``sessions`` row with a per-session CSRF token.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from agentgate.clock import parse_iso, to_iso
from agentgate.models import Role

_DUMMY_SALT = "00000000000000000000000000000000"


@dataclass(frozen=True)
class User:
    id: str
    org_id: str
    username: str
    role: Role
    active: bool


@dataclass(frozen=True)
class SessionContext:
    session_id: str
    csrf_token: str
    user: User
    expires_at: datetime


def generate_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(12)}"


# ------------------------------------------------------------------ passwords


def hash_password(password: str, salt_hex: str, iterations: int) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations, dklen=32
    )
    return digest.hex()


def new_password_material(password: str, iterations: int) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    return salt, hash_password(password, salt, iterations)


def verify_password(password: str, salt_hex: str, expected_hex: str, iterations: int) -> bool:
    candidate = hash_password(password, salt_hex, iterations)
    return hmac.compare_digest(candidate, expected_hex)


# ------------------------------------------------------------------ API tokens


def new_api_token() -> str:
    return secrets.token_urlsafe(32)


def hash_api_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ sessions


def _sign(value: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_session_id(session_id: str, secret: str) -> str:
    return f"{session_id}.{_sign(session_id, secret)}"


def unsign_session_id(cookie: str, secret: str) -> str | None:
    session_id, sep, signature = cookie.rpartition(".")
    if not sep or not session_id:
        return None
    if not hmac.compare_digest(signature, _sign(session_id, secret)):
        return None
    return session_id


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)


# ------------------------------------------------------------------ users


def _user_from_row(row: sqlite3.Row) -> User:
    return User(
        id=str(row["id"]),
        org_id=str(row["org_id"]),
        username=str(row["username"]),
        role=Role(str(row["role"])),
        active=bool(row["active"]),
    )


def create_user(
    conn: sqlite3.Connection,
    *,
    org_id: str,
    username: str,
    password: str,
    role: Role,
    iterations: int,
    now: datetime,
    min_password_length: int = 8,
    api_token: str | None = None,
    user_id: str | None = None,
    salt: str | None = None,
) -> User:
    if len(password) < min_password_length:
        raise ValueError(f"password must be at least {min_password_length} characters")
    if not username.strip():
        raise ValueError("username must not be empty")
    if salt is None:
        salt, password_hash = new_password_material(password, iterations)
    else:
        password_hash = hash_password(password, salt, iterations)
    uid = user_id or generate_id("usr")
    conn.execute(
        """
        INSERT INTO users
            (id, org_id, username, role, password_salt, password_hash,
             password_iterations, api_token_hash, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            uid,
            org_id,
            username,
            role.value,
            salt,
            password_hash,
            iterations,
            hash_api_token(api_token) if api_token else None,
            to_iso(now),
        ),
    )
    return User(id=uid, org_id=org_id, username=username, role=role, active=True)


def authenticate_password(conn: sqlite3.Connection, *, username: str, password: str) -> User | None:
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND active = 1", (username,)
    ).fetchone()
    if row is None:
        # Equalize work so unknown users are not distinguishable by timing.
        hash_password(password, _DUMMY_SALT, 260000)
        return None
    iterations = int(row["password_iterations"])
    if not verify_password(
        password, str(row["password_salt"]), str(row["password_hash"]), iterations
    ):
        return None
    return _user_from_row(row)


def authenticate_api_token(conn: sqlite3.Connection, token: str) -> User | None:
    row = conn.execute(
        "SELECT * FROM users WHERE api_token_hash = ? AND active = 1",
        (hash_api_token(token),),
    ).fetchone()
    return _user_from_row(row) if row is not None else None


def get_user(conn: sqlite3.Connection, user_id: str) -> User | None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _user_from_row(row) if row is not None else None


# ------------------------------------------------------------------ sessions


def create_session(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    secret: str,
    ttl_seconds: int,
    now: datetime,
) -> tuple[str, str, str]:
    """Create a session; returns (session_id, csrf_token, signed_cookie_value)."""
    session_id = generate_id("ses")
    csrf = new_csrf_token()
    conn.execute(
        """
        INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at, revoked_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        """,
        (
            session_id,
            user_id,
            csrf,
            to_iso(now),
            to_iso(now + timedelta(seconds=ttl_seconds)),
        ),
    )
    return session_id, csrf, sign_session_id(session_id, secret)


def get_session(
    conn: sqlite3.Connection, *, cookie_value: str, secret: str, now: datetime
) -> SessionContext | None:
    session_id = unsign_session_id(cookie_value, secret)
    if session_id is None:
        return None
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.csrf_token, s.expires_at, s.revoked_at,
               u.id, u.org_id, u.username, u.role, u.active
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.id = ?
        """,
        (session_id,),
    ).fetchone()
    if row is None or row["revoked_at"] is not None or not bool(row["active"]):
        return None
    expires_at = parse_iso(str(row["expires_at"]))
    if expires_at <= now:
        return None
    user = User(
        id=str(row["id"]),
        org_id=str(row["org_id"]),
        username=str(row["username"]),
        role=Role(str(row["role"])),
        active=bool(row["active"]),
    )
    return SessionContext(
        session_id=str(row["session_id"]),
        csrf_token=str(row["csrf_token"]),
        user=user,
        expires_at=expires_at,
    )


def revoke_session(conn: sqlite3.Connection, *, session_id: str, now: datetime) -> None:
    conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        (to_iso(now), session_id),
    )
