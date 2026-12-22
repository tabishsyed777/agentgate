from __future__ import annotations

import sqlite3

import pytest
from agentgate.auth import (
    User,
    authenticate_api_token,
    authenticate_password,
    create_session,
    create_user,
    generate_id,
    get_session,
    get_user,
    hash_api_token,
    hash_password,
    new_api_token,
    new_csrf_token,
    new_password_material,
    revoke_session,
    sign_session_id,
    unsign_session_id,
    verify_password,
)
from agentgate.clock import FixedClock
from agentgate.models import Role

ITERATIONS = 1000
SECRET = "test-secret"


def _org(conn: sqlite3.Connection, org_id: str = "org_1", name: str = "Org One") -> None:
    conn.execute(
        "INSERT INTO orgs (id, name, created_at) VALUES (?, ?, '2026-01-01T00:00:00+00:00')",
        (org_id, name),
    )


def _user(conn: sqlite3.Connection, clock: FixedClock, **kwargs: object) -> User:
    defaults: dict[str, object] = {
        "org_id": "org_1",
        "username": "alice",
        "password": "correct horse",
        "role": Role.OPERATOR,
        "iterations": ITERATIONS,
        "now": clock.now(),
        "min_password_length": 8,
    }
    defaults.update(kwargs)
    return create_user(conn, **defaults)  # type: ignore[arg-type]


def test_password_roundtrip() -> None:
    salt, digest = new_password_material("hunter2", ITERATIONS)
    assert digest != "hunter2"
    assert verify_password("hunter2", salt, digest, ITERATIONS)
    assert not verify_password("wrong", salt, digest, ITERATIONS)
    assert hash_password("hunter2", salt, ITERATIONS) == digest


def test_generate_id_prefix() -> None:
    ident = generate_id("req")
    assert ident.startswith("req_")
    assert ident != generate_id("req")


def test_csrf_and_api_tokens_are_random() -> None:
    assert new_csrf_token() != new_csrf_token()
    token = new_api_token()
    assert token != new_api_token()
    assert hash_api_token(token) == hash_api_token(token)
    assert token not in hash_api_token(token)


def test_create_user_rejects_short_password(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    with pytest.raises(ValueError, match="at least 8"):
        _user(conn, clock, password="short")


def test_create_user_rejects_empty_username(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    with pytest.raises(ValueError, match="username"):
        _user(conn, clock, username="   ")


def test_authenticate_password(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    user = _user(conn, clock)
    assert authenticate_password(conn, username="alice", password="correct horse") == user
    assert authenticate_password(conn, username="alice", password="nope") is None
    assert authenticate_password(conn, username="ghost", password="whatever") is None


def test_authenticate_inactive_user(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    user = _user(conn, clock)
    conn.execute("UPDATE users SET active = 0 WHERE id = ?", (user.id,))
    assert authenticate_password(conn, username="alice", password="correct horse") is None


def test_api_token_auth(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    token = "token-abc"
    user = _user(conn, clock, api_token=token)
    assert authenticate_api_token(conn, token) == user
    assert authenticate_api_token(conn, "other") is None
    stored = conn.execute("SELECT api_token_hash FROM users WHERE id = ?", (user.id,)).fetchone()
    assert stored["api_token_hash"] != token


def test_get_user(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    user = _user(conn, clock)
    assert get_user(conn, user.id) == user
    assert get_user(conn, "usr_missing") is None


def test_session_signing() -> None:
    signed = sign_session_id("ses_1", SECRET)
    assert unsign_session_id(signed, SECRET) == "ses_1"
    assert unsign_session_id(signed, "other-secret") is None
    assert unsign_session_id("garbage", SECRET) is None
    assert unsign_session_id("ses_1.", SECRET) is None


def test_session_lifecycle(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    user = _user(conn, clock)
    session_id, csrf, cookie = create_session(
        conn, user_id=user.id, secret=SECRET, ttl_seconds=100, now=clock.now()
    )
    assert csrf
    context = get_session(conn, cookie_value=cookie, secret=SECRET, now=clock.now())
    assert context is not None
    assert context.user == user
    assert context.session_id == session_id
    assert context.csrf_token == csrf

    # tampered cookie
    assert get_session(conn, cookie_value=cookie + "x", secret=SECRET, now=clock.now()) is None

    # expiry
    clock.advance(101)
    assert get_session(conn, cookie_value=cookie, secret=SECRET, now=clock.now()) is None


def test_session_revocation(conn: sqlite3.Connection, clock: FixedClock) -> None:
    _org(conn)
    user = _user(conn, clock)
    session_id, _, cookie = create_session(
        conn, user_id=user.id, secret=SECRET, ttl_seconds=100, now=clock.now()
    )
    revoke_session(conn, session_id=session_id, now=clock.now())
    assert get_session(conn, cookie_value=cookie, secret=SECRET, now=clock.now()) is None
