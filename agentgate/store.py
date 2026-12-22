"""Persistence layer: parameterized SQL over SQLite, one connection per unit of work."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agentgate.db import connect, transaction
from agentgate.models import (
    ArgRule,
    AuditEventOut,
    Effect,
    PolicyOut,
    RequestOut,
    RequestStatus,
    Role,
    UserOut,
)

REQUEST_COLUMNS = """
    id, org_id, requester_id, tool, args_json, idempotency_key, status,
    initial_decision, matched_policy_id, decision_reason, risk_score,
    created_at, expires_at, decided_by, decided_at, decision_note,
    executed_at, execution_result_json, execution_error
"""


def user_out_from_row(row: sqlite3.Row) -> UserOut:
    return UserOut(
        id=str(row["id"]),
        username=str(row["username"]),
        role=Role(str(row["role"])),
        org_id=str(row["org_id"]),
        active=bool(row["active"]),
    )


def policy_from_row(row: sqlite3.Row) -> PolicyOut:
    rules = [ArgRule.model_validate(item) for item in json.loads(str(row["arg_rules_json"]))]
    return PolicyOut(
        id=str(row["id"]),
        org_id=str(row["org_id"]),
        name=str(row["name"]),
        description=str(row["description"]),
        priority=int(row["priority"]),
        effect=Effect(str(row["effect"])),
        tool_pattern=str(row["tool_pattern"]),
        arg_rules=rules,
        enabled=bool(row["enabled"]),
        version=int(row["version"]),
        created_by=str(row["created_by"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def request_from_row(row: sqlite3.Row) -> RequestOut:
    result_raw = row["execution_result_json"]
    return RequestOut(
        id=str(row["id"]),
        org_id=str(row["org_id"]),
        requester_id=str(row["requester_id"]),
        tool=str(row["tool"]),
        args=json.loads(str(row["args_json"])),
        status=RequestStatus(str(row["status"])),
        initial_decision=Effect(str(row["initial_decision"])),
        matched_policy_id=str(row["matched_policy_id"]) if row["matched_policy_id"] else None,
        decision_reason=str(row["decision_reason"]),
        risk_score=int(row["risk_score"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        decided_by=str(row["decided_by"]) if row["decided_by"] else None,
        decided_at=str(row["decided_at"]) if row["decided_at"] else None,
        decision_note=str(row["decision_note"]) if row["decision_note"] is not None else None,
        executed_at=str(row["executed_at"]) if row["executed_at"] else None,
        execution_result=None if result_raw is None else json.loads(str(result_raw)),
        execution_error=str(row["execution_error"]) if row["execution_error"] else None,
    )


def audit_event_from_row(row: sqlite3.Row) -> AuditEventOut:
    return AuditEventOut(
        seq=int(row["seq"]),
        id=str(row["id"]),
        org_id=str(row["org_id"]),
        actor_id=str(row["actor_id"]) if row["actor_id"] is not None else None,
        event_type=str(row["event_type"]),
        subject_type=str(row["subject_type"]),
        subject_id=str(row["subject_id"]),
        detail=json.loads(str(row["detail_json"])),
        prev_hash=str(row["prev_hash"]),
        hash=str(row["hash"]),
        created_at=str(row["created_at"]),
    )


class Store:
    """SQL operations bound to one connection. Never builds SQL from user values."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def transaction(self, *, immediate: bool = False) -> Any:
        return transaction(self.conn, immediate=immediate)

    # -------------------------------------------------------------- users

    def list_users(self, *, org_id: str) -> list[UserOut]:
        rows = self.conn.execute(
            "SELECT * FROM users WHERE org_id = ? ORDER BY username", (org_id,)
        ).fetchall()
        return [user_out_from_row(row) for row in rows]

    # -------------------------------------------------------------- policies

    def list_policies(self, *, org_id: str, enabled_only: bool = False) -> list[PolicyOut]:
        sql = "SELECT * FROM policies WHERE org_id = ?"
        params: list[Any] = [org_id]
        if enabled_only:
            sql += " AND enabled = 1"
        sql += " ORDER BY priority DESC, id ASC"
        return [policy_from_row(row) for row in self.conn.execute(sql, params).fetchall()]

    def get_policy(self, *, policy_id: str, org_id: str) -> PolicyOut | None:
        row = self.conn.execute(
            "SELECT * FROM policies WHERE id = ? AND org_id = ?", (policy_id, org_id)
        ).fetchone()
        return policy_from_row(row) if row is not None else None

    def policy_name_exists(self, *, org_id: str, name: str, exclude_id: str | None = None) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM policies WHERE org_id = ? AND name = ? AND id IS NOT ?",
            (org_id, name, exclude_id),
        ).fetchone()
        return row is not None

    def insert_policy(
        self,
        *,
        policy_id: str,
        org_id: str,
        name: str,
        description: str,
        priority: int,
        effect: Effect,
        tool_pattern: str,
        arg_rules: list[ArgRule],
        enabled: bool,
        created_by: str,
        now: str,
    ) -> PolicyOut:
        self.conn.execute(
            """
            INSERT INTO policies
                (id, org_id, name, description, priority, effect, tool_pattern,
                 arg_rules_json, enabled, version, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                policy_id,
                org_id,
                name,
                description,
                priority,
                effect.value,
                tool_pattern,
                json.dumps([rule.model_dump(mode="json") for rule in arg_rules]),
                1 if enabled else 0,
                created_by,
                now,
                now,
            ),
        )
        policy = self.get_policy(policy_id=policy_id, org_id=org_id)
        if policy is None:  # pragma: no cover - insert just succeeded
            raise RuntimeError("policy insert was not visible")
        return policy

    def update_policy(
        self, *, policy_id: str, org_id: str, updates: dict[str, Any], now: str
    ) -> PolicyOut | None:
        allowed = {
            "name",
            "description",
            "priority",
            "effect",
            "tool_pattern",
            "arg_rules_json",
            "enabled",
        }
        columns = [key for key in updates if key in allowed]
        if not columns:
            return self.get_policy(policy_id=policy_id, org_id=org_id)
        assignments = ", ".join(f"{column} = ?" for column in columns)
        params: list[Any] = [updates[column] for column in columns]
        params.extend([now, policy_id, org_id])
        cursor = self.conn.execute(  # Allowlisted fields, bound values.
            f"UPDATE policies SET {assignments}, version = version + 1, updated_at = ? "  # nosec B608
            "WHERE id = ? AND org_id = ?",
            params,
        )
        if cursor.rowcount != 1:
            return None
        return self.get_policy(policy_id=policy_id, org_id=org_id)

    # -------------------------------------------------------------- requests

    def insert_request(
        self,
        *,
        request_id: str,
        org_id: str,
        requester_id: str,
        tool: str,
        args: dict[str, Any],
        idempotency_key: str,
        status: RequestStatus,
        initial_decision: Effect,
        matched_policy_id: str | None,
        decision_reason: str,
        risk_score: int,
        created_at: str,
        expires_at: str,
    ) -> RequestOut:
        self.conn.execute(
            """
            INSERT INTO requests
                (id, org_id, requester_id, tool, args_json, idempotency_key, status,
                 initial_decision, matched_policy_id, decision_reason, risk_score,
                 created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request_id,
                org_id,
                requester_id,
                tool,
                json.dumps(args, sort_keys=True, ensure_ascii=False),
                idempotency_key,
                status.value,
                initial_decision.value,
                matched_policy_id,
                decision_reason,
                risk_score,
                created_at,
                expires_at,
            ),
        )
        request = self.get_request(request_id)
        if request is None:  # pragma: no cover - insert just succeeded
            raise RuntimeError("request insert was not visible")
        return request

    def get_request(self, request_id: str) -> RequestOut | None:
        row = self.conn.execute(  # Fixed SQL fragments, bound values.
            f"SELECT {REQUEST_COLUMNS} FROM requests WHERE id = ?",  # nosec B608
            (request_id,),
        ).fetchone()
        return request_from_row(row) if row is not None else None

    def find_request_by_idempotency(
        self, *, org_id: str, requester_id: str, idempotency_key: str
    ) -> RequestOut | None:
        row = self.conn.execute(  # Fixed SQL fragments, bound values.
            f"SELECT {REQUEST_COLUMNS} FROM requests "  # nosec B608
            "WHERE org_id = ? AND requester_id = ? AND idempotency_key = ?",
            (org_id, requester_id, idempotency_key),
        ).fetchone()
        return request_from_row(row) if row is not None else None

    def list_requests(
        self,
        *,
        org_id: str,
        requester_id: str | None = None,
        status: RequestStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[RequestOut], int]:
        where = ["org_id = ?"]
        params: list[Any] = [org_id]
        if requester_id is not None:
            where.append("requester_id = ?")
            params.append(requester_id)
        if status is not None:
            where.append("status = ?")
            params.append(status.value)
        clause = " AND ".join(where)
        total_row = self.conn.execute(  # Fixed SQL fragments, bound values.
            f"SELECT COUNT(*) AS n FROM requests WHERE {clause}",  # nosec B608
            params,
        ).fetchone()
        rows = self.conn.execute(  # Fixed SQL fragments, bound values.
            f"SELECT {REQUEST_COLUMNS} FROM requests WHERE {clause} "  # nosec B608
            "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [request_from_row(row) for row in rows], int(total_row["n"])

    def update_request_status(
        self,
        *,
        request_id: str,
        expected: RequestStatus,
        status: RequestStatus,
        decided_by: str | None = None,
        decided_at: str | None = None,
        decision_note: str | None = None,
        executed_at: str | None = None,
        execution_result: Any = None,
        execution_error: str | None = None,
    ) -> bool:
        """Conditional transition. Returns False when another writer won."""
        result_json = (
            None
            if execution_result is None
            else json.dumps(execution_result, sort_keys=True, ensure_ascii=False)
        )
        cursor = self.conn.execute(
            """
            UPDATE requests SET
                status = ?,
                decided_by = COALESCE(?, decided_by),
                decided_at = COALESCE(?, decided_at),
                decision_note = COALESCE(?, decision_note),
                executed_at = COALESCE(?, executed_at),
                execution_result_json = COALESCE(?, execution_result_json),
                execution_error = COALESCE(?, execution_error)
            WHERE id = ? AND status = ?
            """,
            (
                status.value,
                decided_by,
                decided_at,
                decision_note,
                executed_at,
                result_json,
                execution_error,
                request_id,
                expected.value,
            ),
        )
        return cursor.rowcount == 1

    def request_timeline(self, *, org_id: str) -> list[tuple[str, str | None, str, str | None]]:
        rows = self.conn.execute(
            "SELECT created_at, decided_at, status, initial_decision "
            "FROM requests WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        return [
            (
                str(row["created_at"]),
                str(row["decided_at"]) if row["decided_at"] else None,
                str(row["status"]),
                str(row["initial_decision"]),
            )
            for row in rows
        ]

    def expire_due(self, *, now_iso: str, org_id: str | None = None) -> list[str]:
        """Ids of PENDING/APPROVED requests past their expiry (not yet transitioned)."""
        sql = "SELECT id FROM requests WHERE status IN (?, ?) AND expires_at <= ?"
        params: list[Any] = [
            RequestStatus.PENDING.value,
            RequestStatus.APPROVED.value,
            now_iso,
        ]
        if org_id is not None:
            sql += " AND org_id = ?"
            params.append(org_id)
        sql += " ORDER BY expires_at, id"
        return [str(row["id"]) for row in self.conn.execute(sql, params).fetchall()]

    # -------------------------------------------------------------- audit

    def list_audit(
        self,
        *,
        org_id: str | None = None,
        subject_type: str | None = None,
        subject_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditEventOut], int]:
        where = ["1 = 1"]
        params: list[Any] = []
        if org_id is not None:
            where.append("org_id = ?")
            params.append(org_id)
        if subject_type is not None:
            where.append("subject_type = ?")
            params.append(subject_type)
        if subject_id is not None:
            where.append("subject_id = ?")
            params.append(subject_id)
        clause = " AND ".join(where)
        total_row = self.conn.execute(  # Fixed SQL fragments, bound values.
            f"SELECT COUNT(*) AS n FROM audit_events WHERE {clause}",  # nosec B608
            params,
        ).fetchone()
        rows = self.conn.execute(  # Fixed SQL fragments, bound values.
            "SELECT * FROM audit_events WHERE " + clause + " ORDER BY seq DESC LIMIT ? OFFSET ?",  # nosec B608
            [*params, limit, offset],
        ).fetchall()
        return [audit_event_from_row(row) for row in rows], int(total_row["n"])


@contextmanager
def open_store(db_path: Path | str, *, busy_timeout_ms: int = 5000) -> Iterator[Store]:
    conn = connect(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        yield Store(conn)
    finally:
        conn.close()
