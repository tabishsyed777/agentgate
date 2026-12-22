"""Append-only, hash-chained audit log.

``hash = sha256(prev_hash || canonical_json(event))``. Appends must happen inside
a ``BEGIN IMMEDIATE`` transaction so the chain has a single writer.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agentgate.clock import to_iso

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    id: str
    org_id: str
    actor_id: str | None
    event_type: str
    subject_type: str
    subject_id: str
    detail: dict[str, Any]
    prev_hash: str
    hash: str
    created_at: str


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    events: int
    first_broken_seq: int | None = None


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def event_payload(
    *,
    seq: int,
    id: str,
    org_id: str,
    actor_id: str | None,
    event_type: str,
    subject_type: str,
    subject_id: str,
    detail: dict[str, Any],
    created_at: str,
) -> dict[str, Any]:
    return {
        "seq": seq,
        "id": id,
        "org_id": org_id,
        "actor_id": actor_id,
        "event_type": event_type,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "detail": detail,
        "created_at": created_at,
    }


def compute_hash(payload: dict[str, Any], prev_hash: str) -> str:
    return hashlib.sha256((prev_hash + canonical_json(payload)).encode("utf-8")).hexdigest()


def last_hash(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    return str(row["hash"]) if row is not None else GENESIS_HASH


def append_event(
    conn: sqlite3.Connection,
    *,
    event_id: str,
    org_id: str,
    actor_id: str | None,
    event_type: str,
    subject_type: str,
    subject_id: str,
    detail: dict[str, Any],
    now: datetime,
) -> AuditEvent:
    if not conn.in_transaction:
        raise RuntimeError("audit appends must run inside a transaction")
    row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM audit_events").fetchone()
    seq = int(row["max_seq"]) + 1
    prev_hash = last_hash(conn)
    created_at = to_iso(now)
    payload = event_payload(
        seq=seq,
        id=event_id,
        org_id=org_id,
        actor_id=actor_id,
        event_type=event_type,
        subject_type=subject_type,
        subject_id=subject_id,
        detail=detail,
        created_at=created_at,
    )
    digest = compute_hash(payload, prev_hash)
    conn.execute(
        """
        INSERT INTO audit_events
            (seq, id, org_id, actor_id, event_type, subject_type, subject_id,
             detail_json, prev_hash, hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            seq,
            event_id,
            org_id,
            actor_id,
            event_type,
            subject_type,
            subject_id,
            canonical_json(detail),
            prev_hash,
            digest,
            created_at,
        ),
    )
    return AuditEvent(
        seq=seq,
        id=event_id,
        org_id=org_id,
        actor_id=actor_id,
        event_type=event_type,
        subject_type=subject_type,
        subject_id=subject_id,
        detail=detail,
        prev_hash=prev_hash,
        hash=digest,
        created_at=created_at,
    )


def verify_chain(conn: sqlite3.Connection) -> VerifyResult:
    """Recompute the whole chain; report the first sequence number that breaks."""
    rows = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    prev_hash = GENESIS_HASH
    expected_seq = 1
    for row in rows:
        seq = int(row["seq"])
        if seq != expected_seq:
            return VerifyResult(valid=False, events=len(rows), first_broken_seq=expected_seq)
        payload = event_payload(
            seq=seq,
            id=str(row["id"]),
            org_id=str(row["org_id"]),
            actor_id=str(row["actor_id"]) if row["actor_id"] is not None else None,
            event_type=str(row["event_type"]),
            subject_type=str(row["subject_type"]),
            subject_id=str(row["subject_id"]),
            detail=json.loads(str(row["detail_json"])),
            created_at=str(row["created_at"]),
        )
        computed = compute_hash(payload, prev_hash)
        if str(row["prev_hash"]) != prev_hash or str(row["hash"]) != computed:
            return VerifyResult(valid=False, events=len(rows), first_broken_seq=seq)
        prev_hash = computed
        expected_seq += 1
    return VerifyResult(valid=True, events=len(rows), first_broken_seq=None)
