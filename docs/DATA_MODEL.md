# AgentGate Data Model

SQLite 3, WAL mode, foreign keys on. All timestamps are UTC ISO-8601 strings
(`YYYY-MM-DDTHH:MM:SS.ffffff+00:00`). IDs are opaque strings (`req_`, `pol_`,
`usr_`, `org_`, `ses_`, `aud_` + ULID-like random suffix).

```mermaid
erDiagram
    ORGS ||--o{ USERS : has
    ORGS ||--o{ POLICIES : owns
    ORGS ||--o{ REQUESTS : owns
    USERS ||--o{ REQUESTS : submits
    USERS ||--o{ SESSIONS : opens
    POLICIES ||--o{ REQUESTS : matches
    REQUESTS ||--o{ AUDIT_EVENTS : subject
    USERS ||--o{ AUDIT_EVENTS : actor
```

## Tables

### `orgs`
| Column | Type | Constraints |
|---|---|---|
| id | TEXT | PK |
| name | TEXT | NOT NULL, UNIQUE |
| created_at | TEXT | NOT NULL |

### `users`
| Column | Type | Constraints |
|---|---|---|
| id | TEXT | PK |
| org_id | TEXT | NOT NULL REFERENCES orgs(id) |
| username | TEXT | NOT NULL, UNIQUE |
| role | TEXT | NOT NULL CHECK IN ('operator','approver','admin') |
| password_salt | TEXT | NOT NULL |
| password_hash | TEXT | NOT NULL |
| password_iterations | INTEGER | NOT NULL |
| api_token_hash | TEXT | UNIQUE, NULL (SHA-256 of the token) |
| active | INTEGER | NOT NULL DEFAULT 1 |
| created_at | TEXT | NOT NULL |

### `sessions`
| Column | Type | Constraints |
|---|---|---|
| id | TEXT | PK |
| user_id | TEXT | NOT NULL REFERENCES users(id) |
| csrf_token | TEXT | NOT NULL |
| created_at | TEXT | NOT NULL |
| expires_at | TEXT | NOT NULL |
| revoked_at | TEXT | NULL |

### `policies`
| Column | Type | Constraints |
|---|---|---|
| id | TEXT | PK |
| org_id | TEXT | NOT NULL REFERENCES orgs(id) |
| name | TEXT | NOT NULL |
| description | TEXT | NOT NULL DEFAULT '' |
| priority | INTEGER | NOT NULL CHECK (priority BETWEEN 0 AND 1000) |
| effect | TEXT | NOT NULL CHECK IN ('ALLOW','DENY','REQUIRE_APPROVAL') |
| tool_pattern | TEXT | NOT NULL (glob: `*`, `?`, `.` literal) |
| arg_rules_json | TEXT | NOT NULL DEFAULT '[]' |
| enabled | INTEGER | NOT NULL DEFAULT 1 |
| version | INTEGER | NOT NULL DEFAULT 1 |
| created_by | TEXT | NOT NULL REFERENCES users(id) |
| created_at | TEXT | NOT NULL |
| updated_at | TEXT | NOT NULL |
| UNIQUE(org_id, name) | | |

### `requests`
| Column | Type | Constraints |
|---|---|---|
| id | TEXT | PK |
| org_id | TEXT | NOT NULL REFERENCES orgs(id) |
| requester_id | TEXT | NOT NULL REFERENCES users(id) |
| tool | TEXT | NOT NULL |
| args_json | TEXT | NOT NULL |
| idempotency_key | TEXT | NOT NULL |
| status | TEXT | NOT NULL CHECK IN ('PENDING','APPROVED','DENIED','CANCELLED','EXPIRED','EXECUTED','EXECUTION_FAILED') |
| initial_decision | TEXT | NOT NULL CHECK IN ('ALLOW','DENY','REQUIRE_APPROVAL') |
| matched_policy_id | TEXT | NULL REFERENCES policies(id) |
| decision_reason | TEXT | NOT NULL |
| risk_score | INTEGER | NOT NULL CHECK (risk_score BETWEEN 0 AND 100) |
| created_at | TEXT | NOT NULL |
| expires_at | TEXT | NOT NULL |
| decided_by | TEXT | NULL REFERENCES users(id) |
| decided_at | TEXT | NULL |
| decision_note | TEXT | NULL |
| executed_at | TEXT | NULL |
| execution_result_json | TEXT | NULL |
| execution_error | TEXT | NULL |
| UNIQUE(org_id, requester_id, idempotency_key) | | |

Indexes: `(org_id, status)`, `(requester_id)`, `(created_at)`, `(expires_at)`.

### `audit_events` (append-only)
| Column | Type | Constraints |
|---|---|---|
| seq | INTEGER | PK AUTOINCREMENT |
| id | TEXT | NOT NULL UNIQUE |
| org_id | TEXT | NOT NULL |
| actor_id | TEXT | NULL (system events use NULL) |
| event_type | TEXT | NOT NULL |
| subject_type | TEXT | NOT NULL |
| subject_id | TEXT | NOT NULL |
| detail_json | TEXT | NOT NULL (already redacted) |
| prev_hash | TEXT | NOT NULL |
| hash | TEXT | NOT NULL UNIQUE |
| created_at | TEXT | NOT NULL |

No application code issues `UPDATE` or `DELETE` against this table. Verification
recomputes every hash from `seq = 1`.

## Canonical hash payload

```
event = {seq, id, org_id, actor_id, event_type, subject_type, subject_id,
         detail, created_at}
hash  = sha256_hex(prev_hash + canonical_json(event))
canonical_json = json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

`detail` is stored as `detail_json` and parsed back before hashing, so formatting
changes to the stored string are detected too.

## Migration policy

`agentgate/migrations/NNN_name.up.sql` and `.down.sql`, applied in filename order and
recorded in `schema_migrations(version, name, applied_at)`. Up and down are both
tested in CI (`up → down → up`).
