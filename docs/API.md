# AgentGate API Contract

FastAPI is the source of truth; `docs/openapi.json` is generated and committed in
phase 3. This document is the design contract agreed before implementation.
Base path: `/`. Content type: `application/json` (forms use
`application/x-www-form-urlencoded`).

## Authentication

| Method | Header / cookie | CSRF |
|---|---|---|
| Bearer (API, agents) | `Authorization: Bearer <api-token>` | not required |
| Session (web) | `agentgate_session=<signed value>` cookie | required on state-changing requests (`X-CSRF-Token` or `csrf_token` form field) |

## Error envelope

```json
{"error": {"code": "forbidden", "message": "insufficient role", "field": null}}
```

| Status | When |
|---|---|
| 401 | missing/invalid credentials or revoked session |
| 403 | authenticated but wrong role, or CSRF failure |
| 404 | unknown id **or** id outside the caller's scope (no existence leak) |
| 409 | illegal state transition / lost optimistic race |
| 422 | validation error (unknown field, bad type, empty note, invalid policy) |
| 429 | submission rate limit; `Retry-After` header |
| 502 | executor failed (request becomes `EXECUTION_FAILED`) |
| 503 | database unavailable |

## Endpoints

### Session and identity

| Method | Path | Role | Body / query | Success | Errors |
|---|---|---|---|---|---|
| POST | `/api/session/login` | public | `{username, password}` | 200 `{user, csrf_token}` + cookie | 401, 422 |
| DELETE | `/api/session` | any | – | 204 | 401 |
| GET | `/api/me` | any | – | 200 `UserOut` | 401 |

### Requests

| Method | Path | Role | Body / query | Success | Errors |
|---|---|---|---|---|---|
| POST | `/api/requests` | operator, admin | header `Idempotency-Key`; `{tool, args, ttl_seconds?}` | 201 `RequestOut` (new) / 200 (replay) | 401, 403, 415, 422, 429 |
| GET | `/api/requests` | any | `status?, limit=50, offset=0` | 200 `{items,total,limit,offset}` | 401, 422 |
| GET | `/api/requests/{id}` | any (scoped) | – | 200 `RequestOut` | 401, 404 |
| GET | `/api/requests/{id}/audit` | any (scoped) | – | 200 `{items}` | 401, 404 |
| POST | `/api/requests/{id}/cancel` | requester/admin | `{}` | 200 `RequestOut` | 401, 404, 409 |
| POST | `/api/requests/{id}/approve` | approver, admin | `{note?}` | 200 `RequestOut` | 401, 403, 404, 409, 422 |
| POST | `/api/requests/{id}/deny` | approver, admin | `{note}` (1–500) | 200 `RequestOut` | 401, 403, 404, 409, 422 |
| POST | `/api/requests/{id}/execute` | approver, admin | `{}` | 200 `RequestOut` | 401, 403, 404, 409, 502 |

`RequestOut`:

```json
{
  "id": "req_...", "org_id": "org_...", "requester_id": "usr_...",
  "tool": "fs.read", "args": {"path": "/sandbox/a.txt"},
  "status": "PENDING", "initial_decision": "REQUIRE_APPROVAL",
  "matched_policy_id": "pol_...", "decision_reason": "policy 'writes need review'",
  "risk_score": 25, "created_at": "...", "expires_at": "...",
  "decided_by": null, "decided_at": null, "decision_note": null,
  "executed_at": null, "execution_result": null, "execution_error": null
}
```

For a non-requester the `args` values are redacted (R16). `idempotency_key` is not
returned.

### Policies (admin)

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| GET | `/api/policies` | – | 200 `{items}` | 401, 403 |
| POST | `/api/policies` | `{name, description?, priority, effect, tool_pattern, arg_rules, enabled?}` | 201 `PolicyOut` | 401, 403, 409 (duplicate name), 422 |
| PATCH | `/api/policies/{id}` | subset of the above | 200 `PolicyOut` | 401, 403, 404, 422 |

### Audit, metrics, users, health

| Method | Path | Role | Success | Errors |
|---|---|---|---|---|
| GET | `/api/audit?limit&offset` | admin | 200 `{items,total}` | 401, 403 |
| GET | `/api/audit/verify` | admin | 200 `{valid, events, first_broken_seq?}` | 401, 403 |
| GET | `/api/metrics` | admin | 200 `MetricsOut` | 401, 403 |
| GET | `/api/users` | admin | 200 `{items}` | 401, 403 |
| GET | `/healthz` | public | 200 `{status, version, db}` / 503 | – |

## HTML routes

| Method | Path | Notes |
|---|---|---|
| GET/POST | `/login` | form login (CSRF not required before session) |
| POST | `/logout` | CSRF protected |
| GET | `/` | redirect to `/requests` |
| GET | `/requests` | list with empty/error states, filters |
| GET | `/requests/{id}` | detail + actions + audit trail |
| POST | `/requests/{id}/{approve,deny,cancel,execute}` | form, CSRF protected |
| GET/POST | `/policies` | admin only; permission-denied page otherwise |
| GET | `/audit` | admin only; verify button |
| GET | `/metrics` | admin only |
| – | 403/404 | rendered pages, not JSON |

## Input validation rules (R15)

- `tool`: 1–100 chars, `^[A-Za-z0-9_.:-]+$`.
- `args`: JSON object, `len(canonical_json) <= 10000`, nesting ≤ 8.
- `ttl_seconds`: integer 60–604800, default 3600.
- `Idempotency-Key`: 1–128 visible ASCII chars.
- `note`: 1–500 chars for deny, 0–500 for approve.
- Unknown fields are rejected (`extra = "forbid"`).
