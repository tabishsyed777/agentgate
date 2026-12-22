# AgentGate — Specification

AgentGate is a local, offline **policy and approval gateway for AI-agent tool calls**.
An agent submits an intended tool call; AgentGate evaluates it against declarative
policies and either allows it, denies it, or requires a human approval before the
call is executed by a (fake or adapter) executor. Every decision is auditable.

Version: 1.0.0. Status: normative. Every requirement below has an ID and a
testable acceptance criterion; `TEST_MATRIX.md` maps each ID to at least one test.

## 1. User roles

| Role | Can do | Cannot do |
|---|---|---|
| **Operator** (`operator`) | Submit tool-call requests with an idempotency key; list and view **own** requests; cancel own pending request; use the JSON API with a bearer token | Approve, deny, execute, manage policies, view audit, view others' requests |
| **Approver** (`approver`) | List/view requests in their own org; approve, deny, execute approved requests; view audit trail of requests in own org | Manage policies, create requests for other users, see other orgs |
| **Admin** (`admin`) | Everything an approver can do, plus create/update/disable policies, list users, view org audit log, verify audit chain, view metrics | See or act on other orgs |

Authentication is by username + password (web session cookie) or per-user API
token (bearer, JSON API). An org (`org_id`) is the tenancy boundary.

## 2. Non-goals

- Not a sandbox for arbitrary code: only registered tool adapters are executed.
- Not a distributed system: single process / single SQLite database by default.
- No SSO, OAuth, SCIM, email delivery, or billing.
- No React SPA; the UI is server-rendered HTML with progressive enhancement.
- No Postgres in the default profile (a documented deviation from the default stack).
- Not a general workflow/BPM engine; the only state machine is the request lifecycle.

## 3. Glossary

- **Request**: one intended tool call (`tool`, JSON `args`) submitted by an operator.
- **Policy**: an ordered rule matching tool name and argument structure, with an
  effect `ALLOW`, `DENY` or `REQUIRE_APPROVAL`.
- **Decision**: the policy outcome at submission time.
- **Audit event**: append-only, hash-chained record of a state change.
- **Auto decision**: a request resolved at submission (`ALLOW` or `DENY`) without
  a human. `REQUIRE_APPROVAL` requests enter `PENDING`.

## 4. Functional requirements

| ID | Requirement | Acceptance criterion (testable) |
|---|---|---|
| **R1** | Policy evaluation is ordered and first-match-wins. Enabled policies are sorted by `priority` descending, then `id` ascending; the first matching policy decides. | Given two overlapping enabled policies with different priorities, the higher-priority effect is returned; given equal priority, the lexicographically smaller id wins. |
| **R2** | Default deny. If no enabled policy matches, the decision is `DENY` with reason `no matching policy`. | A request for a tool/args not matched by any policy gets `DENY`, and no request row is created in a non-terminal state. |
| **R3** | A policy matches on a tool glob and structured argument rules. Supported ops: `equals`, `prefix`, `suffix`, `contains`, `regex`, `one_of`, `exists`, `gt`, `lt`, `gte`, `lte`. Rules are declarative data; no code is evaluated. | Each op has positive and negative unit tests; a policy whose arg value is an expression string is treated as literal data, never executed. |
| **R4** | Policy validation fails closed. Invalid regex, unknown op, missing field, or wrong type is rejected with HTTP 422 at creation and can never match a request. | Creating each invalid policy returns 422; a stored valid policy is unaffected. |
| **R5** | Submission requires authentication and an `Idempotency-Key` header (1–128 chars). Replaying the same key for the same org+requester returns the original request with HTTP 200; a new key returns 201. | Two identical submissions return the same request id; the first is 201, the second 200; different keys create different requests. |
| **R6** | Requests are scoped. An operator lists/reads only their own requests; approver and admin only their own org. Cross-scope access returns 404. | Operator A gets 404 for operator B's request; an approver from org 2 gets 404 for an org-1 request; own-org access returns 200. |
| **R7** | The request lifecycle is a strict state machine: `PENDING → APPROVED | DENIED | CANCELLED | EXPIRED`; `APPROVED → EXECUTED | EXECUTION_FAILED | EXPIRED`. All others are terminal. Illegal transitions return 409 and change nothing. | A transition matrix test asserts every (state, action) pair is allowed or rejected; after each rejected attempt status and audit count are unchanged. |
| **R8** | Approve/deny require role `approver` or `admin`, an in-scope request in `PENDING`, and a note (1–500 chars) for deny. The actor and UTC timestamp are recorded. | Operator gets 403; approver from another org gets 404; empty deny note gets 422; success records `decided_by`/`decided_at` and an audit event. |
| **R9** | Execution requires `APPROVED` and happens at most once, even with concurrent requests. The result (or error) is stored. | Two simultaneous execute calls yield one 200 and one 409 (or 200 replay if idempotent read), never two executions; audit has exactly one `executed`/`failed` event. |
| **R10** | Expiry. A request past `expires_at` is `EXPIRED` when touched or by the expire command, and can no longer be approved, executed or cancelled. | A request with `expires_at` in the past returns status `EXPIRED` on read and 409 on approve; the expire command reports the number transitioned. |
| **R11** | Audit log is append-only and hash-chained: `hash = sha256(prev_hash || canonical_json(event))`. Every state change and policy change appends one event. Verification returns `valid` or the first broken sequence number. | After N operations the chain verifies; a direct SQL update/delete of an event makes verification fail at that seq; the API never exposes an update/delete of events. |
| **R12** | RBAC is enforced server-side on every endpoint (UI and API), never by hiding controls only. | For each protected endpoint, tests cover no auth (401), wrong role (403) and correct role (2xx). |
| **R13** | Password auth uses PBKDF2-HMAC-SHA256 with per-user random salt and a configurable iteration count; API tokens are random 32-byte values stored only as SHA-256 hashes; session cookies are HMAC-signed, `HttpOnly`, `SameSite=Lax`, and session rows can be revoked on logout. | Password hash never equals the password; token plaintext is absent from the DB; a tampered cookie is rejected; after logout the old cookie is 401. |
| **R14** | CSRF. Cookie-authenticated state-changing requests must carry the per-session CSRF token (form field or `X-CSRF-Token`); missing/wrong token returns 403. Bearer-token requests are exempt. | Posting an approval form with a stale/missing token is 403 and changes nothing; with the token it succeeds; the same call with a bearer token needs no CSRF token. |
| **R15** | Input validation. JSON body must be an object; `tool` is 1–100 chars; `args` is a JSON object with at most 10 000 serialized characters; unknown fields are rejected. Violations return 422 with a machine-readable error code. | Table-driven invalid-input tests return 422; the error body contains `code` and `field`; no row is written. |
| **R16** | Redaction. Values whose key matches `password|secret|token|api[_-]?key|authorization|credential` or whose value matches known secret shapes are redacted (`••••`) in logs, audit detail and any view for a non-requester. The requester sees their own raw args. | A request containing `{"password": "hunter2"}` shows `hunter2` only to its requester; the approver view, audit detail and captured log lines contain `••••` and not the secret. |
| **R17** | Structured logging. Each HTTP request emits one JSON line with `request_id`, `method`, `path`, `status`, `duration_ms`, `user_id` (or null). Passwords, tokens, cookies and raw secret args never appear in logs. | A captured log is valid JSON per line; a login and a secret submission produce no secret in any line; `request_id` is present on every line. |
| **R18** | Metrics are computed from stored data and returned by `GET /api/metrics` (admin) and the metrics page. Formula section 5. | Metrics for a seeded dataset equal independently computed counts; empty DB returns zeros with median `null`. |
| **R19** | Risk score is deterministic, documented (section 6), in `[0,100]`, stored with the request, and never decreases when a strictly more dangerous capability or argument is added. | Table tests for every capability class; property test `score(a) <= score(a + dangerous feature)`; repeated evaluation returns the same value. |
| **R20** | Web UI. Pages: login, request list, request detail, policies, audit, metrics. Each data page implements loading, empty, error and permission-denied states. User content is auto-escaped. Forms have labels and the layout has landmarks, a skip link and focus styles. | HTTP tests assert each page's state markup; an HTML-parsing test asserts every input has a label and `<html lang>` exists; an XSS payload in a tool name renders escaped. |
| **R21** | CLI (`agentgate`): `migrate up|down`, `seed`, `serve`, `expire`, `verify-audit`, `evaluate`. Every command supports `--help` and exits non-zero with a clear message on failure. | CLI tests invoke each command; `migrate up` then `down` on a temp DB returns to zero tables; `verify-audit` exits non-zero after tampering. |
| **R22** | Deterministic seed data (users, orgs, policies, requests) is generated from a fixed seed and is reproducible byte-for-byte in ordering and content. | Running seed twice on fresh DBs yields identical row dumps (except nothing time-dependent is stored). |
| **R23** | Offline runtime. Default operation performs no network calls; optional real executor adapters activate only through environment variables. | A test with sockets monkeypatched to raise still exercises submit/approve/execute; setting the adapter env var selects the real adapter. |
| **R24** | Health endpoint `GET /healthz` returns `{status, version, db}`; `db` is `ok` when a trivial query succeeds and `error` (503) otherwise. | With a working DB: 200 and `db=ok`; with a closed/broken connection: 503 and `db=error`. |
| **R25** | Submission rate limit is 60 requests/minute per user; exceeding returns 429 with `Retry-After`. The limiter is per-process and this limitation is documented. | The 61st submission in a minute is 429; the 1st is not; the response has `Retry-After`. |

## 5. Metric formulas

For the org (or whole DB for admin):

- `submitted = count(requests)`
- `auto_allowed = count(requests where initial_decision = 'ALLOW')`
- `auto_denied = count(requests where initial_decision = 'DENY')`
- `auto_allow_share = auto_allowed / submitted` (0 when submitted = 0)
- `approval_rate = approved / (approved + denied)` (`null` when denominator is 0)
- `median_decision_latency_seconds = median(decided_at − created_at)` over decided requests (`null` when none)
- `sla_breaches = count(decided requests past SLA) + count(open requests older than SLA)`, SLA default 3600 s
- `pending = count(status = 'PENDING')`, `oldest_pending_age_seconds` (`null` when none)

## 6. Risk score formula

```
capability = max over tool tokens:
  READ    (read, get, list, fetch, file, fs)      → 10
  WRITE   (write, update, delete, create, move)   → 30
  NETWORK (http, url, webhook, send, email)       → 40
  EXEC    (exec, shell, run, spawn, evaluate)     → 60
  otherwise                                      → 25
arg_adjustments:
  +15 if any string arg looks like a filesystem path outside the allowed sandbox root
  +15 if any string arg contains shell metacharacters (; | & ` $ newline)
  +10 if any string arg is a URL whose host is not localhost/127.0.0.1
  +10 if any key matches the secret-like key pattern
score = min(100, capability + sum(adjustments))
```

The score is advisory; authorization never depends on it. It is monotone in
capability and adjustments by construction.

## 7. Non-functional requirements

| ID | Requirement | Acceptance criterion |
|---|---|---|
| **NFR1** | Coverage of the `agentgate` package is at least 90 % line and 85 % branch. | `pytest --cov=agentgate --cov-branch` report meets the gate, enforced by `--cov-fail-under=90` in CI. |
| **NFR2** | Tests are deterministic; property tests use fixed, recorded seeds/derandomization. | The full suite passes three consecutive runs with identical counts. |
| **NFR3** | One command runs the demo and one command reproduces the evidence. | `make demo` and `make prove` succeed from a clean checkout (after `make setup`). |
| **NFR4** | Default runtime is offline and needs no external service. | R23's socket test plus `make demo` with no network access to third parties. |

## 8. Acceptance of the whole product

The product is accepted when: migrations up/down pass, every requirement above is
covered by a passing test, the coverage gate passes, the UI journeys (login →
submit → approve → execute) work end to end over HTTP, and `make prove`
reproduces the numbers in `EVIDENCE.md`.
