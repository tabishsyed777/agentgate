# AgentGate Threat Model

Method: STRIDE per trust boundary, plus an abuse-case list. Scope: the AgentGate
process, its SQLite file, and its optional executor adapter. Out of scope: the host
OS, the agent itself, and the human approver's judgement.

## Assets

1. **Integrity of decisions** — no tool call executes without an authorized, recorded decision.
2. **Audit integrity** — the event history is append-only and tamper-evident.
3. **Credentials** — passwords, API tokens, session cookies, CSRF tokens.
4. **Tool arguments** — may contain secrets or sensitive paths.
5. **Availability** of the gateway for legitimate operators.

## Actors

- Legitimate operator/agent (low privilege), approver, admin.
- Malicious or compromised operator (can send arbitrary input, holds one valid token).
- Malicious approver (valid role, tries to escalate or peek across orgs).
- Unauthenticated network attacker.
- Malicious tool output / malicious policy data (data, not code).

## Trust boundaries

| # | Boundary | Crossing |
|---|---|---|
| TB1 | Client → HTTP API/UI | untrusted request data |
| TB2 | Admin policy input → matcher | untrusted structured data |
| TB3 | Executor → external provider | optional outbound network |
| TB4 | App → SQLite | local trusted file, untrusted values |
| TB5 | Args/audit → logs and HTML | sensitive data rendered |

## STRIDE analysis

| Threat | Where | Mitigation | Requirement |
|---|---|---|---|
| **Spoofing** | Login, bearer token | PBKDF2 salted hashes, constant-time compare, random hashed tokens, HMAC-signed cookie, revocable session | R13 |
| **Tampering** | State rows, audit log | conditional UPDATE inside `BEGIN IMMEDIATE`; append-only hash chain; verify endpoint | R7, R9, R11 |
| **Repudiation** | Approvals | actor id + UTC time + note on every decision; audit event per transition | R8, R11 |
| **Information disclosure** | Cross-user reads, logs, UI | scope checks returning 404; redaction; JSON logs without secrets; Jinja autoescape | R6, R16, R17, R20 |
| **Denial of service** | Submission, regex | per-user rate limit; regex length limits and bounded input; SQLite busy timeout | R25, R3 |
| **Elevation of privilege** | Role checks | server-side `require_role` on every route, tested per endpoint (401/403/2xx) | R12 |

## Abuse cases and specific mitigations

| # | Abuse case | Mitigation | Residual risk |
|---|---|---|---|
| A1 | **IDOR**: operator reads another user's request by guessing ids | scope predicate in SQL; out-of-scope → 404 | ids are unguessable but authorization does not rely on that |
| A2 | **Role bypass** by calling the API instead of the UI | same service guard for API and UI; UI hiding is cosmetic | none known; tested per endpoint |
| A3 | **Cross-org** access by an approver | `org_id` predicate from the session, never from the body | none known |
| A4 | **CSRF** on cookie-authenticated posts | per-session CSRF token, `SameSite=Lax`, checked before the service call | token theft via XSS would defeat it → A5 |
| A5 | **XSS** through tool name, args, policy name or note | Jinja autoescape, no `|safe` on user data, JSON responses `application/json`; CSP header | rich text is never rendered |
| A6 | **SQL injection** | every value bound as a parameter; identifiers are constants | none known |
| A7 | **ReDoS** through admin regex policies | regex compiled at policy creation, pattern length ≤ 200, input truncated to 1000 chars for matching | catastrophic regex on a 1000-char input is still possible but bounded; admins are trusted for availability |
| A8 | **Secret leakage** into logs/audit/UI | key- and value-based redaction before persistence/rendering; raw args only for requester | a secret under an innocuous key can escape; documented |
| A9 | **Audit tampering** by DB access | hash chain; verify reports the first broken seq | an attacker with write access to the whole DB could rewrite the chain from a point; the chain is tamper-*evident*, not tamper-*proof* (anchoring is future work) |
| A10 | **Replay / duplicate submission** | `UNIQUE(org, requester, idempotency_key)`; replay returns the original | a client reusing a key for different args gets the original request (documented, by design) |
| A11 | **Double execution** under concurrency | atomic `APPROVED → EXECUTED` update; one winner | an executor with external side effects could still be retried by a client after a 502; `EXECUTION_FAILED` is terminal |
| A12 | **Session fixation / theft** | server-generated session id, HttpOnly cookie, rotation on login, revocation | no TLS in local dev; secure cookie flag on in production config |
| A13 | **Timing attacks** on login/token | `hmac.compare_digest`, hash lookup, uniform error message | network-level timing is out of scope |
| A14 | **Agent arguments steering policies** | arg rules are data; no eval, no template expansion of user input | – |
| A15 | **Malicious executor adapter** | disabled by default; env-gated; HTTP adapter restricted to allowlisted hosts | an admin enabling a bad URL is trusted to do so |

## Security tests (mapped in TEST_MATRIX.md)

Authorization bypass (A1–A3, R12), CSRF (A4, R14), XSS (A5, R20), SQL injection
(A6), ReDoS bounds (A7, R3), redaction in logs/audit/UI (A8, R16/R17),
audit tampering detection (A9, R11), replay (A10, R5), concurrent execution
(A11, R9), session revocation and forged cookie (A12/R13).
