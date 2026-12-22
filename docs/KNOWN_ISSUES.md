# AgentGate Known Issues and Limitations

Nothing here is hidden in the README or the final report. Severity is my own
judgement for a local single-user deployment.

## Product and design limitations

1. **SQLite, single process (deviation from the default stack).** No Postgres,
   no Testcontainers. The repository layer and SQL migrations keep a port
   feasible, but multi-writer scaling is not supported. *Workaround:* run one
   process; back up with `sqlite3 .backup`.
2. **Server-rendered UI (deviation).** React/Vite/Vitest/Playwright are not
   installed here (no Node). The UI is Jinja2 + one vanilla-JS file. *Impact:*
   no component-level JS tests; the loading/error states are exercised by markup
   and static-JS assertions, not a browser.
3. **Docker/Compose not executed.** `Dockerfile` and `compose.yaml` exist and CI
   builds the image, but no container runtime was usable in the build
   environment. *Impact:* container path is unverified locally.
4. **Rate limiter is per process.** 60 submissions/minute/user in memory.
   Multiple workers would each allow 60. *Workaround:* one worker, or a shared
   limiter later.
5. **Executor holds the SQLite write lock while running.** This is what makes
   execution at-most-once under concurrency, but a slow real adapter blocks all
   writers. *Workaround:* keep adapters fast; the default fake is microseconds.
6. **Crash window after an external side effect.** If the process dies after a
   real executor performed its side effect but before the transaction commits,
   the request stays APPROVED and could be executed again. The fake executor has
   no external side effect. This is the residual risk A11 in the threat model;
   solving it needs an idempotent provider or an outbox.
7. **`EXECUTION_FAILED` is terminal.** A retry means submitting a new request.
   Deliberate: no silent double side effects.
8. **Audit chain is tamper-evident, not tamper-proof.** An attacker with write
   access who rewrites the entire chain from a point forward is not detected
   without an external anchor. Deleting the *last* event is also not detected
   (no anchor). Middle deletion/tampering is detected.
9. **Regex policies are length-capped, not ReDoS-proof.** Patterns ≤200 chars,
   inputs truncated to 1000 chars. An admin-authored catastrophic regex can
   still burn CPU on a 1000-char input. Admins are trusted for availability.
10. **Redaction is heuristic.** Secret-looking keys/values are masked; a secret
    under an innocuous key (e.g. `"data": "hunter2"`) is not. Non-requesters see
    masked args; the requester always sees their own.
11. **No user/token management CLI.** Users and API tokens are seeded or managed
    with a Python shell/SQL. Rotation is documented in the runbook.
12. **Single-org login is global.** Usernames are unique across orgs; there is
    no org selector. Fine for the demo scale.
13. **Session cookies are stateless-ish**: signed id + revocable DB row. No
    sliding expiry, no refresh; 12 h fixed lifetime.
14. **Seeded data uses a fixed clock (2026-01-01).** It is byte-for-byte
    reproducible, but if you view it much later, seeded open requests are past
    their TTL and appear EXPIRED. Freshly submitted requests behave normally.
15. **No pagination in the request audit trail** (last 200 events shown).
16. **No background worker.** Expiry is lazy plus `agentgate expire` cron.

## Not run in this environment (and what was done instead)

| Not run | Reason | Done instead |
|---|---|---|
| Vitest / React component tests | Node/npm not installed; UI is server-rendered | 30 UI test functions over HTTP + HTML parsing |
| Playwright browser E2E | no Node, no browser automation in the build env | end-to-end journeys via FastAPI TestClient |
| axe accessibility scan | needs Node | static accessibility assertions (lang, landmarks, labels, no inline styles/scripts) |
| k6 load/soak test | k6 not installed | in-process latency benchmark + SQLite end-to-end benchmark (EVIDENCE.md) |
| Docker image build locally | no usable container runtime | Dockerfile/compose shipped; CI job builds it |
| Postgres integration | not running; SQLite is the design | real SQLite file DB in every integration test |
| pip-audit / bandit / gitleaks locally | tools not installed in the venv | ruff `S` rules locally; all three configured in CI |
| Browser screenshot / visual check | no browser session attached | manual CSS review; pages served and parsed in tests |

These are honest gaps, not passes. The CI workflow runs the Node-free checks
that can run on a clean Linux runner.

## Security notes

- Change `AGENTGATE_SECRET` and `AGENTGATE_COOKIE_SECURE=true` outside local dev.
- Seeded passwords/tokens are public development values; never reuse them.
- No TLS termination is built in; put it behind a reverse proxy.
- No MFA/SSO/OAuth (non-goal).

## Stack deviations (also in DECISIONS.md)

PostgreSQL → SQLite; React/Vite → Jinja2 + vanilla JS; Docker Compose → native
execution; Vitest/Playwright/k6/Testcontainers → pytest-based equivalents where
possible, listed above.
