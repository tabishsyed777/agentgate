# AgentGate — Decisions

Each decision records the context, the choice, and the consequence. Deviations
from the requested default stack are marked **DEVIATION** and are also repeated in
`docs/KNOWN_ISSUES.md` and the final report.

## D1. Product choice
- **Context:** the request named no product; the workspace already contains
  unrelated projects from earlier sessions and no git repository.
- **Decision:** build **AgentGate**, a policy/approval gateway for AI-agent tool
  calls, in `agentgate/`, from scratch.
- **Consequence:** a fresh, self-contained product with its own git repository.

## D2. Repository layout
- **Decision:** one product per subdirectory; `agentgate/` is its own git repo so
  phases can be committed independently of unrelated workspace content.
- **Consequence:** the rest of the workspace is untouched.

## D3. Database: SQLite instead of PostgreSQL (**DEVIATION**)
- **Context:** Postgres is not running in this environment, and the product is a
  single-node local tool.
- **Decision:** SQLite in WAL mode behind a thin repository layer; SQL lives in
  `agentgate/migrations/*.sql` so a Postgres port is a driver swap, not a rewrite.
- **Consequence:** no Testcontainers; integration tests use a real SQLite file
  database. Concurrency guarantees rely on `BEGIN IMMEDIATE` + conditional
  `UPDATE ... WHERE status = ?`.

## D4. Frontend: server-rendered Jinja2 + progressive enhancement (**DEVIATION**)
- **Context:** Node/npm are not installed, so React/Vite/Vitest/Playwright cannot
  be built or run here.
- **Decision:** FastAPI + Jinja2 templates + one small vanilla-JS file for loading
  states, disabled buttons and error toasts.
- **Consequence:** UI component and accessibility checks are HTML-level tests; a
  real browser E2E and axe run are listed as not run.

## D5. No Docker/Compose/Testcontainers/k6 (**DEVIATION**)
- **Context:** no container runtime is usable and k6 is absent.
- **Decision:** ship a `Dockerfile` and `compose.yaml` for deployment, but run
  everything natively; performance is measured with an in-process benchmark.
- **Consequence:** container build and k6 load test are documented as not run.

## D6. Default-deny policy semantics
- **Decision:** no match = `DENY`. Seed data includes an explicit allow policy for
  harmless read-only tools so the demo is usable.
- **Consequence:** a misconfigured allowlist fails safe.

## D7. Audit chain scope
- **Decision:** one global SHA-256 hash chain (not per org) in the single SQLite
  writer. Verification walks `seq` order.
- **Consequence:** simple tamper evidence; deletion of a middle event breaks the
  chain at the next event.

## D8. Expiry is lazy plus explicit
- **Decision:** expiry is applied when a request is read/acted on, and by
  `agentgate expire` (cron-able). No background thread in the web process.
- **Consequence:** no in-process scheduler races; a stale row can exist briefly in
  the DB but is never observable as actionable.

## D9. Rate limiter is per-process
- **Decision:** fixed-window token bucket in memory, 60 submissions/minute/user.
- **Consequence:** correct for the single-process deployment; documented as not
  shared across workers.

## D10. Authentication
- **Decision:** PBKDF2-HMAC-SHA256 (260 000 iterations in production, lower in
  tests), random API tokens stored as SHA-256, HMAC-signed session cookie backed by
  a revocable `sessions` row with a per-session CSRF token.
- **Consequence:** logout is real revocation, not just cookie deletion.

## D11. Executor
- **Decision:** deterministic fake adapters keyed by `sha256(tool + canonical args)`
  are the default. `AGENTGATE_EXECUTOR=http` enables a real HTTP adapter (only one
  implemented) and is never enabled by default.
- **Consequence:** tests and the demo are offline and deterministic.

## D12. Determinism
- **Decision:** all timestamps are injected through a `Clock`; seed data uses
  `random.Random(42)` and a fixed base time; property tests are derandomized with
  recorded seeds.
- **Consequence:** reproducible evidence and stable tests.
