# AgentGate

<!-- LIVE_SITE_OVERVIEW:START -->
## Live Demo & Web Showcase

> **Live Site:** [https://tabishsyed777.github.io/agentgate/](https://tabishsyed777.github.io/agentgate/)  
> *Give your AI agents autonomy. Keep your business in control.*

This repository includes a self-contained, zero-build static web showcase published automatically to **GitHub Pages** from [`site/`](site/) via [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

### What's Inside the Live Page
- **Interactive Experience:** Interactive policy sandbox (first-match-wins, default DENY, secret redaction), approval queue with execute-once locking, SHA-256 hash-chained audit verifier, and `artifacts/eval.json` metrics (600 calls, 0 unsafe auto-allowed, 0.004ms policy p95).
- **Architecture & Capabilities:** Animated end-to-end SVG pipeline diagram, core engineering guarantees, and intended buyer/user personas.
- **Transparent Readiness & Quickstart:** Clear separation between verified local/benchmark evidence and remaining production milestones, plus copyable CLI setup commands.
- **Production Frontend Standards:** Responsive desktop/tablet/mobile layout, `prefers-reduced-motion` support, light/dark readability, OpenGraph & Twitter Card metadata, canonical URL, inline SVG favicon, `robots.txt`, and optimized portrait loading (`loading="lazy"`, `decoding="async"`).
- **Important Disclosure:** The GitHub Pages site runs entirely client-side as an interactive browser demo backed by real repository artifacts and rule models. Run the Python stack locally (see below) for full backend execution.

### Deployment & Verification
- **Source:** `site/index.html`, `site/assets/tabish-syed.jpg`, `site/robots.txt`, `site/.nojekyll`
- **CI/CD:** `.github/workflows/pages.yml` deploys automatically on pushes to `main` touching `site/**` or the workflow file (`workflow_dispatch` supported).
- **Manual Redeploy:** `gh workflow run pages.yml -R tabishsyed777/agentgate --ref main`

### About the Founder
**Tabish Syed** — AI Agent Architect · Founder of AgentGate  
- **Phone:** [+91 78750 12501](tel:+917875012501)  
- **Email:** [tabishsyed05@gmail.com](mailto:tabishsyed05@gmail.com?subject=Inquiry%20%E2%80%94%20AgentGate)  
- **LinkedIn:** [linkedin.com/in/tabish-syed-52970325b](https://www.linkedin.com/in/tabish-syed-52970325b/)

---
<!-- LIVE_SITE_OVERVIEW:END -->


**A local, offline policy and approval gateway for AI-agent tool calls.**

An agent says "I want to run `shell.run` with this command". AgentGate checks the
organisation's policies and answers **allow**, **deny**, or **needs a human**. A
human approves or denies in the web UI, the approved call runs through an
executor, and every step lands in a tamper-evident audit log.

Everything runs on one machine with SQLite. No cloud, no network, no real
credentials. The seed data is synthetic.

## What it does

- **Ordered policy engine** – glob on tool names plus structured argument rules
  (`prefix`, `regex`, `one_of`, numeric comparisons, ...). First match wins, and
  **no match means deny**.
- **Three roles** – operator (submit, see own), approver (review/execute in org),
  admin (policies, audit, metrics).
- **Strict request lifecycle** – pending → approved / denied / cancelled /
  expired; approved → executed / execution-failed. Illegal transitions are 409
  and change nothing.
- **Idempotent submission** – `Idempotency-Key` per requester; replays return the
  original request.
- **At-most-once execution** – a conditional `UPDATE ... WHERE status='APPROVED'`
  inside `BEGIN IMMEDIATE`; concurrent executors cannot both run.
- **Hash-chained audit log** – `sha256(prev_hash || canonical_event)`; a verify
  endpoint and CLI report the first broken sequence.
- **Structured JSON logs with redaction** – passwords, tokens and secret-looking
  arguments never reach logs, audit details, or non-requester views.
- **Web UI and JSON API** – server-rendered pages with loading, empty, error and
  permission-denied states, plus a full OpenAPI-documented API.

## Quick start

Requires Python 3.11+ (tested on 3.12).

```bash
make setup        # create .venv and install the package + dev tools
make seed         # migrate and insert deterministic synthetic data
make serve        # http://127.0.0.1:8000
```

Then open <http://127.0.0.1:8000/login> and sign in. `make seed` prints the
accounts; they are also listed below.

One command for the whole end-to-end demo (temporary DB, server, API calls):

```bash
make demo
```

One command to reproduce the evidence numbers:

```bash
make prove        # writes artifacts/eval.json
```

## Seeded accounts (development only)

All passwords and API tokens below are **fake development values**, never
credentials for anything real.

| Org | Role | Username | Password | API token |
|---|---|---|---|---|
| org_acme | admin | acme-admin | admin-pass-123 | dev-token-acme-admin |
| org_acme | approver | acme-approver | approver-pass-123 | dev-token-acme-approver |
| org_acme | operator | acme-operator | operator-pass-123 | dev-token-acme-operator |
| org_globex | admin | globex-admin | globex-admin-pass-123 | dev-token-globex-admin |
| org_globex | approver | globex-approver | globex-approver-pass-123 | dev-token-globex-approver |
| org_globex | operator | globex-operator | globex-operator-pass-123 | dev-token-globex-operator |

## How a call flows

```
agent ──POST /api/requests (Idempotency-Key)──▶ AgentGate
                                               ├─ policy engine ─▶ ALLOW / DENY / REQUIRE_APPROVAL
                                               ├─ risk score
                                               ├─ request row + audit event (one transaction)
human approver ──approve/deny──▶ web UI or API
approver ──execute──▶ executor (deterministic fake by default)
                        └─ result or error stored, audit event appended
```

Try it with curl:

```bash
# submit (operator)
curl -s -X POST http://127.0.0.1:8000/api/requests \
  -H "Authorization: Bearer dev-token-acme-operator" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: my-first-call" \
  -d '{"tool":"fs.write","args":{"path":"/sandbox/notes.txt","content":"hi"}}'

# approve and execute (approver), using the returned id
curl -s -X POST http://127.0.0.1:8000/api/requests/<req_id>/approve \
  -H "Authorization: Bearer dev-token-acme-approver" \
  -H "Content-Type: application/json" -d '{"note":"looks fine"}'
curl -s -X POST http://127.0.0.1:8000/api/requests/<req_id>/execute \
  -H "Authorization: Bearer dev-token-acme-approver"
```

## Web UI

| Page | What it shows |
|---|---|
| `/login` | Sign in |
| `/requests` | Scoped list, status filter, pagination, refresh |
| `/requests/{id}` | Arguments, decision, risk, actions, audit trail |
| `/policies` | Admin: policy list and creation |
| `/audit` | Admin: hash-chained events and chain verification |
| `/metrics` | Admin: submitted/pending/auto-allow share/approval rate/latency/SLA |

## API

Full contract: `docs/API.md`, generated OpenAPI: `docs/openapi.json`, live docs at
`/api/docs` while the server runs.

Authentication: `Authorization: Bearer <api-token>` for the JSON API, or a
session cookie from `/api/session/login` (cookie-authenticated writes need the
`X-CSRF-Token` returned at login).

## Configuration

Defaults live in `config.yaml`; `AGENTGATE_*` environment variables override.

| Variable | Default | Meaning |
|---|---|---|
| `AGENTGATE_DB_PATH` | `data/agentgate.db` | SQLite file |
| `AGENTGATE_SECRET` | dev default | HMAC key for session cookies (**change in production**) |
| `AGENTGATE_SESSION_TTL_SECONDS` | 43200 | Session lifetime |
| `AGENTGATE_COOKIE_SECURE` | false | Set true behind TLS |
| `AGENTGATE_PBKDF2_ITERATIONS` | 260000 | Password hashing cost |
| `AGENTGATE_RATE_LIMIT_PER_MINUTE` | 60 | Submissions per user per minute |
| `AGENTGATE_SLA_SECONDS` | 3600 | Metrics SLA |
| `AGENTGATE_EXECUTOR` | fake | `fake` or `http` |
| `AGENTGATE_SANDBOX_ROOT` | /sandbox | Path considered "inside" for risk |
| `AGENTGATE_SEED` | 42 | Seed data seed |
| `AGENTGATE_LOG_LEVEL` | INFO | JSON log level |

## Testing and quality gates

```bash
make test     # full suite
make cov      # line + branch coverage, fails under 90 %
make lint     # ruff check + format check
make type     # mypy --strict
make check    # lint + type + cov
```

Current results (Python 3.12.16, macOS): **291 tests pass**, **96 % line
coverage** with branch coverage on, ruff clean, mypy strict clean. Property tests
are derandomized. See `TEST_MATRIX.md` for requirement → test mapping.

Not runnable in this environment: Node-based UI tests (Vitest/Playwright/axe),
Docker build, k6, and Postgres/Testcontainers. What was run instead, and why, is
listed in `docs/KNOWN_ISSUES.md`. CI (`.github/workflows/ci.yml`) runs format,
lint, strict types, tests, coverage, migrations up/down, dependency audit, static
security scan, secret scan and container build.

## Project layout

```
agentgate/
  agentgate/          application package (api, web, service, store, policies, ...)
  agentgate/migrations/         up/down SQL
  tests/              pytest suite (unit, property, integration, API, UI, security, concurrency)
  docs/               architecture, data model, API, threat model, runbook, demo, issues
  scripts/            demo, evaluation, OpenAPI export
  SPEC.md             numbered requirements
  TEST_MATRIX.md      requirement → test mapping
  EVIDENCE.md         measured experiment results
  DECISIONS.md        engineering decisions and deviations
```

## Design and security notes

- Architecture: `docs/ARCHITECTURE.md`
- Data model: `docs/DATA_MODEL.md`
- State machines: `docs/STATE_MACHINES.md`
- Threat model: `docs/THREAT_MODEL.md`
- Operations: `docs/RUNBOOK.md`
- Known issues and limitations: `docs/KNOWN_ISSUES.md`

Default stack deviations from the original brief (recorded in `DECISIONS.md`):
SQLite instead of PostgreSQL, server-rendered HTML instead of React/Vite
(Node is not installed here), and native execution instead of Docker Compose.
A `Dockerfile` and `compose.yaml` are provided for deployment.

## License

MIT.
