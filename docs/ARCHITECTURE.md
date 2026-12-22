# AgentGate Architecture

## 1. Context

AgentGate sits between an AI agent (or the person supervising it) and the tools the
agent wants to use. It answers one question per call: **allow, deny, or ask a
human?** and records the answer in a tamper-evident log.

```mermaid
flowchart LR
    subgraph Untrusted
        Agent[AI agent / operator client]
        Browser[Operator / approver browser]
    end

    subgraph "Trust boundary: AgentGate process"
        API[FastAPI JSON API]
        WEB[FastAPI HTML routes]
        AUTH[Auth & RBAC<br/>session / bearer / CSRF]
        SVC[Service layer<br/>use cases + state machine]
        POL[Policy engine<br/>ordered matchers]
        RISK[Risk scorer]
        EXEC[Executor<br/>fake adapters / optional HTTP]
        AUD[Audit hash chain]
        MET[Metrics]
        STORE[Repository<br/>SQLite WAL]
        LOG[Structured JSON logs + redaction]
    end

    DB[(agentgate.db)]
    Adapter[Optional real provider<br/>enabled by env]

    Agent -->|bearer token| API
    Browser -->|session cookie| WEB
    API --> AUTH
    WEB --> AUTH
    AUTH --> SVC
    SVC --> POL
    SVC --> RISK
    SVC --> EXEC
    SVC --> AUD
    SVC --> MET
    SVC --> STORE
    STORE --> DB
    AUD --> STORE
    EXEC -. AGENTGATE_EXECUTOR=http .-> Adapter
    API --> LOG
    WEB --> LOG
```

## 2. Components

| Component | Module | Responsibility |
|---|---|---|
| Config | `agentgate/config.py` | Env + YAML settings, paths, secrets, limits |
| DB / migrations | `agentgate/db.py`, `agentgate/migrate.py` | Connection, WAL, transactions, up/down SQL migrations |
| Models | `agentgate/models.py` | Enums, Pydantic input/output models |
| Auth | `agentgate/auth.py` | Password hashing, API tokens, sessions, CSRF, RBAC dependencies |
| Policy engine | `agentgate/policies.py` | Validation and ordered evaluation of policies |
| Risk | `agentgate/risk.py` | Documented deterministic score |
| State machine | `agentgate/state_machine.py` | Allowed transitions and actions |
| Audit | `agentgate/audit.py` | Canonical payload, hash chain, verification |
| Store | `agentgate/store.py` | Parameterized SQL, scoped queries, transactions |
| Service | `agentgate/service.py` | Use cases, authorization scoping, orchestration |
| Executor | `agentgate/executor.py` | Fake deterministic adapters, optional HTTP adapter |
| Metrics | `agentgate/metrics.py` | Formula implementation over stored rows |
| API | `agentgate/api.py` | JSON routes, error mapping |
| Web | `agentgate/web.py` | HTML routes (Jinja2), forms, CSRF |
| Templates/JS | `agentgate/templates/`, `agentgate/static/` | UI states and progressive enhancement |
| CLI | `agentgate/cli.py` | migrate, seed, serve, expire, verify-audit, evaluate |
| Seed | `agentgate/seed.py` | Deterministic synthetic data |
| Logging | `agentgate/logging.py` | JSON lines, request id, redaction |

Layer rule: `api`/`web` → `service` → (`policies`, `risk`, `audit`, `executor`,
`store`). No route touches SQL directly; no domain module imports FastAPI.

## 3. Key flows

### 3.1 Submit a tool call

```mermaid
sequenceDiagram
    participant C as Operator/agent
    participant A as API
    participant S as Service
    participant P as Policy engine
    participant R as Risk
    participant D as SQLite
    C->>A: POST /api/requests (Idempotency-Key)
    A->>S: submit(actor, tool, args, key)
    S->>D: replay lookup (org, requester, key)
    alt replay
        D-->>S: existing request
        S-->>A: request (200)
    else new
        S->>P: evaluate(enabled policies, tool, args)
        P-->>S: ALLOW | DENY | REQUIRE_APPROVAL
        S->>R: score(tool, args)
        S->>D: BEGIN IMMEDIATE; insert request; append audit; COMMIT
        S-->>A: request (201)
    end
    A-->>C: JSON
```

### 3.2 Human decision and execution

`PENDING --approve--> APPROVED --execute--> EXECUTED`
`PENDING --deny--> DENIED`, `PENDING --cancel--> CANCELLED`,
`PENDING|APPROVED --expire--> EXPIRED`, `APPROVED --executor error--> EXECUTION_FAILED`.

Every arrow is a conditional `UPDATE ... WHERE status = <expected>` inside one
`BEGIN IMMEDIATE` transaction that also appends the audit event. Zero updated rows
means another writer won, and the caller gets 409.

## 4. Deployment

Single process (`uvicorn agentgate.api:app`) plus one SQLite file. The HTML routes
are mounted on the same app. `compose.yaml` and `Dockerfile` are provided for
convenience; the default and tested profile is native execution.

## 5. Trust boundaries

1. **Client → HTTP**: untrusted input; authenticated, validated, CSRF-protected.
2. **Policy data → matcher**: admin-authored but treated as untrusted data; no
   code evaluation, regex compiled and length-limited.
3. **Executor → external provider**: off by default; a real adapter is the only
   outbound network path and must be enabled explicitly.
4. **App → SQLite**: parameterized SQL only; the DB file is trusted local state.
5. **Tool arguments → logs/audit/UI**: redacted and escaped.

## 6. Failure behavior

- Invalid input → 422, nothing written.
- Unauthenticated → 401; wrong role → 403; out of scope → 404.
- Illegal state transition / lost race → 409, nothing written.
- DB failure → 503 with a generic message; the transaction rolls back.
- Executor failure → request `EXECUTION_FAILED` + audit event + 502 to the caller.
- Rate limit → 429 with `Retry-After`.
