# AgentGate State Machines

All transitions are enforced in the service layer inside a single
`BEGIN IMMEDIATE` transaction with `UPDATE ... WHERE id = ? AND status = ?`.
A zero row count means the transition lost a race and the caller receives 409.

## 1. Request lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING: policy REQUIRE_APPROVAL
    [*] --> DENIED: policy DENY
    [*] --> APPROVED: policy ALLOW (auto)
    PENDING --> APPROVED: approve (approver/admin)
    PENDING --> DENIED: deny (approver/admin)
    PENDING --> CANCELLED: cancel (requester/admin)
    PENDING --> EXPIRED: expiry
    APPROVED --> EXECUTED: execute OK
    APPROVED --> EXECUTION_FAILED: execute error
    APPROVED --> EXPIRED: expiry
    DENIED --> [*]
    CANCELLED --> [*]
    EXPIRED --> [*]
    EXECUTED --> [*]
    EXECUTION_FAILED --> [*]
```

Notes:
- `ALLOW` at submission goes straight to `APPROVED` (auto-approved) and may then be
  executed by an approver; `DENY` is terminal `DENIED` immediately.
- `EXECUTION_FAILED` is terminal for v1 (a retry would be a new request). This is
  deliberate: no silent double side effects.

### Transition table

| From | Action | To | Guard |
|---|---|---|---|
| PENDING | approve | APPROVED | role approver/admin, in scope, not expired |
| PENDING | deny | DENIED | role approver/admin, in scope, note 1–500, not expired |
| PENDING | cancel | CANCELLED | requester or admin, in scope |
| PENDING | expire | EXPIRED | `now >= expires_at` |
| APPROVED | execute | EXECUTED | role approver/admin, in scope, executor OK |
| APPROVED | execute | EXECUTION_FAILED | executor raises |
| APPROVED | expire | EXPIRED | `now >= expires_at` |
| any terminal | any | – | rejected 409 |

## 2. Policy lifecycle

```mermaid
stateDiagram-v2
    [*] --> ENABLED: create (validated)
    ENABLED --> DISABLED: PATCH enabled=false
    DISABLED --> ENABLED: PATCH enabled=true
    ENABLED --> ENABLED: PATCH fields (version + 1)
    DISABLED --> DISABLED: PATCH fields (version + 1)
```

Policies are never deleted: disabling preserves the audit reference from existing
requests. Every create/update appends a `policy_changed` audit event with the
before/after snapshot.

## 3. Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: login (cookie + csrf)
    ACTIVE --> ACTIVE: requests (sliding not implemented; fixed 12h)
    ACTIVE --> REVOKED: logout / admin revoke
    ACTIVE --> EXPIRED: now >= expires_at
    REVOKED --> [*]
    EXPIRED --> [*]
```

Only `ACTIVE` sessions authenticate a cookie; revocation is checked server-side on
every request (R13).

## 4. Coverage requirement

`TEST_MATRIX.md` maps every row of the transition table above to a test; the matrix
test in `tests/test_state_machine.py` enumerates the full `(state, action)` cross
product so no pair is silently undefined.
