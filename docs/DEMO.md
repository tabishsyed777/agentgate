# Five-minute demo

One command does everything below against a temporary database:

```bash
make demo        # or: bash scripts/demo.sh
```

It prints the seeded accounts, starts the server on port 8765, submits a
sandbox write, approves and executes it, shows a policy-denied shell call,
prints metrics and verifies the audit chain, then cleans up.

## Manual walkthrough (with talking points)

1. **Setup (30 s).** `make setup && make seed && make serve`.
   *"Policies decide what an agent may do; the audit log proves what happened."*

2. **Sign in (20 s).** <http://127.0.0.1:8000/login> as `acme-approver` /
   `approver-pass-123`.
   *"Three roles: operator, approver, admin. The nav only shows admin pages to
   admins, and the server enforces it too."* Try `/policies` as an operator to
   see the permission-denied page.

3. **Submit a call (60 s).** In a terminal:

   ```bash
   curl -s -X POST http://127.0.0.1:8000/api/requests \
     -H "Authorization: Bearer dev-token-acme-operator" \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: demo-1" \
     -d '{"tool":"fs.write","args":{"path":"/sandbox/demo.txt","content":"hi"}}'
   ```

   *"The policy says writes need review, so it is PENDING, with a risk score and
   the matching policy in the response."* Repeat the same curl: it returns the
   same request with 200 instead of 201 (idempotency).

4. **Approve and execute (60 s).** Open the request in the UI, add a note, click
   Approve, then Execute.
   *"Approval and execution are separate; execute only works from APPROVED, and
   the conditional update makes it at-most-once."* Click Execute again to show
   the 409 conflict.

5. **Show a denial (40 s).** Submit `shell.run` with `rm -rf /`.
   *"Denied by policy at submission time: the request is terminal, no human can
   approve it."*

6. **Audit and metrics (60 s).** Admin → Audit → Verify chain.
   *"Each event hashes the previous hash and its own payload; editing a row in
   the database breaks verification."*

   ```bash
   sqlite3 data/agentgate.db "UPDATE audit_events SET detail_json='{\"x\":1}' WHERE seq=1"
   python -m agentgate.cli verify-audit --db data/agentgate.db   # exit 1
   ```

   (Re-seed to get a clean database afterwards.)

7. **Metrics and redaction (30 s).** Admin → Metrics. On the request detail as
   an approver, note that `api_key`/`password` arguments show `••••` while the
   requester sees their own values.

8. **Close (20 s).** *"Reads inside the sandbox are auto-allowed, writes and
   network calls need a human, shell is denied, unknown tools are denied by
   default. Everything is local and auditable."*

## Reset

```bash
rm -f data/agentgate.db data/agentgate.db-wal data/agentgate.db-shm
make seed
```
