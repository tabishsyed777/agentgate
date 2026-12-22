# AgentGate Runbook

Operational procedures for running AgentGate. Single process, one SQLite
database, no external services required.

## 1. Prerequisites and setup

- Python 3.11+ (tested 3.12), no Node or database server required.
- `make setup` creates `.venv` and installs the package with dev extras (needs
  network the first time).
- Runtime after installation is offline.

## 2. Start and stop

```bash
make migrate-up          # apply migrations to data/agentgate.db
make seed                # first run only: synthetic users/policies/requests
make serve               # uvicorn on 127.0.0.1:8000
```

Production-ish invocation:

```bash
AGENTGATE_SECRET="$(openssl rand -hex 32)" \
AGENTGATE_COOKIE_SECURE=true \
AGENTGATE_DB_PATH=/var/lib/agentgate/agentgate.db \
  .venv/bin/python -m agentgate.cli serve --host 0.0.0.0 --port 8000
```

Stop with Ctrl-C / `SIGTERM`. SQLite WAL is crash-safe; no shutdown step needed.

## 3. Health checks

- `GET /healthz` → `{"status":"ok","version":"1.0.0","db":"ok"}` (503 with
  `db":"error"` when the database cannot be opened or queried).
- Docker/compose healthcheck uses the same endpoint.

## 4. Database operations

Paths come from `AGENTGATE_DB_PATH` (default `data/agentgate.db`).

```bash
# apply / roll back
python -m agentgate.cli migrate up   --db data/agentgate.db
python -m agentgate.cli migrate down --db data/agentgate.db --steps 1

# consistent online backup (never copy a live WAL database with cp)
sqlite3 data/agentgate.db ".backup '/backups/agentgate-$(date +%F).db'"

# restore
systemctl stop agentgate 2>/dev/null || true
cp /backups/agentgate-2026-01-01.db data/agentgate.db
rm -f data/agentgate.db-wal data/agentgate.db-shm
python -m agentgate.cli verify-audit --db data/agentgate.db
```

Rolling back a migration drops its tables (and their data). Back up first.

## 5. Expiry (SLA hygiene)

Requests are expired lazily when read or acted on. For metrics to stay accurate
without traffic, run:

```cron
*/5 * * * * cd /srv/agentgate && .venv/bin/python -m agentgate.cli expire --db /var/lib/agentgate/agentgate.db
```

## 6. Identity operations

- **Rotate the session secret** (`AGENTGATE_SECRET`): restart. All sessions and
  cookies become invalid; users must log in again. Audit events are unaffected.
- **Revoke a session**: user logs out, or delete/`revoked_at` the `sessions` row.
- **Rotate an API token**: there is no CLI yet; set `users.api_token_hash =
  sha256(new_token)` (or regenerate the user). This is a known gap.
- **Add a user**: no CLI yet; use `create_user` from `agentgate.auth` in a Python
  shell, or insert through the SQL schema. Known gap.

## 7. Logs

JSON lines on stderr (one object per HTTP request: request_id, method, path,
status, duration_ms, user_id). Never contains passwords, tokens, cookies or raw
secret arguments. Ship with your usual log collector; `X-Request-ID` is echoed
back and can correlate client and server lines.

## 8. Audit integrity

```bash
python -m agentgate.cli verify-audit --db data/agentgate.db   # exit 0 valid, 1 broken
```

Admin UI: **Audit → Verify chain**.

If verification fails:

1. **Do not delete or "repair" events.** Stop writes (stop the service).
2. Copy the database and the last known-good backup.
3. Treat it as a potential compromise: someone with database write access
   changed history. Review host access, rotate `AGENTGATE_SECRET`, API tokens and
   passwords.
4. Restore from a verified backup if you need a working system; keep the suspect
   copy for investigation.

The chain is tamper-**evident**, not tamper-**proof**: an attacker who rewrites
the whole chain from a point forward is not detected without an external anchor.

## 9. Common incidents

| Symptom | Likely cause | Action |
|---|---|---|
| 503 `database_unavailable` | wrong path, permissions, disk full, DB locked too long | check `AGENTGATE_DB_PATH`, `df -h`, file ownership; SQLite retries for 5 s |
| `database is locked` in logs | long writer (execute holds the write lock during executor call) | retry; keep executors fast; do not run multiple heavy executors |
| 429 on submissions | per-user rate limit | wait `Retry-After` seconds or raise `AGENTGATE_RATE_LIMIT_PER_MINUTE` |
| 401 on every page | secret changed / session expired / cookie not sent | log in again; check cookie domain and `AGENTGATE_COOKIE_SECURE` behind TLS |
| Audit verify broken | tampering or restore mismatch | follow section 8 |
| Seeded pending requests look EXPIRED | seed timestamps are fixed at 2026-01-01 for reproducibility | submit a fresh request; seeded history is historical |

## 10. Upgrade / downgrade

```bash
sqlite3 ... ".backup 'pre-upgrade.db'"
git pull
make setup
python -m agentgate.cli migrate up
pytest
restart service
```

Rollback: stop, restore the backup (or `migrate down`), restart the previous
version.

## 11. Deployment (containers)

`Dockerfile` and `compose.yaml` are provided:

```bash
docker compose up --build
```

This was **not executed in the build environment** (no usable container runtime);
CI performs the image build. Prefer the native path above if in doubt.
