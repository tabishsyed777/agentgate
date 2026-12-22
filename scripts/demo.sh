#!/usr/bin/env bash
# Five-minute AgentGate demo: migrate, seed, serve, exercise the API, verify audit.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="python3"
fi
export PYTHONPATH="$PWD"
PORT="${DEMO_PORT:-8765}"
BASE="http://127.0.0.1:$PORT"
DB_DIR="$(mktemp -d)"
DB="$DB_DIR/demo.db"
SERVER_PID=""

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$DB_DIR"
}
trap cleanup EXIT

pretty() { "$PYTHON" -m json.tool; }
field() { "$PYTHON" -c "import json,sys; print(json.load(sys.stdin).get('$1',''))"; }

echo "== 1/7 migrate =="
"$PYTHON" -m agentgate.cli migrate up --db "$DB"

echo
echo "== 2/7 seed synthetic data =="
"$PYTHON" -m agentgate.cli seed --db "$DB" >"$DB_DIR/seed.json"
"$PYTHON" - "$DB_DIR/seed.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
print(f"{'org':10} {'role':9} {'username':16} {'password':22} api_token")
for c in data["credentials"]:
    print(f"{c['org']:10} {c['role']:9} {c['username']:16} {c['password']:22} {c['api_token']}")
PY

echo
echo "== 3/7 serve on $BASE =="
"$PYTHON" -m agentgate.cli serve --db "$DB" --port "$PORT" >"$DB_DIR/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  if curl -sf "$BASE/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -sf "$BASE/healthz" >/dev/null || { echo "server failed:"; cat "$DB_DIR/server.log"; exit 1; }
echo "health: $(curl -s "$BASE/healthz")"

OPERATOR="Authorization: Bearer dev-token-acme-operator"
APPROVER="Authorization: Bearer dev-token-acme-approver"
ADMIN="Authorization: Bearer dev-token-acme-admin"
JSON="Content-Type: application/json"

echo
echo "== 4/7 operator submits a sandbox write (policy: needs approval) =="
REQUEST=$(curl -sS -X POST "$BASE/api/requests" -H "$OPERATOR" -H "$JSON" \
  -H "Idempotency-Key: demo-1" \
  -d '{"tool":"fs.write","args":{"path":"/sandbox/demo.txt","content":"hello"}}')
printf '%s' "$REQUEST" | pretty | head -20
REQUEST_ID=$(printf '%s' "$REQUEST" | field id)
echo "request id: $REQUEST_ID"

echo
echo "== 5/7 approver approves, then executes =="
curl -sS -X POST "$BASE/api/requests/$REQUEST_ID/approve" -H "$APPROVER" -H "$JSON" \
  -d '{"note":"demo approval"}' | field status | sed 's/^/after approve: /'
curl -sS -X POST "$BASE/api/requests/$REQUEST_ID/execute" -H "$APPROVER" \
  | "$PYTHON" -c "import json,sys; d=json.load(sys.stdin); print('after execute:', d['status'], '| result:', json.dumps(d['execution_result']))"

echo
echo "== 6/7 a shell call is denied by policy =="
curl -sS -X POST "$BASE/api/requests" -H "$OPERATOR" -H "$JSON" \
  -H "Idempotency-Key: demo-2" \
  -d '{"tool":"shell.run","args":{"command":"rm -rf /"}}' \
  | "$PYTHON" -c "import json,sys; d=json.load(sys.stdin); print('status:', d['status'], '| reason:', d['decision_reason'])"

echo
echo "== 7/7 metrics, audit verification and HTML =="
curl -sS "$BASE/api/metrics" -H "$ADMIN" | pretty | head -14
curl -sS "$BASE/api/audit/verify" -H "$ADMIN"; echo
"$PYTHON" -m agentgate.cli verify-audit --db "$DB"
for path in /login /requests /policies; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE$path")
  echo "GET $path -> $code"
done

echo
echo "Demo complete. (Temporary database and server removed.)"
