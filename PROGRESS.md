# AgentGate — Progress

Resume point for an interrupted run. Updated at the end of every phase.

| Phase | Status | Notes |
|---|---|---|
| 0 Plan | DONE | SPEC.md (25 requirements + NFRs), DECISIONS.md |
| 1 Design | DONE | docs/ARCHITECTURE.md, DATA_MODEL.md, API.md, STATE_MACHINES.md, THREAT_MODEL.md |
| 2 Foundation | IN PROGRESS | layout, config, migrations, auth primitives, JSON logging, CI files; local ruff/mypy/32 tests green. Full CI coverage gate deferred until the product exists (phase 5). |
| 3 Core BUILD | DONE | domain (policy engine, risk, state machine, audit chain, executor), store, service, JSON API, CLI, seed; 253 tests pass, coverage 96% |
| 4 USE | DONE | server-rendered UI (login, requests, detail, policies, audit, metrics, error pages), loading/empty/error/denied states, static CSS/JS; 29 UI tests |
| 5 Verification | DONE | 285 tests, 3 consecutive green runs (exit 0), coverage 96%, OpenAPI exported with drift test |
| 6 PROVE | DONE | scripts/evaluate.py --seed 42 + EVIDENCE.md: 600 synthetic calls, 0 dangerous auto-allowed (95% CI upper 1.01%), auto-allow precision 1.0, policy p95 < 0.01 ms, e2e submit p95 < 9 ms |
| 7 Handover | DONE | README, runbook, 5-minute demo, known issues, TEST_MATRIX (+ self-checking matrix test) |

## Next
All phases complete. Final report: 291 tests pass, coverage 96.28%, ruff/mypy clean, demo and prove verified.
