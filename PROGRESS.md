# AgentGate — Progress

Resume point for an interrupted run. Updated at the end of every phase.

| Phase | Status | Notes |
|---|---|---|
| 0 Plan | DONE | SPEC.md (25 requirements + NFRs), DECISIONS.md |
| 1 Design | DONE | docs/ARCHITECTURE.md, DATA_MODEL.md, API.md, STATE_MACHINES.md, THREAT_MODEL.md |
| 2 Foundation | IN PROGRESS | layout, config, migrations, auth primitives, JSON logging, CI files; local ruff/mypy/32 tests green. Full CI coverage gate deferred until the product exists (phase 5). |
| 3 Core BUILD | DONE | domain (policy engine, risk, state machine, audit chain, executor), store, service, JSON API, CLI, seed; 253 tests pass, coverage 96% |
| 4 USE | IN PROGRESS | web UI + journeys |
| 5 Verification | TODO | full suite, 3 green runs |
| 6 PROVE | TODO | experiments + EVIDENCE.md |
| 7 Handover | TODO | README, runbook, demo, known issues, matrix |

## Next
Phase 4: complete web UI (templates, static assets, form routes) with loading/empty/error/permission-denied states.
