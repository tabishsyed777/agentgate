# AgentGate Test Matrix

Every requirement, endpoint, screen, control, state transition and threat-model
case maps to at least one automated test. `tests/test_matrix.py` enforces that
every data row has evidence and that each referenced test exists. Test references
are `file.py::test_name` under `tests/`; `command:` marks a gate that is a command
rather than a single test.

Legend: `command:` = pipeline gate, otherwise a pytest node.

## 1. Functional requirements

| ID | Requirement | Evidence |
|---|---|---|
| R1 | Ordered first-match policy evaluation | test_policies.py::test_first_match_wins_by_priority_then_id<br>test_policies.py::test_equal_priority_breaks_ties_by_id<br>test_properties.py::test_evaluation_is_order_independent |
| R2 | Default deny | test_policies.py::test_default_deny_when_nothing_matches<br>test_policies.py::test_empty_policy_list_denies<br>test_service.py::test_submit_default_deny |
| R3 | Declarative tool/arg matching, no code evaluation | test_policies.py::test_tool_glob<br>test_policies.py::test_arg_ops<br>test_policies.py::test_all_rules_must_match<br>test_policies.py::test_resolve_field_nested |
| R4 | Invalid policies rejected and never match | test_policies.py::test_invalid_rules_rejected<br>test_policies.py::test_invalid_tool_patterns<br>test_service.py::test_policy_validation<br>test_api.py::test_policies_api_permissions |
| R5 | Authenticated, idempotent submission | test_service.py::test_idempotent_replay<br>test_service.py::test_idempotent_replay_with_different_args_returns_original<br>test_api.py::test_submit_and_replay<br>test_concurrency.py::test_duplicate_submissions_create_one_request |
| R6 | Request scoping / tenancy | test_service.py::test_get_scope<br>test_service.py::test_list_scope<br>test_api.py::test_idor_protection<br>test_api.py::test_list_scoping |
| R7 | Strict request state machine | test_state_machine.py::test_full_transition_matrix<br>test_state_machine.py::test_resolve_illegal_raises_conflict<br>test_service.py::test_illegal_transitions<br>test_concurrency.py::test_simultaneous_approvals_only_one_wins |
| R8 | Approve/deny authorization, note, actor, time | test_service.py::test_approve_permissions_and_effect<br>test_service.py::test_deny_requires_note<br>test_service.py::test_approve_note_too_long<br>test_api.py::test_full_approval_and_execution_flow |
| R9 | At-most-once execution | test_service.py::test_execute_flow<br>test_concurrency.py::test_simultaneous_execution_runs_once<br>test_api.py::test_full_approval_and_execution_flow |
| R10 | Expiry closes the gate | test_service.py::test_lazy_expiry<br>test_service.py::test_expire_command<br>test_service.py::test_expiry_of_approved_request<br>test_store_metrics.py::test_expire_due_and_audit_listing |
| R11 | Append-only hash-chained audit | test_audit_executor.py::test_chain_links_and_verifies<br>test_audit_executor.py::test_tampered_detail_is_detected<br>test_audit_executor.py::test_deleted_middle_event_is_detected<br>test_service.py::test_audit_verify_and_tamper<br>test_ui.py::test_audit_verify_button |
| R12 | Server-side RBAC everywhere | test_api.py::test_unauthenticated_requests_are_401<br>test_api.py::test_policies_api_permissions<br>test_ui.py::test_permission_denied_pages<br>test_service.py::test_policy_list_permissions |
| R13 | Password, token and session hardening | test_auth.py::test_password_roundtrip<br>test_auth.py::test_session_lifecycle<br>test_auth.py::test_session_revocation<br>test_api.py::test_login_sets_hardened_cookie<br>test_security.py::test_forged_cookie_is_rejected |
| R14 | CSRF on cookie-authenticated writes | test_api.py::test_csrf_required_for_cookie_posts<br>test_api.py::test_bearer_posts_do_not_need_csrf<br>test_ui.py::test_logout_requires_csrf_and_revokes<br>test_ui.py::test_approve_deny_execute_journey |
| R15 | Input validation | test_api.py::test_submit_validation<br>test_api.py::test_list_query_validation<br>test_service.py::test_args_size_limit<br>test_service.py::test_args_depth_limit<br>test_service.py::test_ttl_validation |
| R16 | Redaction of secrets | test_service.py::test_redaction_by_viewer<br>test_service.py::test_audit_detail_has_no_secret<br>test_logging.py::test_redact_args_nested<br>test_security.py::test_secrets_never_reach_logs |
| R17 | Structured request logging without secrets | test_logging.py::test_json_formatter_merges_event_and_redacts<br>test_logging.py::test_log_request_record<br>test_security.py::test_secrets_never_reach_logs |
| R18 | Metrics formula | test_store_metrics.py::test_metrics_empty<br>test_store_metrics.py::test_metrics_values<br>test_ui.py::test_metrics_page<br>test_contract.py::test_response_schemas_validate |
| R19 | Deterministic documented risk score | test_risk.py::test_capability<br>test_risk.py::test_path_outside_sandbox_adds_fifteen<br>test_risk.py::test_score_is_capped<br>test_risk.py::test_score_monotone_when_adding_an_argument |
| R20 | Complete accessible web UI with all states | test_ui.py::test_login_page<br>test_ui.py::test_requests_empty_and_populated<br>test_ui.py::test_detail_views_by_role<br>test_ui.py::test_admin_pages_render<br>test_ui.py::test_xss_is_escaped<br>test_ui.py::test_loading_and_error_state_markup |
| R21 | CLI commands | test_seed_cli.py::test_cli_migrate_roundtrip<br>test_seed_cli.py::test_cli_seed_and_verify<br>test_seed_cli.py::test_cli_verify_detects_tampering<br>test_seed_cli.py::test_cli_help<br>test_migrate.py::test_down_then_up_again |
| R22 | Deterministic seed data | test_seed_cli.py::test_seed_is_deterministic<br>test_seed_cli.py::test_seed_content<br>test_seed_cli.py::test_seed_refuses_non_empty_database |
| R23 | Offline by default; adapters env-gated | test_failure_injection.py::test_default_runtime_is_offline<br>test_audit_executor.py::test_build_executor<br>test_audit_executor.py::test_http_executor_rejects_unknown_host |
| R24 | Health endpoint | test_api.py::test_health<br>test_api.py::test_database_unavailable |
| R25 | Submission rate limit with Retry-After | test_service.py::test_rate_limit<br>test_security.py::test_api_rate_limit_headers |

## 2. Non-functional requirements

| ID | Requirement | Evidence |
|---|---|---|
| NFR1 | ≥90 % line / ≥85 % branch coverage gate | command: make cov (measured 96.28 % total, branch on) |
| NFR2 | Deterministic tests | test_properties.py::test_evaluation_is_deterministic<br>test_properties.py::test_audit_chain_always_verifies_after_appends<br>command: three consecutive `pytest` runs of the final suite (291 passed each, exit 0) |
| NFR3 | One-command demo and proof | command: make demo<br>command: make prove |
| NFR4 | Offline default runtime | test_failure_injection.py::test_default_runtime_is_offline |

## 3. API endpoints

| Endpoint | Evidence |
|---|---|
| POST /api/session/login | test_api.py::test_login_me_logout<br>test_api.py::test_login_sets_hardened_cookie |
| DELETE /api/session | test_api.py::test_login_me_logout<br>test_ui.py::test_logout_requires_csrf_and_revokes |
| GET /api/me | test_api.py::test_bearer_auth<br>test_api.py::test_invalid_bearer |
| POST /api/requests | test_api.py::test_submit_and_replay<br>test_api.py::test_submit_validation<br>test_api.py::test_submit_wrong_role |
| GET /api/requests | test_api.py::test_list_scoping<br>test_api.py::test_list_query_validation |
| GET /api/requests/{request_id} | test_api.py::test_idor_protection |
| GET /api/requests/{request_id}/audit | test_api.py::test_request_audit_endpoint |
| POST /api/requests/{request_id}/approve | test_api.py::test_full_approval_and_execution_flow |
| POST /api/requests/{request_id}/deny | test_api.py::test_deny_validation_and_effect |
| POST /api/requests/{request_id}/cancel | test_api.py::test_cancel_flow |
| POST /api/requests/{request_id}/execute | test_api.py::test_full_approval_and_execution_flow |
| GET /api/policies | test_api.py::test_policies_api_permissions |
| POST /api/policies | test_api.py::test_policies_api_permissions |
| PATCH /api/policies/{policy_id} | test_api.py::test_policies_api_permissions<br>test_security.py::test_cross_org_policy_id_tampering |
| GET /api/audit | test_api.py::test_audit_metrics_users_api |
| GET /api/audit/verify | test_api.py::test_audit_metrics_users_api |
| GET /api/metrics | test_api.py::test_audit_metrics_users_api |
| GET /api/users | test_api.py::test_audit_metrics_users_api |
| GET /healthz | test_api.py::test_health<br>test_api.py::test_database_unavailable |

## 4. Web screens

| Screen | Evidence |
|---|---|
| GET /login | test_ui.py::test_login_page |
| GET /requests (list, filter, pager, empty, error) | test_ui.py::test_requests_empty_and_populated<br>test_ui.py::test_requests_filter_and_errors<br>test_ui.py::test_requests_pagination |
| GET /requests/{id} (detail, actions, audit) | test_ui.py::test_detail_views_by_role<br>test_ui.py::test_detail_404s |
| GET /policies (list + create, empty) | test_ui.py::test_admin_pages_render<br>test_ui.py::test_policies_create_form<br>test_ui.py::test_policies_empty_state |
| GET /audit (list + verify) | test_ui.py::test_audit_verify_button |
| GET /metrics | test_ui.py::test_metrics_page |
| 403 permission-denied page | test_ui.py::test_permission_denied_pages |
| 404 page | test_ui.py::test_404_page |

## 5. UI controls

| Control | Evidence |
|---|---|
| Login form | test_ui.py::test_login_form_journey |
| Logout button | test_ui.py::test_logout_requires_csrf_and_revokes |
| Status filter | test_ui.py::test_requests_filter_and_errors |
| Refresh button (loading/error via JS) | test_ui.py::test_loading_and_error_state_markup<br>test_ui.py::test_static_assets |
| Pagination links | test_ui.py::test_requests_pagination |
| Approve form + note | test_ui.py::test_approve_deny_execute_journey |
| Deny form + required note | test_ui.py::test_deny_requires_note_in_form_journey |
| Execute button | test_ui.py::test_approve_deny_execute_journey<br>test_ui.py::test_execute_failure_redirects_with_flash |
| Cancel button | test_ui.py::test_cancel_from_ui |
| Policy create form | test_ui.py::test_policies_create_form<br>test_ui.py::test_non_admin_cannot_post_policy |
| Audit verify button | test_ui.py::test_audit_verify_button |

## 6. Request state transitions

| From | Action | To | Evidence |
|---|---|---|---|
| PENDING | approve | APPROVED | test_service.py::test_approve_permissions_and_effect |
| PENDING | deny | DENIED | test_service.py::test_deny_requires_note |
| PENDING | cancel | CANCELLED | test_service.py::test_cancel_permissions |
| PENDING | expire | EXPIRED | test_service.py::test_lazy_expiry |
| APPROVED | execute (ok) | EXECUTED | test_service.py::test_execute_flow |
| APPROVED | execute (error) | EXECUTION_FAILED | test_service.py::test_execute_failure_is_recorded_and_raised |
| APPROVED | expire | EXPIRED | test_service.py::test_expiry_of_approved_request |
| terminal | any | rejected | test_state_machine.py::test_full_transition_matrix<br>test_state_machine.py::test_terminal_states_have_no_exit<br>test_service.py::test_illegal_transitions |

## 7. Threat-model cases

| Case | Threat | Evidence |
|---|---|---|
| A1 | IDOR on requests | test_api.py::test_idor_protection |
| A2 | Role bypass | test_api.py::test_unauthenticated_requests_are_401<br>test_ui.py::test_permission_denied_pages |
| A3 | Cross-org access | test_service.py::test_get_scope<br>test_security.py::test_cross_org_policy_id_tampering |
| A4 | CSRF | test_api.py::test_csrf_required_for_cookie_posts |
| A5 | XSS | test_ui.py::test_xss_is_escaped<br>test_security.py::test_xss_payload_is_stored_as_data |
| A6 | SQL injection | test_security.py::test_sql_injection_attempts_are_data<br>test_security.py::test_status_filter_rejects_injection |
| A7 | ReDoS via policy regex | test_policies.py::test_regex_input_is_truncated<br>test_policies.py::test_invalid_rules_rejected |
| A8 | Secret leakage | test_security.py::test_secrets_never_reach_logs<br>test_service.py::test_audit_detail_has_no_secret |
| A9 | Audit tampering | test_audit_executor.py::test_tampered_detail_is_detected<br>test_audit_executor.py::test_tampered_hash_is_detected<br>test_seed_cli.py::test_cli_verify_detects_tampering |
| A10 | Replay | test_service.py::test_idempotent_replay<br>test_concurrency.py::test_duplicate_submissions_create_one_request |
| A11 | Double execution | test_concurrency.py::test_simultaneous_execution_runs_once<br>test_failure_injection.py::test_crash_mid_execution_rolls_back |
| A12 | Session theft / fixation | test_security.py::test_forged_cookie_is_rejected<br>test_security.py::test_revoked_session_is_rejected<br>test_auth.py::test_session_signing |
| A13 | User-enumeration timing | test_service.py::test_login_unknown_user_same_error |
| A14 | Policy data as code | test_policies.py::test_policy_values_are_literal_not_code |
| A15 | Executor adapter abuse | test_audit_executor.py::test_build_executor<br>test_audit_executor.py::test_http_executor_requires_allowlist |
