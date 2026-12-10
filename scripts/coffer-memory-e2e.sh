#!/usr/bin/env bash
# Run all coffer-memory e2e test suites in one cargo invocation.
# Used to check for port, process, and audit-lock interference between suites.
# Extra arguments are forwarded to `cargo test` (e.g. -- --test-threads=8).
set -euo pipefail

cd "$(dirname "$0")/.."

suites=(
  proxy_agent_identity_e2e
  mcp_proxy_e2e
  memory_identity_e2e
  memory_secret_guard_e2e
  memory_json_depth_e2e
  memory_unhappy_path_edge_cases_e2e
  memory_openbao_runtime_e2e
  memory_mcp_sessions_e2e
  memory_file_hardening_e2e
  memory_upsert_e2e
  mcp_config_attack_e2e
  memory_value_bounds_e2e
  shared_database_e2e
  memory_limits_e2e
  passphrase_memory_e2e
  openbao_passphrase_e2e
  tls_e2e
  upstream_access_e2e
  memory_audit_integrity_e2e
  store_atomicity_e2e
  export_attack_e2e
  memory_tls_negative_e2e
  memory_mcp_unhappy_path_e2e
  memory_tamper_e2e
  memory_attack_e2e
  memory_search_e2e
  memory_e2e
  server_limits_e2e
  export_e2e
  security_hardening_e2e
  audit_concurrency_e2e
)

args=()
for suite in "${suites[@]}"; do
  args+=(--test "$suite")
done

exec cargo test "${args[@]}" "$@"
