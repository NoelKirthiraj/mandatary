#!/usr/bin/env bash
# Copyright 2026 Noel Kirthiraj
# SPDX-License-Identifier: Apache-2.0
#
# Milestone 1 walking skeleton, end to end, with curl:
#   enrol -> mandate -> token -> call (allowed and denied) -> verify
#
# Prerequisites: `docker compose up -d --wait`, plus curl and jq on the host. Crypto steps
# (key generation, mandate signing, DPoP proofs) run in the compose `cli` container so nothing
# else needs installing. Set MANDATARY_CLI to use a local install instead, e.g.
#   MANDATARY_CLI="uv run mandatary" scripts/demo.sh
set -euo pipefail

cd "$(dirname "$0")/.."

GATEWAY="${MANDATARY_ISSUER:-http://localhost:8080}"
CLI="${MANDATARY_CLI:-docker compose --progress quiet run --rm -T cli}"
KEYS="${MANDATARY_DEMO_KEY_DIR:-/demo}"
RUN_ID="$(date +%s)-$RANDOM"
AGENT_ID="spiffe://dev.mandatary/agent/ap-reconciler-${RUN_ID}"
PRINCIPAL_SUB="controller@example.ca"
PRINCIPAL_IDP="https://idp.example.ca"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
cli() { $CLI "$@"; }

# POST JSON and print the body; fail unless the status is one of the expected ones.
post() {
  local path="$1" body="$2" expect="$3"; shift 3
  local out status
  out="$(mktemp)"
  status="$(curl -sS -o "$out" -w '%{http_code}' -X POST "${GATEWAY}${path}" \
    -H 'Content-Type: application/json' "$@" --data "$body")"
  if [[ " ${expect} " != *" ${status} "* ]]; then
    echo "unexpected HTTP ${status} from POST ${path} (wanted ${expect}):" >&2
    cat "$out" >&2; echo >&2; rm -f "$out"; exit 1
  fi
  cat "$out"; rm -f "$out"
}

step "Gateway health"
curl -fsS "${GATEWAY}/healthz" | jq .

ADMIN_TOKEN="${MANDATARY_ADMIN_TOKEN:-$(docker compose exec -T gateway cat /var/lib/mandatary/admin-token)}"
ADMIN=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

step "1. Register the two demo tools (idempotent)"
for tool in "invoices.lookup invoices lookup" "payments.initiate payments initiate"; do
  read -r tool_id audience_path action <<<"$tool"
  post /v1/tools "$(jq -nc --arg t "$tool_id" --arg a "https://tools.mandatary.dev/${audience_path}" \
      --arg x "$action" --arg e "http://tools:8081/invoke/${tool_id}" \
      '{tool_id:$t, audience:$a, action:$x, endpoint:$e}')" "201 409" "${ADMIN[@]}" | jq -c .
done

step "2. Trust the principal's signing key"
PRINCIPAL_JWK="$(cli dev keygen --out "${KEYS}/principal-${RUN_ID}.jwk")"
post /v1/principals "$(jq -nc --arg s "$PRINCIPAL_SUB" --arg i "$PRINCIPAL_IDP" --argjson k "$PRINCIPAL_JWK" \
    '{sub:$s, idp:$i, jwk:$k}')" 201 "${ADMIN[@]}" | jq -c .

step "3. Enrol the agent with its approved configuration"
AGENT_JWK="$(cli dev keygen --out "${KEYS}/agent-${RUN_ID}.jwk")"
CONFIG='{"system_prompt_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000001",
  "model":{"provider":"mandatary-demo","id":"scripted"},
  "tool_manifest":["invoices.lookup","payments.initiate"],"routing_policy_version":"none"}'
CONFIG_DIGEST="$(echo "$CONFIG" | cli config-digest -)"
ENROLMENT="$(post /v1/agents "$(jq -nc --arg id "$AGENT_ID" --argjson c "$CONFIG" '{
    agent_id:$id, display_name:"Accounts payable reconciler (demo)", owner:"ap-team@example.ca",
    purpose:"Reconcile vendor invoices against the ledger", risk_tier:"E23:medium",
    lifecycle_state:"approved", config:$c, workload_identity:{type:"dev", id:$id},
    approval_policy_ref:"approval/default"}')" 201 "${ADMIN[@]}")"
echo "$ENROLMENT" | jq -c '{agent_id: .agent.agent_id, config_digest: .agent.config_digest, enrol_corr_id: .corr_id}'
[[ "$(echo "$ENROLMENT" | jq -r .agent.config_digest)" == "$CONFIG_DIGEST" ]]

step "4. Provision the agent's workload credential (dev adapter: an SVID bound to its key)"
SVID="$(post /v1/dev/svid "$(jq -nc --arg id "$AGENT_ID" --argjson k "$AGENT_JWK" '{workload_id:$id, jwk:$k}')" \
    201 "${ADMIN[@]}" | jq -r .svid)"
echo "SVID issued for ${AGENT_ID}"

step "5. The principal signs a mandate permitting invoices.lookup only"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if date -u -v+1H +%Y >/dev/null 2>&1; then EXPIRES="$(date -u -v+1H +%Y-%m-%dT%H:%M:%SZ)"
else EXPIRES="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"; fi
MANDATE_ID="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen | tr 'A-Z' 'a-z')"
MANDATE="$(jq -nc --arg m "$MANDATE_ID" --arg a "$AGENT_ID" --arg s "$PRINCIPAL_SUB" --arg i "$PRINCIPAL_IDP" \
    --arg nb "$NOW" --arg ex "$EXPIRES" '{
    mandate_id:$m, principal:{sub:$s, idp:$i, auth_level:"phishing-resistant"}, agent_id:$a,
    parent_mandate_id:null, outcome:"Look up invoice INV-1001 and report its status",
    permitted_tools:["invoices.lookup"], limits:{max_calls:10}, impact_tier:1,
    approval_policy_ref:"approval/default", not_before:$nb, expires:$ex}' \
  | cli mandate sign - --key "${KEYS}/principal-${RUN_ID}.jwk")"
echo "$MANDATE" | jq -c '{mandate_id, permitted_tools, expires, signature: {alg: .signature.alg, kid: .signature.kid}}'

step "6. The agent presents mandate, credential and DPoP proof; the gateway issues a task token"
TASK="$(post /v1/tasks "$(jq -nc --argjson m "$MANDATE" --arg d "$CONFIG_DIGEST" --arg w "$SVID" \
    '{mandate:$m, config_digest:$d, workload_credential:$w}')" 201 \
  -H "DPoP: $(cli dev dpop --key "${KEYS}/agent-${RUN_ID}.jwk" --url "${GATEWAY}/v1/tasks")")"
TOKEN="$(echo "$TASK" | jq -r .task_token)"
CORR_ID="$(echo "$TASK" | jq -r .corr_id)"
echo "$TASK" | jq -c '{corr_id, token_type, expires_in}'

invoke() {
  local tool="$1" args="$2" expect="$3"
  post /v1/invoke "$(jq -nc --arg t "$tool" --argjson a "$args" '{tool:$t, args:$a}')" "$expect" \
    -H "Authorization: DPoP ${TOKEN}" \
    -H "DPoP: $(cli dev dpop --key "${KEYS}/agent-${RUN_ID}.jwk" --url "${GATEWAY}/v1/invoke" --token "$TOKEN")"
}

step "7. Call a tool the mandate permits: allowed, and the tool receives an exchanged token"
invoke invoices.lookup '{"invoice_id":"INV-1001"}' 200 | jq -c '{decision: .decision.result, rules: .decision.rules_fired, result: .result.data}'

step "8. Call a tool the mandate does not permit: denied by policy, the tool is never contacted"
invoke payments.initiate '{"invoice_id":"INV-1001","amount_cad":"1250.00"}' 403 | jq -c '{decision: .decision.result, rules: .decision.rules_fired, policy_version: .decision.policy_version}'

step "9. Verify the task's evidence chain independently of the gateway"
cli verify "$CORR_ID" --gateway "${MANDATARY_VERIFY_URL:-http://gateway:8080}" --admin-token "$ADMIN_TOKEN" -v

printf '\n\033[1mDemo complete.\033[0m corr_id=%s\n' "$CORR_ID"
