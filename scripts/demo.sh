#!/usr/bin/env bash
# Copyright 2026 Noel Kirthiraj
# SPDX-License-Identifier: Apache-2.0
#
# End to end with curl: enrol -> mandate -> token -> calls -> verify.
# The calls show each outcome under the bank-ap-reconciler policy pack: a pack rule denying, an
# allow, a payment over 10,000 CAD suspended until an approver signs it, the mandate's spend limit
# denying, and a kill that revokes the task so the agent's next call fails.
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
PRINCIPAL_SUB="demo-controller@example.ca"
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

step "1. Register the two demo tools with their policy attributes (idempotent)"
for tool in "invoices.lookup invoices lookup 1 false null" "payments.initiate payments initiate 2 true amount_cad"; do
  read -r tool_id audience_path action tier changes spend <<<"$tool"
  post /v1/tools "$(jq -nc --arg t "$tool_id" --arg a "https://tools.mandatary.dev/${audience_path}" \
      --arg x "$action" --arg e "http://tools:8081/invoke/${tool_id}" --argjson tier "$tier" \
      --argjson changes "$changes" --arg spend "$spend" \
      '{tool_id:$t, audience:$a, action:$x, endpoint:$e, impact_tier:$tier, state_changing:$changes,
        spend_arg:(if $spend == "null" then null else $spend end)}')" "201 409" "${ADMIN[@]}" | jq -c .
done

step "2. Trust the principal's signing key"
PRINCIPAL_JWK="$(cli dev keygen --out "${KEYS}/principal-${RUN_ID}.jwk")"
post /v1/principals "$(jq -nc --arg s "$PRINCIPAL_SUB" --arg i "$PRINCIPAL_IDP" --argjson k "$PRINCIPAL_JWK" \
    '{sub:$s, idp:$i, jwk:$k, entitlement:{tools:["invoices.lookup","payments.initiate"], limits:{max_spend_cad:25000}}}')" \
    201 "${ADMIN[@]}" | jq -c .

step "3. Enrol the agent as a draft, and have model risk approve its configuration"
AGENT_JWK="$(cli dev keygen --out "${KEYS}/agent-${RUN_ID}.jwk")"
CONFIG='{"system_prompt_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000001",
  "model":{"provider":"mandatary-demo","id":"scripted"},
  "tool_manifest":["invoices.lookup","payments.initiate"],"routing_policy_version":"none"}'
CONFIG_DIGEST="$(echo "$CONFIG" | cli config-digest -)"
ENROLMENT="$(post /v1/agents "$(jq -nc --arg id "$AGENT_ID" --argjson c "$CONFIG" '{
    agent_id:$id, display_name:"Accounts payable reconciler (demo)", owner:"ap-team@example.ca",
    purpose:"Reconcile vendor invoices against the ledger", risk_tier:"E23:medium",
    lifecycle_state:"draft", config:$c, workload_identity:{type:"dev", id:$id},
    approval_policy_ref:"approval/default"}')" 201 "${ADMIN[@]}")"
echo "$ENROLMENT" | jq -c '{agent_id: .agent.agent_id, state: .agent.lifecycle_state, config_digest: .agent.config_digest}'
[[ "$(echo "$ENROLMENT" | jq -r .agent.config_digest)" == "$CONFIG_DIGEST" ]]
post "/v1/agents/${AGENT_ID}/approve" '{"approved_by":"model-risk@example.ca"}' 200 "${ADMIN[@]}" \
  | jq -c '{state: .lifecycle_state, approval, registry_corr_id: .corr_id}'

step "4. Provision the agent's workload credential, and have the deployment pipeline attest its configuration"
SVID="$(post /v1/dev/svid "$(jq -nc --arg id "$AGENT_ID" --argjson k "$AGENT_JWK" '{workload_id:$id, jwk:$k}')" \
    201 "${ADMIN[@]}" | jq -r .svid)"
echo "SVID issued for ${AGENT_ID}"
# The agent does not vouch for its own configuration: a registered attester (here, the demo
# standing in for a deployment pipeline) signs the digest of what it deployed.
ATTESTER_JWK="$(cli dev keygen --out "${KEYS}/attester-${RUN_ID}.jwk")"
post /v1/attesters "$(jq -nc --arg n "deploy-pipeline-${RUN_ID}" --argjson k "$ATTESTER_JWK" '{name:$n, jwk:$k}')" \
  201 "${ADMIN[@]}" | jq -c '{attester: .name}'
ATTESTATION="$(cli dev attest --key "${KEYS}/attester-${RUN_ID}.jwk" --agent-id "$AGENT_ID" --config-digest "$CONFIG_DIGEST")"

step "5. The principal signs a mandate: both tools, at most 15,000 CAD and 10 calls"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if date -u -v+1H +%Y >/dev/null 2>&1; then EXPIRES="$(date -u -v+1H +%Y-%m-%dT%H:%M:%SZ)"
else EXPIRES="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"; fi
MANDATE_ID="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen | tr 'A-Z' 'a-z')"
MANDATE="$(jq -nc --arg m "$MANDATE_ID" --arg a "$AGENT_ID" --arg s "$PRINCIPAL_SUB" --arg i "$PRINCIPAL_IDP" \
    --arg nb "$NOW" --arg ex "$EXPIRES" '{
    mandate_id:$m, principal:{sub:$s, idp:$i, auth_level:"phishing-resistant"}, agent_id:$a,
    parent_mandate_id:null, outcome:"Reconcile and pay vendor invoices",
    permitted_tools:["invoices.lookup","payments.initiate"], limits:{max_calls:10, max_spend_cad:15000},
    impact_tier:1,
    approval_policy_ref:"approval/default", not_before:$nb, expires:$ex}' \
  | cli mandate sign - --key "${KEYS}/principal-${RUN_ID}.jwk")"
echo "$MANDATE" | jq -c '{mandate_id, permitted_tools, expires, signature: {alg: .signature.alg, kid: .signature.kid}}'

step "6. The agent presents mandate, credential, attestation and DPoP proof; the gateway issues a task token"
TASK="$(post /v1/tasks "$(jq -nc --argjson m "$MANDATE" --arg d "$CONFIG_DIGEST" --arg w "$SVID" --arg a "$ATTESTATION" \
    '{mandate:$m, config_digest:$d, workload_credential:$w, config_attestation:$a}')" 201 \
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

show() { jq -c '{decision: .decision.result, rules: .decision.rules_fired}'; }

step "7. Pay before looking up the invoice: denied by the pack's look-before-you-pay rule"
invoke payments.initiate '{"invoice_id":"INV-1001","amount_cad":"1250.00"}' 403 | show

step "8. Look up the invoice: allowed; the tool receives an exchanged token, never the task token"
invoke invoices.lookup '{"invoice_id":"INV-1001"}' 200 | jq -c '{decision: .decision.result, rules: .decision.rules_fired, result: .result.data}'

step "9. Pay 1,250 CAD: allowed, and 1,250 of the 15,000 CAD limit is used"
invoke payments.initiate '{"invoice_id":"INV-1001","amount_cad":"1250.00"}' 200 | show

poll() {
  local id="$1"
  curl -fsS "${GATEWAY}/v1/invoke/${id}" -H "Authorization: DPoP ${TOKEN}" \
    -H "DPoP: $(cli dev dpop --key "${KEYS}/agent-${RUN_ID}.jwk" --method GET --url "${GATEWAY}/v1/invoke/${id}" --token "$TOKEN")"
}

step "10. Pay 12,000 CAD: suspended, because payments over 10,000 CAD need a human approver"
SUSPENDED="$(invoke payments.initiate '{"invoice_id":"INV-1002","amount_cad":"12000.00"}' 202)"
echo "$SUSPENDED" | jq -c '{status, rules: .decision.rules_fired, expires_at}'
APPROVAL_ID="$(echo "$SUSPENDED" | jq -r .approval_id)"
poll "$APPROVAL_ID" | jq -c '{agent_sees: .status}'

step "11. An approver signs the approval (the console does this in the browser; here, the CLI)"
APPROVER_JWK="$(cli dev keygen --out "${KEYS}/approver-${RUN_ID}.jwk")"
post /v1/approvers "$(jq -nc --argjson k "$APPROVER_JWK" '{sub:"approver@example.ca", display_name:"AP Approver", max_tier:3, jwk:$k}')" \
  "201 409" "${ADMIN[@]}" | jq -c '{approver: .sub, max_tier}'
cli approver decide "$APPROVAL_ID" approved --key "${KEYS}/approver-${RUN_ID}.jwk" --sub approver@example.ca \
  --gateway "${MANDATARY_VERIFY_URL:-http://gateway:8080}" --audience "$GATEWAY" | jq -c '{status, tool_status}'
poll "$APPROVAL_ID" | jq -c '{agent_sees: .status, result: .result.data}'

step "12. Pay 14,000 CAD: denied, it would take spend past the mandate's limit (deny outranks escalate)"
DENIED="$(invoke payments.initiate '{"invoice_id":"INV-1003","amount_cad":"14000.00"}' 403)"
echo "$DENIED" | show
POLICY_VERSION="$(echo "$DENIED" | jq -r .decision.policy_version)"

step "13. Every decision cites a stored policy version"
curl -fsS "${GATEWAY}/v1/policies/${POLICY_VERSION}" "${ADMIN[@]}" | jq -c '{version, name, files: (.files | keys)}'

step "14. The agent delegates the lookup to a subagent: an attenuated, gateway-signed mandate"
CHILD_ID="spiffe://dev.mandatary/agent/lookup-helper-${RUN_ID}"
CHILD_JWK="$(cli dev keygen --out "${KEYS}/child-${RUN_ID}.jwk")"
CHILD_CONFIG="$(echo "$CONFIG" | jq -c '.tool_manifest = ["invoices.lookup"]')"
CHILD_DIGEST="$(echo "$CHILD_CONFIG" | cli config-digest -)"
post /v1/agents "$(jq -nc --arg id "$CHILD_ID" --argjson c "$CHILD_CONFIG" '{
    agent_id:$id, display_name:"Invoice lookup helper (demo)", owner:"ap-team@example.ca",
    purpose:"Look up invoices for a parent task", risk_tier:"E23:low", lifecycle_state:"draft",
    config:$c, workload_identity:{type:"dev", id:$id}, approval_policy_ref:"approval/default"}')" 201 "${ADMIN[@]}" \
  | jq -c '{subagent: .agent.agent_id}'
post "/v1/agents/${CHILD_ID}/approve" '{"approved_by":"model-risk@example.ca"}' 200 "${ADMIN[@]}" \
  | jq -c '{subagent_state: .lifecycle_state}'
CHILD_SVID="$(post /v1/dev/svid "$(jq -nc --arg id "$CHILD_ID" --argjson k "$CHILD_JWK" '{workload_id:$id, jwk:$k}')" \
  201 "${ADMIN[@]}" | jq -r .svid)"
# The parent has 13,250 of 15,000 CAD and 3 of 10 calls used, so the child can be given at most
# 1,750 CAD and 7 calls. It gets the lookup only, 2 calls and no spend.
CHILD_MANDATE="$(post /v1/delegations "$(jq -nc --arg a "$CHILD_ID" --arg ex "$EXPIRES" '{mandate:{
    agent_id:$a, outcome:"Look up invoice INV-1004", permitted_tools:["invoices.lookup"],
    limits:{max_calls:2, max_spend_cad:0}, expires:$ex}}')" 201 \
  -H "Authorization: DPoP ${TOKEN}" \
  -H "DPoP: $(cli dev dpop --key "${KEYS}/agent-${RUN_ID}.jwk" --url "${GATEWAY}/v1/delegations" --token "$TOKEN")" \
  | jq -c .mandate)"
echo "$CHILD_MANDATE" | jq -c '{mandate_id, parent_mandate_id, permitted_tools, limits, signed_by: .signature.kid}'

step "15. The subagent starts its own task and looks up an invoice"
CHILD_ATTESTATION="$(cli dev attest --key "${KEYS}/attester-${RUN_ID}.jwk" --agent-id "$CHILD_ID" --config-digest "$CHILD_DIGEST")"
CHILD_TASK="$(post /v1/tasks "$(jq -nc --argjson m "$CHILD_MANDATE" --arg d "$CHILD_DIGEST" --arg w "$CHILD_SVID" \
    --arg a "$CHILD_ATTESTATION" '{mandate:$m, config_digest:$d, workload_credential:$w, config_attestation:$a}')" 201 \
  -H "DPoP: $(cli dev dpop --key "${KEYS}/child-${RUN_ID}.jwk" --url "${GATEWAY}/v1/tasks")")"
CHILD_TOKEN="$(echo "$CHILD_TASK" | jq -r .task_token)"
CHILD_CORR="$(echo "$CHILD_TASK" | jq -r .corr_id)"
child_invoke() {
  local tool="$1" args="$2" expect="$3"
  post /v1/invoke "$(jq -nc --arg t "$tool" --argjson a "$args" '{tool:$t, args:$a}')" "$expect" \
    -H "Authorization: DPoP ${CHILD_TOKEN}" \
    -H "DPoP: $(cli dev dpop --key "${KEYS}/child-${RUN_ID}.jwk" --url "${GATEWAY}/v1/invoke" --token "$CHILD_TOKEN")"
}
child_invoke invoices.lookup '{"invoice_id":"INV-1004"}' 200 | jq -c '{decision: .decision.result, result: .result.data.invoice_id}'

step "16. The approver kills the parent task, without the agent's cooperation"
cli approver kill "$CORR_ID" --reason "Demo: stop the task" --key "${KEYS}/approver-${RUN_ID}.jwk" \
  --sub approver@example.ca --gateway "${MANDATARY_VERIFY_URL:-http://gateway:8080}" --audience "$GATEWAY" | jq -c .

step "17. The agent's next call fails, and so does the subagent's: revocation reaches every descendant"
invoke invoices.lookup '{"invoice_id":"INV-1005"}' 401 | jq -c '{agent: .error}'
child_invoke invoices.lookup '{"invoice_id":"INV-1005"}' 401 | jq -c '{subagent: .error}'

step "18. Verify both evidence chains independently of the gateway, signatures included"
cli verify "$CORR_ID" --gateway "${MANDATARY_VERIFY_URL:-http://gateway:8080}" --admin-token "$ADMIN_TOKEN" -v
cli verify "$CHILD_CORR" --gateway "${MANDATARY_VERIFY_URL:-http://gateway:8080}" --admin-token "$ADMIN_TOKEN" -v

step "19. Export the task and verify it offline: events, seal and the keys trusted at export"
curl -fsS "${GATEWAY}/v1/evidence/${CORR_ID}/export" "${ADMIN[@]}" | cli verify --bundle -

step "20. Export the registry: the E-23 model inventory and the agent's CycloneDX AI bill of materials"
curl -fsS "${GATEWAY}/v1/exports/e23-inventory" "${ADMIN[@]}" \
  | jq -c --arg id "$AGENT_ID" '.models[] | select(.model_id == $id) | {model_id, owner, risk_rating, lifecycle_state,
      decisions: .monitoring.decisions, approvals: .monitoring.approvals, kills: .monitoring.kills}'
curl -fsS "${GATEWAY}/v1/exports/aibom/$(jq -rn --arg id "$AGENT_ID" '$id|@uri')" "${ADMIN[@]}" \
  | jq -c '{bomFormat, specVersion, components: [.components[] | {type, name}], services: [.services[].name]}'

printf '\n\033[1mDemo complete.\033[0m corr_id=%s\n' "$CORR_ID"
