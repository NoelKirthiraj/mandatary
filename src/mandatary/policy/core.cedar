// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Core policy, included in every policy pack. A pack may add rules; it cannot remove these.
// Every rule carries an @id, which is what decision events report in rules_fired.

// Membership: the mandate permits the tool and the agent's registered manifest contains it.

@id("CORE-ALLOW-MANDATED-TOOL")
permit (principal, action == Action::"invoke", resource)
when {
  context.mandate.permitted_tools.contains(context.invocation.tool) &&
  context.agent.tool_manifest.contains(context.invocation.tool)
};

@id("CORE-DENY-TOOL-NOT-IN-MANDATE")
forbid (principal, action == Action::"invoke", resource)
unless { context.mandate.permitted_tools.contains(context.invocation.tool) };

@id("CORE-DENY-TOOL-NOT-IN-MANIFEST")
forbid (principal, action == Action::"invoke", resource)
unless { context.agent.tool_manifest.contains(context.invocation.tool) };

// Cumulative limits: deny a call that would take a counter past the mandate's limit.

@id("CORE-DENY-CALL-LIMIT")
forbid (principal, action == Action::"invoke", resource)
when {
  context.mandate.limits has max_calls &&
  context.projected.calls > context.mandate.limits.max_calls
};

@id("CORE-DENY-SPEND-LIMIT")
forbid (principal, action == Action::"invoke", resource)
when {
  context.invocation.spends &&
  context.mandate.limits has max_spend_cad &&
  context.projected.spend_cad.greaterThan(context.mandate.limits.max_spend_cad)
};

@id("CORE-DENY-STATE-CHANGE-LIMIT")
forbid (principal, action == Action::"invoke", resource)
when {
  context.invocation.state_changing &&
  context.mandate.limits has max_state_changes &&
  context.projected.state_changes > context.mandate.limits.max_state_changes
};

@id("CORE-DENY-SPEND-AMOUNT-INVALID")
forbid (principal, action == Action::"invoke", resource)
when { context.invocation.spends && !context.invocation.amount_valid };

// Circuit breaker: a tool failing at a high rate receives no calls until it recovers (ASI08).

@id("CORE-DENY-CIRCUIT-OPEN")
forbid (principal, action == Action::"invoke", resource)
when { context.risk has circuit_open && context.risk.circuit_open };

// Argument rules from the mandate.

@id("CORE-DENY-ARGUMENT-RULE")
forbid (principal, action == Action::"invoke", resource)
unless { context.argument_rules.satisfied };

// Impact tiers: tier 3 and above needs human approval; an anomaly raises tier 2 to it.

@id("CORE-ESCALATE-TIER-3")
permit (principal, action == Action::"require_approval", resource)
when { context.effective_tier >= 3 };

@id("CORE-ESCALATE-ANOMALY")
permit (principal, action == Action::"require_approval", resource)
when { context.risk has anomaly && context.risk.anomaly && context.effective_tier == 2 };
