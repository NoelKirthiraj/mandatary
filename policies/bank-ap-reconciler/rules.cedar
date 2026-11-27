// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Example policy pack: an accounts payable reconciler at a bank. It adds three controls to
// the core policy. The thresholds are illustrative, not advice.

// Look before you pay: no payment until an invoice lookup has been allowed in this task.
@id("AP-DENY-PAYMENT-BEFORE-LOOKUP")
forbid (principal, action == Action::"invoke", resource)
when {
  context.invocation.tool == "payments.initiate" &&
  !context.counters.tools_used.contains("invoices.lookup")
};

// Payments over 10,000 CAD need a human approver.
@id("AP-ESCALATE-PAYMENT-OVER-10K")
permit (principal, action == Action::"require_approval", resource)
when {
  context.invocation.tool == "payments.initiate" &&
  context.invocation.amount_valid &&
  context.invocation.amount_cad.greaterThan(decimal("10000.00"))
};

// An agent rated high risk under E-23 needs approval for every state change.
@id("AP-ESCALATE-HIGH-RISK-STATE-CHANGE")
permit (principal, action == Action::"require_approval", resource)
when { context.invocation.state_changing && context.agent.risk_tier like "*E23:high*" };
