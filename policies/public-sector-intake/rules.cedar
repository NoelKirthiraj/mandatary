// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Example policy pack: a benefit intake assistant rated at impact level II under the Treasury
// Board Directive on Automated Decision-Making (version modified 2025-06-24). It adds two rules
// to the core policy. It illustrates the mechanism and is not a recommended policy.
//
// At level II, Appendix C ("Ensuring human involvement", section 6.3.13) lets the system make
// decisions without direct human involvement; a human final decision is required from level III.
// This pack lets the agent approve on its own, as level II permits, and sends every denial to a
// human, which exceeds level II (ADR 0009). The mandate's argument rules carry the explanation
// and recourse requirements (Appendix C "Explanation", section 6.2.3; recourse, section 6.4.1).

// No decision on an application before its eligibility has been assessed in this task.
@id("PSI-DENY-DECISION-BEFORE-ASSESSMENT")
forbid (principal, action == Action::"invoke", resource)
when {
  (context.invocation.tool == "decisions.approve" || context.invocation.tool == "decisions.deny") &&
  !context.counters.tools_used.contains("eligibility.assess")
};

// Every denial of a benefit goes to a human approver, whatever tier the tool is registered at.
@id("PSI-ESCALATE-DENIAL")
permit (principal, action == Action::"require_approval", resource)
when { context.invocation.tool == "decisions.deny" };
