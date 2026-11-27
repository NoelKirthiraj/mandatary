// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Milestone 1 baseline: an agent may invoke a tool only if the mandate permits it and the
// tool is in the agent's registered manifest. Everything else is denied. Every policy carries
// an @id, which is what decision events report in rules_fired.

@id("M1-ALLOW-MANDATED-TOOL")
permit (principal, action == Action::"invoke", resource)
when {
  context.mandate.permitted_tools.contains(context.invocation.tool) &&
  context.agent.tool_manifest.contains(context.invocation.tool)
};

@id("M1-DENY-TOOL-NOT-IN-MANDATE")
forbid (principal, action == Action::"invoke", resource)
unless { context.mandate.permitted_tools.contains(context.invocation.tool) };

@id("M1-DENY-TOOL-NOT-IN-MANIFEST")
forbid (principal, action == Action::"invoke", resource)
unless { context.agent.tool_manifest.contains(context.invocation.tool) };
