# ADR 0004: Charge limits when the token is exchanged, not when the tool answers

Status: accepted, before milestone 4
Date: 2026-11-27

## Context

A mandate's cumulative limits (`max_calls`, `max_spend_cad`, `max_state_changes`) are checked by the policy decision point against the task's counters. The counters could be advanced when the gateway exchanges the task token for a tool token, or later, when the tool reports success. The choice decides what a failed call costs, and an auditor will ask.

## Decision

The gateway charges an allowed call against the limits in the same transaction that records the decision and the token exchange, before the tool is contacted. A call that then fails at the tool, times out, or is unreachable has still consumed its call, its spend and its state change. Denied and escalated calls are never charged; an escalated call is charged only when it is approved and executed.

Reasons:

1. **It is the safe direction.** Once a tool token exists, the gateway cannot know whether the tool acted. A payment tool may move money and then fail to answer. Charging after success would let a run of "failed" calls exceed the mandate's limits in fact while staying within them on paper.
2. **It keeps the limit check atomic.** The decision, the charge and the exchange happen under one lock on the task row. Charging after the tool answers would need a reservation that is either released or confirmed, and a crash between the two would leave the counters wrong.
3. **The evidence shows what happened.** The `tool_result` event records the outcome (ADR 0003), so an auditor can see which charged calls failed.

## Consequences

An agent whose tool calls fail uses up its mandate's limits, and a principal may need to issue a new mandate to retry. Refunding failed calls would be a policy choice for an institution to make with evidence of non-execution from the tool. It is not done automatically.
