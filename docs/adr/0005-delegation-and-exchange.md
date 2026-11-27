# ADR 0005: Delegation by gateway-signed child mandates; per-tool exchange stays inside the gateway

Status: accepted, milestone 4
Date: 2026-11-27

## Context

Section 6.5 of the whitepaper says that when an agent needs a subordinate, it requests an attenuated mandate referencing its own as parent, and the gateway issues the subordinate its own task token, one level deeper. Section 6.4 says that on allow the gateway exchanges the task token for a tool token under RFC 8693 and invokes the tool with it. PLAN.md lists "RFC 8693 exchange per tool" for milestone 4, and the IETF draft the paper builds on describes agents obtaining such tokens from an authorization server and calling tools themselves. Invariant 5 requires that delegation only attenuate and that revoking a mandate revoke every descendant.

## Decision

1. **Per-tool exchange is internal.** The gateway performs the exchange itself, with RFC 8693 semantics: the task token is the subject, the gateway is the acting party (`act.sub`), and the issued token is restricted to one tool audience and one action as scope, lives at most 60 seconds, and is bound to the digest of the arguments. There is no public token-exchange endpoint. The gateway invokes every tool itself (section 6.4) after the policy decision. An endpoint handing tool tokens to agents would let an agent call a tool without passing the policy decision point, and would put a tool credential in the agent runtime. Tools validate the token against the gateway's JWKS with `mandatary.toolkit.ToolTokenVerifier`, which also rejects a replayed token.
2. **A child mandate is requested by the parent and signed by the gateway.** The parent agent calls `POST /v1/delegations` with its own task token and DPoP proof. The gateway checks the request against the parent's mandate and refuses, with a named rule, anything that widens it:
   - tools beyond the parent's (`delegation-tools-exceed-parent`);
   - an expiry later than the parent's (`delegation-expiry-exceeds-parent`);
   - a lower impact tier (`delegation-tier-below-parent`);
   - a different approval policy (`delegation-approval-policy-differs`);
   - argument rules looser than the parent's for any delegated tool (`delegation-argument-rules-weaker`); omitted rules are inherited;
   - limits beyond the parent's remaining budget, or omitting a limit the parent has (`delegation-limits-exceed-parent`);
   - a depth beyond `MANDATARY_MAX_DELEGATION_DEPTH`, default 3 (`delegation-depth-exceeded`).
   It signs the child mandate with its own key. The principal stays the accountable principal of the whole tree. The child presents the mandate through normal task issuance, so invariant 1 applies to it in full. Issuance accepts a mandate naming a parent only if the gateway issued it by delegation, it is not revoked, and its parent task is active.
3. **A child's limits are reserved from the parent.** The limits granted to a child are subtracted from the parent's remaining budget when the child mandate is issued, and the parent's own policy decisions count them as used. A delegation tree can therefore never collectively exceed its root mandate. Reservations are not returned when a child finishes early; that needs task closing, which arrives with sealing in milestone 6.
4. **Revocation cascades, signed by the gateway.** Killing a task revokes every child mandate it issued, used or not, and kills every running descendant, depth first, taking locks parent before child. Each descendant's chain records a `revocation` event signed by the gateway as `system:revocation-cascade`. Its payload names the ancestor whose kill caused it (`caused_by`), and `mandatary verify` checks it against the gateway key.
5. **The tree is in the evidence.** The parent's chain records each child mandate as a `mandate_issued` event carrying the child's mandate id and depth. The child's chain starts from that mandate id. The task token carries `depth` and `parent_mandate_id`.

## Consequences

Invariant 5 holds structurally: a child is issued only what passes the attenuation checks, and the evidence links every task to its parent. PLAN.md's "RFC 8693 exchange per tool" is met as RFC 8693 token semantics inside the gateway, not as a network endpoint; an institution that needs agents to call tools directly would need a different architecture. The DPoP sender constraint is complete: a replay cache refuses any proof presented twice (`dpop-proof-replayed`).
