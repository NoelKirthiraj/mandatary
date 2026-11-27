# Copyright 2026 Noel Kirthiraj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Milestone 4: attenuating delegation (whitepaper 6.5; invariant 5).

A parent agent asks the gateway for a child mandate with its own task token. The gateway checks
that the child gets no more than the parent has, reserves the child's limits out of the parent's
remaining budget, and signs the child mandate itself. The child presents it like any mandate,
so invariant 1 applies in full, and its task token carries depth and parent links.
"""

from __future__ import annotations

import copy
from datetime import timedelta
from typing import Any

import pytest
from joserfc import jwt
from joserfc.jwk import KeySet

from mandatary import mandate as mandate_mod
from mandatary.canonical import isoformat, utc_now
from mandatary.client import AgentClient, GatewayError
from mandatary.evidence import verify_chain
from tests.conftest import World

BOTH = ["invoices.lookup", "payments.initiate"]
LOOKUP = ["invoices.lookup"]


# One expiry for every child requested in a test, so no grandchild outlives its parent by the
# milliseconds between requests. Parents' mandates expire an hour after the test starts.
EXPIRES = isoformat(utc_now() + timedelta(minutes=30))


def draft(child: AgentClient, **overrides: Any) -> dict[str, Any]:
    """A child mandate request: what the parent asks the gateway to sign for the child."""
    base: dict[str, Any] = {
        "agent_id": child.agent_id,
        "outcome": "Look up the invoices for this vendor",
        "permitted_tools": LOOKUP,
        "limits": {"max_calls": 3},
        "expires": EXPIRES,
    }
    return {**base, **overrides}


def delegate(parent: AgentClient, child_draft: dict[str, Any], expect: int = 201) -> dict[str, Any]:
    status, body = parent.delegate(child_draft)
    assert status == expect, body
    return body


def gateway_keys(world: World) -> KeySet:
    return KeySet.import_key_set(world.gateway.get("/.well-known/jwks.json").json())


def refused(parent: AgentClient, child_draft: dict[str, Any], rule: str) -> None:
    body = delegate(parent, child_draft, expect=403)
    assert body["error"] == rule


# The happy path


def test_child_mandate_is_signed_by_the_gateway_and_linked_to_its_parent(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    body = delegate(parent, draft(child))
    mandate = body["mandate"]

    assert mandate["agent_id"] == child.agent_id
    assert mandate["parent_mandate_id"] == world.admin.evidence(parent.corr_id or "")[0]["mandate_id"]
    assert mandate["principal"] == {
        "sub": "controller@example.ca",
        "idp": "https://idp.example.ca",
        "auth_level": "phishing-resistant",
    }
    assert mandate["approval_policy_ref"] == "approval/default"
    assert mandate["impact_tier"] == 1
    gateway_kid = gateway_keys(world).keys[0].kid
    assert mandate["signature"]["kid"] == gateway_kid
    mandate_mod.verify(mandate, gateway_keys(world).get_by_kid(gateway_kid))  # type: ignore[arg-type]


def test_child_task_token_carries_depth_and_parent(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    mandate = delegate(parent, draft(child))["mandate"]
    child.start_task(mandate)

    claims = jwt.decode(child.task_token or "", world.gateway.app.state.gateway.signing_key).claims  # type: ignore[attr-defined]
    assert claims["depth"] == 1
    assert claims["parent_mandate_id"] == mandate["parent_mandate_id"]
    assert claims["sub"] == "controller@example.ca"
    assert child.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200


def test_the_evidence_records_the_tree(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    mandate = delegate(parent, draft(child))["mandate"]
    child.start_task(mandate)
    child.invoke("invoices.lookup", {"invoice_id": "INV-1001"})

    parent_chain = world.admin.evidence(parent.corr_id or "")
    delegation = parent_chain[-1]
    assert (delegation["type"], delegation["mandate_id"], delegation["depth"]) == (
        "mandate_issued",
        mandate["mandate_id"],
        1,
    )
    child_chain = world.admin.evidence(child.corr_id or "")
    assert child_chain[0]["mandate_id"] == mandate["mandate_id"]
    assert {e["depth"] for e in child_chain} == {1}
    assert verify_chain(parent_chain).ok and verify_chain(child_chain).ok


def test_argument_rules_are_inherited_when_the_child_names_none(world: World) -> None:
    rules = {"payments.initiate": {"amount_cad": {"max": "500"}}}
    parent = world.task(name="parent", limits={"max_spend_cad": 1000, "max_calls": 10}, argument_rules=rules)
    child = world.new_agent(BOTH, name="child")
    mandate = delegate(parent, draft(child, permitted_tools=BOTH, limits={"max_spend_cad": 600, "max_calls": 3}))[
        "mandate"
    ]
    assert mandate["argument_rules"] == rules


# Attenuation: a child never gets more than its parent (invariant 5)


def test_more_tools_than_the_parent_is_rejected(world: World) -> None:
    parent = world.task(LOOKUP, name="parent", limits={"max_calls": 10})
    child = world.new_agent(BOTH, name="child")
    refused(parent, draft(child, permitted_tools=BOTH), "delegation-tools-exceed-parent")


def test_a_limit_above_the_parents_remaining_budget_is_rejected(world: World) -> None:
    parent = world.task(name="parent", limits={"max_spend_cad": 5000, "max_calls": 10})
    parent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "1500.00"})
    child = world.new_agent(BOTH, name="child")
    over = draft(child, permitted_tools=BOTH, limits={"max_spend_cad": "3500.01", "max_calls": 3})
    refused(parent, over, "delegation-limits-exceed-parent")
    delegate(parent, draft(child, permitted_tools=BOTH, limits={"max_spend_cad": "3500.00", "max_calls": 3}))


def test_omitting_a_limit_the_parent_has_is_rejected(world: World) -> None:
    parent = world.task(name="parent", limits={"max_spend_cad": 5000, "max_calls": 10})
    child = world.new_agent(BOTH, name="child")
    refused(parent, draft(child, permitted_tools=BOTH, limits={"max_calls": 3}), "delegation-limits-exceed-parent")


def test_reservations_are_taken_from_the_parent(world: World) -> None:
    parent = world.task(name="parent", limits={"max_spend_cad": 5000, "max_calls": 10})
    parent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    first = world.new_agent(BOTH, name="child-a")
    second = world.new_agent(BOTH, name="child-b")
    delegate(parent, draft(first, permitted_tools=BOTH, limits={"max_spend_cad": 3000, "max_calls": 3}))

    refused(
        parent,
        draft(second, permitted_tools=BOTH, limits={"max_spend_cad": "2000.01", "max_calls": 3}),
        "delegation-limits-exceed-parent",
    )
    status, body = parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "2000.01"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-SPEND-LIMIT"])
    assert parent.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "2000.00"})[0] == 200


def test_a_child_is_bounded_by_its_own_reservation(world: World) -> None:
    parent = world.task(name="parent", limits={"max_spend_cad": 5000, "max_calls": 10})
    child = world.new_agent(BOTH, name="child")
    child.start_task(
        delegate(parent, draft(child, permitted_tools=BOTH, limits={"max_spend_cad": 1000, "max_calls": 5}))["mandate"]
    )
    child.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    assert child.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "1000.00"})[0] == 200
    status, body = child.invoke("payments.initiate", {"invoice_id": "INV-1002", "amount_cad": "0.01"})
    assert (status, body["decision"]["rules_fired"]) == (403, ["CORE-DENY-SPEND-LIMIT"])


def test_a_later_expiry_than_the_parent_is_rejected(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")  # the parent's mandate expires in one hour
    later = isoformat(utc_now() + timedelta(hours=2))
    refused(parent, draft(child, expires=later), "delegation-expiry-exceeds-parent")


def test_a_lower_impact_tier_than_the_parent_is_rejected(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10}, impact_tier=2)
    child = world.new_agent(LOOKUP, name="child")
    refused(parent, draft(child, impact_tier=1), "delegation-tier-below-parent")
    assert delegate(parent, draft(child, impact_tier=3))["mandate"]["impact_tier"] == 3


@pytest.mark.parametrize(
    ("child_rule", "ok"),
    [
        ({"max": "500"}, True),
        ({"max": "400"}, True),
        ({"max": "400", "min": "1"}, True),
        ({"max": "501"}, False),
        ({"min": "1"}, False),
    ],
    ids=["equal", "tighter", "tighter-plus", "looser", "dropped"],
)
def test_argument_rules_may_tighten_but_not_loosen(world: World, child_rule: dict[str, Any], ok: bool) -> None:
    parent = world.task(
        name="parent",
        limits={"max_calls": 10},
        argument_rules={"payments.initiate": {"amount_cad": {"max": "500"}}},
    )
    child = world.new_agent(BOTH, name="child")
    request = draft(child, permitted_tools=BOTH, argument_rules={"payments.initiate": {"amount_cad": child_rule}})
    if ok:
        delegate(parent, request)
    else:
        refused(parent, request, "delegation-argument-rules-weaker")


def test_a_different_approval_policy_is_rejected(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    refused(parent, draft(child, approval_policy_ref="approval/other"), "delegation-approval-policy-differs")


def test_delegation_depth_is_limited(world: World) -> None:
    current = world.task(LOOKUP, name="root", limits={"max_calls": 20})
    expires = isoformat(utc_now() + timedelta(minutes=30))  # one expiry: no child outlives its parent
    for depth in range(1, world.settings.max_delegation_depth + 1):
        child = world.new_agent(LOOKUP, name=f"depth-{depth}")
        request = draft(child, limits={"max_calls": 20 - depth}, expires=expires)
        child.start_task(delegate(current, request)["mandate"])
        current = child
    too_deep = world.new_agent(LOOKUP, name="too-deep")
    refused(current, draft(too_deep, limits={"max_calls": 1}, expires=expires), "delegation-depth-exceeded")


def test_a_grandchild_is_bounded_by_the_child_not_the_root(world: World) -> None:
    root = world.task(name="root", limits={"max_spend_cad": 10000, "max_calls": 20})
    child = world.new_agent(BOTH, name="child")
    child.start_task(
        delegate(root, draft(child, permitted_tools=BOTH, limits={"max_spend_cad": 1000, "max_calls": 5}))["mandate"]
    )
    grandchild = world.new_agent(BOTH, name="grandchild")
    refused(
        child,
        draft(grandchild, permitted_tools=BOTH, limits={"max_spend_cad": 1001, "max_calls": 2}),
        "delegation-limits-exceed-parent",
    )


def test_refusals_are_recorded_in_the_parents_chain(world: World) -> None:
    parent = world.task(LOOKUP, name="parent", limits={"max_calls": 10})
    child = world.new_agent(BOTH, name="child")
    refused(parent, draft(child, permitted_tools=BOTH), "delegation-tools-exceed-parent")
    last = world.admin.evidence(parent.corr_id or "")[-1]
    assert last["type"] == "decision"
    assert last["decision"] == {
        "result": "deny",
        "policy_version": "delegation-checks@m4",
        "rules_fired": ["delegation-tools-exceed-parent"],
    }


# The child mandate is only as good as the gateway's signature and the parent's standing


def test_a_tampered_child_mandate_gets_no_token(world: World) -> None:
    parent = world.task(LOOKUP, name="parent", limits={"max_calls": 10})
    child = world.new_agent(BOTH, name="child")
    mandate = copy.deepcopy(delegate(parent, draft(child))["mandate"])
    mandate["permitted_tools"] = BOTH
    with pytest.raises(GatewayError) as caught:
        child.start_task(mandate)
    assert caught.value.body["error"] == "mandate-signature-invalid"


def test_a_principal_cannot_sign_a_child_mandate_directly(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    forged = {
        k: v for k, v in delegate(parent, draft(child))["mandate"].items() if k not in ("signature", "mandate_id")
    }
    forged["mandate_id"] = "00000000-0000-4000-8000-000000000001"
    with pytest.raises(GatewayError) as caught:
        child.start_task(world.sign(forged))
    assert caught.value.body["error"] == "delegation-not-issued-by-gateway"


def test_a_child_mandate_works_only_for_the_named_child(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    other = world.new_agent(LOOKUP, name="other")
    mandate = delegate(parent, draft(child))["mandate"]
    with pytest.raises(GatewayError) as caught:
        other.start_task(mandate)
    assert caught.value.body["error"] == "workload-identity-mismatch"


def test_a_child_mandate_is_refused_once_the_parent_is_killed(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    mandate = delegate(parent, draft(child))["mandate"]
    world.admin.kill(parent.corr_id or "", "stop the tree")
    with pytest.raises(GatewayError) as caught:
        child.start_task(mandate)
    assert caught.value.body["error"] == "mandate-revoked"


def test_delegation_needs_the_parents_own_proof_of_possession(world: World) -> None:
    parent = world.task(name="parent", limits={"max_calls": 10})
    child = world.new_agent(LOOKUP, name="child")
    response = world.gateway.post(
        "/v1/delegations", json={"mandate": draft(child)}, headers={"Authorization": f"DPoP {parent.task_token}"}
    )
    assert response.status_code == 401
    thief = world.new_agent(LOOKUP, name="thief")
    thief.task_token, thief.corr_id = parent.task_token, parent.corr_id
    status, body = thief.delegate(draft(child))
    assert (status, body["error"]) == (401, "token-sender-mismatch")
