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
"""A mandate grants nothing its principal is not entitled to (whitepaper 5.2, 6.2 and R5).

Each principal is registered with an entitlement: the tools they may grant and, optionally,
ceilings on the limits a mandate may carry. At issuance the gateway refuses a root mandate that
permits a tool outside the signer's entitlement (``principal-entitlement-exceeded``) or whose
limits exceed, or omit, a ceiling (``principal-limit-exceeded``). A delegated mandate is bounded
by its parent, which was bounded by the principal. The entitlement belongs to the principal's
subject, whichever of their keys signs.
"""

from __future__ import annotations

from typing import Any

import pytest
from joserfc.jwk import ECKey

from mandatary.client import GatewayError
from mandatary.keys import generate_key, public_jwk
from tests.conftest import PRINCIPAL, World, unsigned_mandate

ISSUER_CHECKS_VERSION = "issuer-checks@m1"
IDP = PRINCIPAL["idp"]
BOTH = ["invoices.lookup", "payments.initiate"]


def principal(world: World, sub: str, entitlement: dict[str, Any]) -> tuple[dict[str, str], ECKey]:
    key = generate_key()
    world.admin.register_principal(sub, IDP, public_jwk(key), entitlement=entitlement)
    return {"sub": sub, "idp": IDP, "auth_level": "phishing-resistant"}, key


def start(world: World, who: dict[str, str], key: ECKey, **mandate: Any) -> Any:
    agent = world.new_agent(BOTH, "entitled")
    assert agent.agent_id is not None
    signed = world.sign(unsigned_mandate(agent_id=agent.agent_id, principal=who, **mandate), key=key)
    return agent.start_task(signed)


def refused(world: World, who: dict[str, str], key: ECKey, rule: str, **mandate: Any) -> None:
    with pytest.raises(GatewayError) as caught:
        start(world, who, key, **mandate)
    assert caught.value.status == 403
    assert caught.value.body["error"] == rule
    assert "task_token" not in caught.value.body
    events = world.admin.evidence(caught.value.body["corr_id"])
    assert [e["type"] for e in events] == ["decision"]
    assert events[0]["decision"] == {"result": "deny", "policy_version": ISSUER_CHECKS_VERSION, "rules_fired": [rule]}


def admin_request(world: World, method: str, path: str, body: Any = None) -> Any:
    return world.gateway.request(
        method, path, json=body, headers={"Authorization": f"Bearer {world.admin.admin_token}"}
    )


# Registration


def test_registering_a_principal_requires_an_entitlement(world: World) -> None:
    body = {"sub": "no-entitlement@example.ca", "idp": IDP, "jwk": public_jwk(generate_key())}
    assert admin_request(world, "POST", "/v1/principals", body).status_code == 422


def test_an_entitlement_names_known_limits_only(world: World) -> None:
    body = {
        "sub": "odd@example.ca",
        "idp": IDP,
        "jwk": public_jwk(generate_key()),
        "entitlement": {"tools": ["invoices.lookup"], "limits": {"max_coffee": 3}},
    }
    assert admin_request(world, "POST", "/v1/principals", body).status_code == 422


def test_principals_are_listed_with_their_entitlements(world: World) -> None:
    principal(world, "lister@example.ca", {"tools": ["invoices.lookup"], "limits": {"max_calls": 5}})
    listed = {p["sub"]: p for p in admin_request(world, "GET", "/v1/principals").json()["principals"]}
    assert listed["lister@example.ca"]["entitlement"] == {"tools": ["invoices.lookup"], "limits": {"max_calls": 5}}


def test_a_second_key_cannot_bring_a_different_entitlement(world: World) -> None:
    principal(world, "two-keys@example.ca", {"tools": ["invoices.lookup"]})
    with pytest.raises(GatewayError) as caught:
        world.admin.register_principal(
            "two-keys@example.ca", IDP, public_jwk(generate_key()), entitlement={"tools": BOTH}
        )
    assert (caught.value.status, caught.value.body["error"]) == (409, "principal-entitlement-conflict")
    # The same entitlement with another key is fine: rotation.
    world.admin.register_principal(
        "two-keys@example.ca", IDP, public_jwk(generate_key()), entitlement={"tools": ["invoices.lookup"]}
    )


# Issuance


def test_a_mandate_within_the_entitlement_is_issued(world: World) -> None:
    who, key = principal(world, "within@example.ca", {"tools": BOTH, "limits": {"max_spend_cad": 25000}})
    body = start(world, who, key, permitted_tools=BOTH, limits={"max_calls": 10, "max_spend_cad": 25000})
    assert body["task_token"]


def test_a_tool_outside_the_entitlement_is_refused(world: World) -> None:
    who, key = principal(world, "lookup-only@example.ca", {"tools": ["invoices.lookup"]})
    refused(world, who, key, "principal-entitlement-exceeded", permitted_tools=BOTH)


def test_a_limit_above_the_ceiling_is_refused(world: World) -> None:
    who, key = principal(world, "small-spender@example.ca", {"tools": BOTH, "limits": {"max_spend_cad": 5000}})
    limits = {"max_calls": 10, "max_spend_cad": 25000}
    refused(world, who, key, "principal-limit-exceeded", permitted_tools=BOTH, limits=limits)


def test_a_mandate_that_omits_a_ceilinged_limit_is_refused(world: World) -> None:
    """No limit means unbounded, which is above any ceiling."""
    who, key = principal(world, "capped@example.ca", {"tools": BOTH, "limits": {"max_state_changes": 2}})
    refused(world, who, key, "principal-limit-exceeded", permitted_tools=BOTH, limits={"max_calls": 10})


def test_a_narrowed_entitlement_applies_to_the_next_mandate(world: World) -> None:
    who, key = principal(world, "narrowed@example.ca", {"tools": BOTH})
    assert start(world, who, key, permitted_tools=BOTH)["task_token"]
    world.admin.set_entitlement("narrowed@example.ca", {"tools": ["invoices.lookup"]})
    refused(world, who, key, "principal-entitlement-exceeded", permitted_tools=BOTH)


def test_signature_checks_come_before_entitlement_checks(world: World) -> None:
    """A stranger's key is refused as a stranger, not reported against anyone's entitlement."""
    who, _ = principal(world, "victim@example.ca", {"tools": ["invoices.lookup"]})
    refused(world, who, generate_key(), "mandate-signer-unknown", permitted_tools=BOTH)
