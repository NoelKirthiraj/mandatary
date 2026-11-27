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
"""The hash chain: construction, verification and tamper detection."""

from __future__ import annotations

import copy
import uuid
from typing import Any

import pytest
from sqlalchemy.orm import Session

from mandatary import evidence
from mandatary.db import Base, make_engine
from mandatary.schemas import SchemaError

AGENT = "spiffe://dev.mandatary/agent/x"


def chain(length: int = 4) -> list[dict[str, Any]]:
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    corr_id = str(uuid.uuid4())
    with Session(engine) as session:
        evidence.append(session, corr_id, "mandate_issued", AGENT)
        for _ in range(length - 1):
            evidence.append(
                session,
                corr_id,
                "decision",
                AGENT,
                decision={"result": "allow", "policy_version": "p@1", "rules_fired": ["R1"]},
            )
        session.commit()
        return evidence.events_for(session, corr_id)


def test_chain_links_each_event_to_its_predecessor() -> None:
    events = chain()
    assert events[0]["seq"] == 0
    assert events[0]["prev_hash"] is None
    for before, after in zip(events, events[1:], strict=False):
        assert after["seq"] == before["seq"] + 1
        assert after["prev_hash"] == before["hash"]
    assert evidence.verify_chain(events).ok


def test_altered_content_is_detected() -> None:
    events = chain()
    events[2]["decision"]["result"] = "deny"
    report = evidence.verify_chain(events)
    assert not report.ok
    assert any("event 2: hash mismatch" in p for p in report.problems)


def test_rehashed_alteration_breaks_the_next_link() -> None:
    events = chain()
    events[1]["decision"]["rules_fired"] = ["FORGED"]
    events[1]["hash"] = evidence.event_hash(events[1])
    report = evidence.verify_chain(events)
    assert any("event 2: prev_hash" in p for p in report.problems)


@pytest.mark.parametrize("mutation", ["delete", "reorder", "truncate-head"])
def test_structural_tampering_is_detected(mutation: str) -> None:
    events = chain()
    tampered = copy.deepcopy(events)
    if mutation == "delete":
        del tampered[1]
    elif mutation == "reorder":
        tampered[1], tampered[2] = tampered[2], tampered[1]
    else:
        tampered = tampered[1:]
    assert not evidence.verify_chain(tampered).ok


def test_empty_chain_does_not_verify() -> None:
    assert not evidence.verify_chain([]).ok


def test_malformed_event_is_never_stored() -> None:
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session, pytest.raises(SchemaError):
        evidence.append(session, str(uuid.uuid4()), "not-a-type", AGENT)
