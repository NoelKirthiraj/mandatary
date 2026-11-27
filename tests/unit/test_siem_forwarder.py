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
"""Milestone 6: forwarding the evidence log to a SIEM (whitepaper 5.6).

The forwarder sends every evidence event, in the order written, as JSON lines to an HTTP
ingestion endpoint. Delivery is at least once and never loses an event: a cursor advances only
after the SIEM accepts a batch. The request path never waits for the SIEM.
"""

from __future__ import annotations

from pathlib import Path

from mandatary.config import Settings
from mandatary.db import make_engine
from mandatary.gateway import create_app
from tests.conftest import World


def forward(world: World) -> int:
    return int(world.gateway.app.state.gateway.forward_evidence_once())  # type: ignore[attr-defined]


def written(world: World) -> list[str]:
    return [e["event_id"] for e in world.gateway.app.state.gateway.all_events()]  # type: ignore[attr-defined]


def test_every_event_is_forwarded_once_in_order(world: World) -> None:
    first = world.task(name="a", limits={"max_calls": 10})
    first.invoke("invoices.lookup", {"invoice_id": "INV-1001"})
    second = world.task(name="b", limits={"max_calls": 10})
    second.invoke("payments.initiate", {"invoice_id": "INV-1001", "amount_cad": "10.00"})

    while forward(world):
        pass

    assert [r["event"]["event_id"] for r in world.siem.received] == written(world)
    assert forward(world) == 0
    assert len(world.siem.received) == len(written(world))


def test_records_are_labelled_and_authenticated(world: World) -> None:
    world.task(name="a", limits={"max_calls": 10})
    forward(world)
    record = world.siem.received[0]
    assert record["source"] == "mandatary"
    assert record["gateway"] == world.settings.issuer
    assert record["@timestamp"] == record["event"]["ts"]
    assert world.siem.headers[0]["authorization"] == "Bearer siem-test-token"
    assert world.siem.headers[0]["content-type"] == "application/x-ndjson"


def test_batches_respect_the_batch_size(world: World) -> None:
    for n in range(12):
        world.task(name=f"t{n}", limits={"max_calls": 10})  # 2 events each, plus enrolments
    total = len(written(world))
    batches = 0
    while forward(world):
        batches += 1
    assert batches == -(-total // world.settings.siem_batch_size)
    assert all(len(b) <= world.settings.siem_batch_size for b in world.siem.batches)


def test_a_siem_outage_loses_nothing_and_blocks_nothing(world: World) -> None:
    agent = world.task(name="a", limits={"max_calls": 10})
    world.siem.down = True
    assert forward(world) == 0
    assert agent.invoke("invoices.lookup", {"invoice_id": "INV-1001"})[0] == 200  # the gateway carries on
    world.siem.down = False
    while forward(world):
        pass
    assert [r["event"]["event_id"] for r in world.siem.received] == written(world)


def test_forwarding_is_off_without_a_siem_url(tmp_path: Path) -> None:
    app = create_app(
        Settings(issuer="http://x.test", database_url="sqlite://", dev_key_dir=tmp_path / "k"),
        engine=make_engine("sqlite://"),
        create_tables=True,
    )
    assert app.state.gateway.forward_evidence_once() == 0
