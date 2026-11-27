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
"""Workload identity adapters. An adapter turns a presented credential into a verified identity."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class IdentityError(Exception):
    """The workload credential could not be verified."""

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True)
class WorkloadIdentity:
    """A verified workload identity.

    ``type`` and ``id`` are compared with the agent record's ``workload_identity``.

    A key-bound credential (dev SVID, X.509-SVID, an OIDC token with ``cnf.jkt``) names the key
    the workload must prove with DPoP, in ``jkt``. A bearer credential (JWT-SVID, an Entra or Okta
    token without ``cnf``) has ``jkt`` None and a ``credential_id``: the gateway binds it to the
    first DPoP key it is presented with and refuses it with any other (ADR 0006).
    """

    type: str
    id: str
    jkt: str | None
    credential_id: str | None = None
    expires_at: int | None = None

    @property
    def key_bound(self) -> bool:
        return self.jkt is not None


class IdentityAdapter(Protocol):
    type: str

    def verify(self, credential: str, audience: str) -> WorkloadIdentity:
        """Verify ``credential`` for ``audience`` or raise :class:`IdentityError`."""
        ...
