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
"""Python clients for the gateway: one for agent runtimes, one for operators."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx2 as httpx
from joserfc.jwk import ECKey

from mandatary.dpop import create_proof


class GatewayError(Exception):
    def __init__(self, status: int, body: Any) -> None:
        super().__init__(f"gateway returned {status}: {body}")
        self.status = status
        self.body = body


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return {"error": "non-json-response", "text": response.text}


@dataclass
class AgentClient:
    """What an agent runtime uses: start a task under a mandate, then invoke tools through the gateway.

    ``base_url`` must be the gateway's public URL (its issuer): DPoP proofs are bound to it.
    """

    base_url: str
    agent_key: ECKey
    workload_credential: str
    config_digest: str
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=30.0))
    task_token: str | None = None
    corr_id: str | None = None

    def _url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path

    def start_task(self, mandate: dict[str, Any]) -> dict[str, Any]:
        url = self._url("/v1/tasks")
        response = self.http.post(
            url,
            json={
                "mandate": mandate,
                "config_digest": self.config_digest,
                "workload_credential": self.workload_credential,
            },
            headers={"DPoP": create_proof(self.agent_key, "POST", url)},
        )
        body = _json(response)
        if response.status_code != 201:
            raise GatewayError(response.status_code, body)
        self.task_token, self.corr_id = body["task_token"], body["corr_id"]
        return dict(body)

    def invoke(self, tool: str, args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Invoke a tool. Returns the HTTP status and body; a 403 carries the deny decision."""
        if self.task_token is None:
            raise RuntimeError("start_task first")
        url = self._url("/v1/invoke")
        response = self.http.post(
            url,
            json={"tool": tool, "args": args},
            headers={
                "Authorization": f"DPoP {self.task_token}",
                "DPoP": create_proof(self.agent_key, "POST", url, access_token=self.task_token),
            },
        )
        return response.status_code, dict(_json(response))


@dataclass
class AdminClient:
    """What an operator uses to populate the registry and read evidence."""

    base_url: str
    admin_token: str
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=30.0))

    def _request(self, method: str, path: str, expected: int, body: Any = None) -> Any:
        response = self.http.request(
            method,
            self.base_url.rstrip("/") + path,
            json=body,
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        payload = _json(response)
        if response.status_code != expected:
            raise GatewayError(response.status_code, payload)
        return payload

    def enrol_agent(self, record: dict[str, Any]) -> dict[str, Any]:
        return dict(self._request("POST", "/v1/agents", 201, record))

    def register_tool(
        self,
        tool_id: str,
        audience: str,
        action: str,
        endpoint: str,
        *,
        impact_tier: int = 1,
        state_changing: bool = False,
        spend_arg: str | None = None,
    ) -> None:
        body = {
            "tool_id": tool_id,
            "audience": audience,
            "action": action,
            "endpoint": endpoint,
            "impact_tier": impact_tier,
            "state_changing": state_changing,
            "spend_arg": spend_arg,
        }
        self._request("POST", "/v1/tools", 201, body)

    def register_principal(self, sub: str, idp: str, jwk: dict[str, Any]) -> str:
        return str(self._request("POST", "/v1/principals", 201, {"sub": sub, "idp": idp, "jwk": jwk})["kid"])

    def dev_svid(self, workload_id: str, jwk: dict[str, Any]) -> str:
        """Dev identity adapter only: provision a workload credential bound to ``jwk``."""
        return str(self._request("POST", "/v1/dev/svid", 201, {"workload_id": workload_id, "jwk": jwk})["svid"])

    def evidence(self, corr_id: str) -> list[dict[str, Any]]:
        return list(self._request("GET", f"/v1/evidence/{corr_id}", 200)["events"])
