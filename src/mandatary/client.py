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

import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx2 as httpx
from joserfc.jwk import ECKey

from mandatary.approvals import approval_payload, approver_assertion, kill_payload, sign_approval
from mandatary.dpop import create_proof
from mandatary.keys import public_jwk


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
    agent_id: str | None = None
    # A registered attester's statement of the configuration this agent runs (ADR 0006).
    config_attestation: str | None = None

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
                **({"config_attestation": self.config_attestation} if self.config_attestation else {}),
            },
            headers={"DPoP": create_proof(self.agent_key, "POST", url)},
        )
        body = _json(response)
        if response.status_code != 201:
            raise GatewayError(response.status_code, body)
        self.task_token, self.corr_id = body["task_token"], body["corr_id"]
        return dict(body)

    def _auth(self, method: str, url: str) -> dict[str, str]:
        if self.task_token is None:
            raise RuntimeError("start_task first")
        return {
            "Authorization": f"DPoP {self.task_token}",
            "DPoP": create_proof(self.agent_key, method, url, access_token=self.task_token),
        }

    def invoke(self, tool: str, args: dict[str, Any], rationale: str | None = None) -> tuple[int, dict[str, Any]]:
        """Invoke a tool. Returns the HTTP status and body.

        200 carries the result, 403 a deny, 202 a suspended call awaiting approval: poll it with
        :meth:`approval_status` or :meth:`wait`.
        """
        url = self._url("/v1/invoke")
        body: dict[str, Any] = {"tool": tool, "args": args}
        if rationale is not None:
            body["rationale"] = rationale
        response = self.http.post(url, json=body, headers=self._auth("POST", url))
        return response.status_code, dict(_json(response))

    def record_model_call(
        self, provider: str, model: str, input_digest: str, output_digest: str
    ) -> tuple[int, dict[str, Any]]:
        """Report a model invocation by the digests of its input and output (ADR 0008)."""
        url = self._url("/v1/model-calls")
        body = {"provider": provider, "model": model, "input_digest": input_digest, "output_digest": output_digest}
        response = self.http.post(url, json=body, headers=self._auth("POST", url))
        return response.status_code, dict(_json(response))

    def delegate(self, child: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Ask for an attenuated mandate for a subagent. 201 carries the gateway-signed mandate."""
        url = self._url("/v1/delegations")
        response = self.http.post(url, json={"mandate": child}, headers=self._auth("POST", url))
        return response.status_code, dict(_json(response))

    def close(self, summary: str | None = None) -> tuple[int, dict[str, Any]]:
        """End this task. The gateway records it and seals the evidence chain."""
        if self.corr_id is None:
            raise RuntimeError("start_task first")
        url = self._url(f"/v1/tasks/{self.corr_id}/close")
        response = self.http.post(url, json={"summary": summary}, headers=self._auth("POST", url))
        return response.status_code, dict(_json(response))

    def approval_status(self, approval_id: str) -> tuple[int, dict[str, Any]]:
        url = self._url(f"/v1/invoke/{approval_id}")
        response = self.http.get(url, headers=self._auth("GET", url))
        return response.status_code, dict(_json(response))

    def wait(self, approval_id: str, timeout: float = 900.0, interval: float = 1.0) -> tuple[int, dict[str, Any]]:
        """Poll a suspended call until it is resolved or ``timeout`` seconds pass.

        An approved call is resolved once the tool has answered: the gateway records the approval
        and the exchange before it contacts the tool (invariant 3), so a poll in between sees
        ``approved`` with no ``tool_status`` yet, and waiting continues.
        """
        deadline = time.monotonic() + timeout
        while True:
            status, body = self.approval_status(approval_id)
            running = body.get("status") == "approved" and "tool_status" not in body
            if status != 200 or (body.get("status") != "pending" and not running) or time.monotonic() >= deadline:
                return status, body
            time.sleep(interval)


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

    def register_principal(self, sub: str, idp: str, jwk: dict[str, Any], *, entitlement: dict[str, Any]) -> str:
        """Trust a principal's signing key. ``entitlement`` is the most their mandates may grant:
        ``{"tools": [...], "limits": {"max_calls": ..., "max_spend_cad": ..., "max_state_changes": ...}}``,
        limits optional (ADR 0011)."""
        body = {"sub": sub, "idp": idp, "jwk": jwk, "entitlement": entitlement}
        return str(self._request("POST", "/v1/principals", 201, body)["kid"])

    def set_entitlement(self, sub: str, entitlement: dict[str, Any]) -> dict[str, Any]:
        """Replace a principal's entitlement; it applies to the next mandate they present."""
        return dict(self._request("PUT", f"/v1/principals/{quote(sub, safe='')}/entitlement", 200, entitlement))

    def dev_svid(self, workload_id: str, jwk: dict[str, Any]) -> str:
        """Dev identity adapter only: provision a workload credential bound to ``jwk``."""
        return str(self._request("POST", "/v1/dev/svid", 201, {"workload_id": workload_id, "jwk": jwk})["svid"])

    def register_approver(self, sub: str, display_name: str, max_tier: int, jwk: dict[str, Any]) -> str:
        body = {"sub": sub, "display_name": display_name, "max_tier": max_tier, "jwk": jwk}
        return str(self._request("POST", "/v1/approvers", 201, body)["kid"])

    def register_attester(self, name: str, jwk: dict[str, Any]) -> str:
        return str(self._request("POST", "/v1/attesters", 201, {"name": name, "jwk": jwk})["kid"])

    def update_config(self, agent_id: str, config: dict[str, Any], what: str) -> dict[str, Any]:
        """Register a changed configuration; the agent is suspended and its running tasks revoked."""
        return dict(self._request("POST", f"/v1/agents/{agent_id}/config", 200, {"config": config, "what": what}))

    def approve_agent(self, agent_id: str, approved_by: str) -> dict[str, Any]:
        return dict(self._request("POST", f"/v1/agents/{agent_id}/approve", 200, {"approved_by": approved_by}))

    def kill(self, corr_id: str, reason: str, expect: int = 200) -> dict[str, Any]:
        """Revoke a running task as the operator (invariant 7)."""
        return dict(self._request("POST", f"/v1/tasks/{corr_id}/kill", expect, {"reason": reason}))

    def evidence(self, corr_id: str) -> list[dict[str, Any]]:
        return list(self._request("GET", f"/v1/evidence/{corr_id}", 200)["events"])


@dataclass
class ApproverClient:
    """What the console does, in Python: read the queue and sign decisions with the approver's key.

    Methods that take ``expect`` return the response body when the status matches it and raise
    :class:`GatewayError` otherwise.
    """

    base_url: str
    sub: str
    key: ECKey
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=30.0))
    audience: str | None = None

    def _aud(self) -> str:
        return (self.audience or self.base_url).rstrip("/")

    def public_jwk(self) -> dict[str, Any]:
        return public_jwk(self.key)

    def _call(self, method: str, path: str, expect: int, body: Any = None, auth: bool = True) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {approver_assertion(self.key, self.sub, self._aud())}"} if auth else {}
        response = self.http.request(method, self.base_url.rstrip("/") + path, json=body, headers=headers)
        payload = _json(response)
        if response.status_code != expect:
            raise GatewayError(response.status_code, payload)
        return dict(payload)

    def queue(self) -> list[dict[str, Any]]:
        return list(self._call("GET", "/v1/approvals", 200)["approvals"])

    def get(self, approval_id: str, expect: int = 200) -> dict[str, Any]:
        return self._call("GET", f"/v1/approvals/{approval_id}", expect)

    def submit(self, approval_id: str, signature: str, expect: int = 200) -> dict[str, Any]:
        return self._call("POST", f"/v1/approvals/{approval_id}/decision", expect, {"signature": signature}, auth=False)

    def decide(self, approval_id: str, decision: str, expect: int = 200) -> dict[str, Any]:
        """Fetch the approval, sign ``decision`` over exactly what it shows, and submit it."""
        response = self.http.get(
            self.base_url.rstrip("/") + f"/v1/approvals/{approval_id}",
            headers={"Authorization": f"Bearer {approver_assertion(self.key, self.sub, self._aud())}"},
        )
        entry = _json(response)
        if response.status_code != 200:
            if response.status_code == expect:
                return dict(entry)
            raise GatewayError(response.status_code, entry)
        payload = approval_payload(entry, decision, self.sub, int(time.time()), self._aud())
        return self.submit(approval_id, sign_approval(payload, self.key), expect)

    def kill(self, corr_id: str, reason: str, expect: int = 200) -> dict[str, Any]:
        signed = sign_approval(kill_payload(corr_id, reason, self.sub, int(time.time()), self._aud()), self.key)
        return self._call(
            "POST", f"/v1/tasks/{corr_id}/kill", expect, {"reason": reason, "signature": signed}, auth=False
        )
