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
"""The gateway HTTP service."""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from typing import Annotated, Any

import httpx2 as httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from joserfc.jwk import ECKey
from pydantic import BaseModel, Field
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from mandatary import __version__, evidence
from mandatary.canonical import digest_of, utc_now
from mandatary.config import Settings
from mandatary.db import (
    AgentRow,
    Base,
    MandateRow,
    PolicyVersionRow,
    TaskRow,
    ToolRow,
    make_engine,
    make_sessionmaker,
)
from mandatary.dpop import DPoPError, verify_proof
from mandatary.identity import IdentityAdapter
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.issuer import (
    ISSUER_CHECKS_VERSION,
    IssuanceDenied,
    TokenInvalid,
    issue_task,
    mint_tool_token,
    verify_task_token,
)
from mandatary.keys import load_admin_token, load_signing_key, public_jwk, thumbprint
from mandatary.policy import Counters, Invocation, Policy, decide, parse_amount, resolve_pack
from mandatary.registry import RegistryError, enrol_agent, register_principal_key, register_tool


@dataclass
class GatewayState:
    settings: Settings
    sessions: sessionmaker[Any]
    signing_key: ECKey
    admin_token: str
    identity: IdentityAdapter
    policy: Policy
    tool_client: httpx.Client


def _error(status: int, rule: str, message: str, corr_id: str | None = None) -> HTTPException:
    detail: dict[str, Any] = {"error": rule, "message": message}
    if corr_id:
        detail["corr_id"] = corr_id
    return HTTPException(status_code=status, detail=detail)


def redact(args: dict[str, Any]) -> dict[str, Any]:
    """Redacted projection of arguments: names and value types, never values (whitepaper 7.5)."""
    return {key: type(value).__name__ for key, value in sorted(args.items())}


def _state(request: Request) -> GatewayState:
    state: GatewayState = request.app.state.gateway
    return state


def _db(request: Request) -> Iterator[Session]:
    with _state(request).sessions() as session:
        yield session


def _admin(request: Request, authorization: Annotated[str | None, Header()] = None) -> str:
    expected = f"Bearer {_state(request).admin_token}"
    if authorization is None or not secrets.compare_digest(authorization.encode(), expected.encode()):
        raise _error(401, "admin-unauthenticated", "admin bearer token required")
    return "admin"


DB = Annotated[Session, Depends(_db)]
Admin = Annotated[str, Depends(_admin)]


class TaskRequest(BaseModel):
    mandate: dict[str, Any]
    config_digest: str
    workload_credential: str


class InvokeRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class ToolRegistration(BaseModel):
    tool_id: str
    audience: str
    action: str
    endpoint: str
    impact_tier: int = Field(default=1, ge=1, le=4, strict=True)
    state_changing: bool = False
    spend_arg: str | None = Field(default=None, min_length=1)


class PrincipalRegistration(BaseModel):
    sub: str
    idp: str
    jwk: dict[str, Any]


class DevSvidRequest(BaseModel):
    workload_id: str
    jwk: dict[str, Any]
    ttl_seconds: int = Field(default=3600, gt=0, le=86400)


def create_app(
    settings: Settings | None = None,
    *,
    engine: Engine | None = None,
    tool_client: httpx.Client | None = None,
    create_tables: bool | None = None,
) -> FastAPI:
    settings = settings or Settings()
    engine = engine or make_engine(settings.database_url)
    # Postgres is migrated by Alembic; SQLite (unit tests, quick local runs) is created directly.
    if create_tables if create_tables is not None else engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)
    if settings.identity_adapter != "dev":
        raise ValueError(f"identity adapter {settings.identity_adapter!r} arrives with milestone 5")
    dev_identity = DevIdentityAdapter.from_dir(settings.dev_key_dir)
    policy = resolve_pack(settings.policy_pack)
    _record_policy_version(make_sessionmaker(engine), policy)
    state = GatewayState(
        settings=settings,
        sessions=make_sessionmaker(engine),
        signing_key=load_signing_key(settings.signing_key, settings.dev_key_dir),
        admin_token=load_admin_token(settings.admin_token, settings.dev_key_dir),
        identity=dev_identity,
        policy=policy,
        tool_client=tool_client or httpx.Client(timeout=settings.tool_timeout_seconds),
    )
    app = FastAPI(title="Mandatary gateway", version=__version__)
    app.state.gateway = state

    @app.exception_handler(HTTPException)
    async def _http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content=exc.detail, headers=exc.headers)

    def url_for(path: str) -> str:
        return str(settings.issuer).rstrip("/") + path

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "policy_version": state.policy.version}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict[str, Any]:
        return {"keys": [{**public_jwk(state.signing_key), "alg": "ES256", "use": "sig"}]}

    @app.post("/v1/agents", status_code=201)
    def post_agent(record: dict[str, Any], session: DB, actor: Admin) -> dict[str, Any]:
        try:
            stored, corr_id = enrol_agent(session, record, actor)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"agent": stored, "corr_id": corr_id}

    @app.get("/v1/agents/{agent_id:path}")
    def get_agent(agent_id: str, session: DB, _: Admin) -> dict[str, Any]:
        row = session.get(AgentRow, agent_id)
        if row is None:
            raise _error(404, "agent-not-registered", agent_id)
        return dict(row.record)

    @app.post("/v1/tools", status_code=201)
    def post_tool(body: ToolRegistration, session: DB, _: Admin) -> dict[str, Any]:
        try:
            register_tool(
                session,
                body.tool_id,
                body.audience,
                body.action,
                body.endpoint,
                impact_tier=body.impact_tier,
                state_changing=body.state_changing,
                spend_arg=body.spend_arg,
            )
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return body.model_dump()

    @app.post("/v1/principals", status_code=201)
    def post_principal(body: PrincipalRegistration, session: DB, _: Admin) -> dict[str, Any]:
        try:
            kid = register_principal_key(session, body.sub, body.idp, body.jwk)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"kid": kid, "sub": body.sub, "idp": body.idp}

    @app.post("/v1/dev/svid", status_code=201)
    def post_dev_svid(body: DevSvidRequest, _: Admin) -> dict[str, str]:
        """Dev adapter only: an operator provisions a workload's SVID, as SPIRE registration would.

        The SVID binds the workload id to the submitted public key. Milestone 5 replaces this with
        real SPIFFE, Entra and Okta adapters, which have no such endpoint.
        """
        if "d" in body.jwk:
            raise _error(422, "workload-key-invalid", "submit the public key only")
        try:
            jkt = thumbprint(body.jwk)
            svid = dev_identity.issue_svid(body.workload_id, jkt, settings.audience, body.ttl_seconds)
        except ValueError as exc:
            raise _error(422, "workload-id-invalid", str(exc)) from exc
        return {"svid": svid, "jkt": jkt}

    @app.post("/v1/tasks", status_code=201)
    def post_task(body: TaskRequest, session: DB, dpop: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        if not dpop:
            raise _error(401, "dpop-proof-invalid", "DPoP header required")
        try:
            issued = issue_task(
                session,
                settings,
                state.identity,
                state.signing_key,
                mandate=body.mandate,
                workload_credential=body.workload_credential,
                dpop_proof=dpop,
                config_digest=body.config_digest,
                request_url=url_for("/v1/tasks"),
            )
        except IssuanceDenied as exc:
            raise _error(403, exc.rule, str(exc), exc.corr_id) from exc
        return {
            "task_token": issued.task_token,
            "token_type": "DPoP",
            "expires_in": issued.expires_in,
            "corr_id": issued.corr_id,
        }

    @app.post("/v1/invoke")
    def post_invoke(
        body: InvokeRequest,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "DPoP" or not token or not dpop:
            raise _error(401, "task-token-invalid", "Authorization: DPoP <task token> and a DPoP proof are required")
        try:
            claims = verify_task_token(token, state.signing_key, settings)
        except TokenInvalid as exc:
            raise _error(401, exc.rule, str(exc)) from exc
        corr_id, agent_id = claims["corr_id"], claims["client_id"]
        common: dict[str, Any] = {
            "principal_sub": claims["sub"],
            "mandate_id": claims["mandate_id"],
            "depth": claims["depth"],
        }

        def refuse(status: int, rule: str, message: str) -> HTTPException:
            evidence.append(
                session,
                corr_id,
                "decision",
                agent_id,
                **common,
                decision={"result": "deny", "policy_version": ISSUER_CHECKS_VERSION, "rules_fired": [rule]},
            )
            session.commit()
            return _error(status, rule, message, corr_id)

        # Lock the task row: limit counters are read, decided on and updated in one transaction,
        # so concurrent calls cannot both spend the same remaining budget.
        task = session.get(TaskRow, corr_id, with_for_update=True)
        if task is None or task.token_jti != claims["jti"] or task.state != "active":
            raise refuse(401, "task-not-active", "the task for this token is not active")
        try:
            jkt = verify_proof(dpop, "POST", url_for("/v1/invoke"), settings.dpop_max_age_seconds, access_token=token)
        except DPoPError as exc:
            raise refuse(401, exc.rule, str(exc)) from exc
        if jkt != claims["cnf"]["jkt"] or jkt != task.jkt:
            raise refuse(401, "token-sender-mismatch", "DPoP key is not the key this task token is bound to")
        agent = session.get(AgentRow, agent_id)
        mandate_row = session.get(MandateRow, claims["mandate_id"])
        if agent is None or mandate_row is None or mandate_row.mandate_hash != claims["mandate_hash"]:
            raise refuse(401, "task-token-invalid", "token does not match an accepted mandate and registered agent")
        if agent.config_digest != claims["config_digest"] or agent.record["lifecycle_state"] != "approved":
            raise refuse(403, "agent-config-changed", "agent registration changed since the token was issued")

        tool = session.get(ToolRow, body.tool)
        # An unregistered tool is never in a mandate; the conservative attributes only matter if it were.
        invocation = Invocation(
            tool=body.tool,
            action=tool.action if tool else "unknown",
            args=body.args,
            impact_tier=tool.impact_tier if tool else 4,
            state_changing=tool.state_changing if tool else True,
            spend_arg=tool.spend_arg if tool else None,
        )
        args_digest = digest_of(body.args)
        action_record = {"tool": body.tool, "args_digest": args_digest, "args_redacted": redact(body.args)}
        counters = Counters(
            calls=task.calls,
            spend_cad=Decimal(task.spend_cents) / 100,
            state_changes=task.state_changes,
            tools_used=frozenset(task.tools_used),
        )
        decision = decide(mandate_row.mandate, agent.record, invocation, counters, {}, state.policy)
        # Evidence before effect (invariant 3): the call, the decision and, on allow, the exchange
        # are committed before the tool is contacted or the agent hears the outcome.
        evidence.append(session, corr_id, "tool_call", agent_id, **common, action=action_record)
        evidence.append(
            session, corr_id, "decision", agent_id, **common, action=action_record, decision=decision.as_evidence()
        )
        if decision.result != "allow" or tool is None:
            # Denied and escalated calls consume no limit.
            session.commit()
            content: dict[str, Any] = {"corr_id": corr_id, "decision": decision.as_evidence()}
            if decision.result == "escalate":
                content["message"] = "human approval required; the approval service arrives with milestone 3"
            return JSONResponse(status_code=403, content=content)
        task.calls += 1
        if invocation.state_changing:
            task.state_changes += 1
        if invocation.spend_arg is not None:
            amount = parse_amount(body.args.get(invocation.spend_arg))
            task.spend_cents += int((amount or Decimal(0)) * 100)
        task.tools_used = sorted({*task.tools_used, body.tool})
        tool_token, _ = mint_tool_token(
            state.signing_key, settings, claims, audience=tool.audience, action=tool.action, args_digest=args_digest
        )
        evidence.append(session, corr_id, "token_exchanged", agent_id, **common, action=action_record)
        session.commit()

        status, payload = _call_tool(state.tool_client, tool, tool_token, body.args)
        evidence.append(session, corr_id, "tool_result", agent_id, **common, action=action_record)
        session.commit()
        return JSONResponse(
            status_code=200 if status == "ok" else 502,
            content={"corr_id": corr_id, "decision": decision.as_evidence(), "tool_status": status, "result": payload},
        )

    @app.get("/v1/policies/{version}")
    def get_policy(version: str, session: DB, _: Admin) -> dict[str, Any]:
        row = session.get(PolicyVersionRow, version)
        if row is None:
            raise _error(404, "policy-version-unknown", version)
        return {"version": row.version, "name": row.name, "files": dict(row.files)}

    @app.get("/v1/evidence/{corr_id}")
    def get_evidence(corr_id: str, session: DB, _: Admin) -> dict[str, Any]:
        events = evidence.events_for(session, corr_id)
        if not events:
            raise _error(404, "correlation-unknown", corr_id)
        return {"corr_id": corr_id, "events": events}

    return app


def _record_policy_version(sessions: sessionmaker[Any], policy: Policy) -> None:
    """Store the policy text under its version before any decision can cite it."""
    with sessions() as session:
        if session.get(PolicyVersionRow, policy.version) is None:
            session.add(
                PolicyVersionRow(
                    version=policy.version, name=policy.name, files=policy.files, first_loaded_at=utc_now()
                )
            )
            try:
                session.commit()
            except IntegrityError:
                session.rollback()  # another gateway process recorded it first


def _call_tool(client: httpx.Client, tool: ToolRow, tool_token: str, args: dict[str, Any]) -> tuple[str, Any]:
    """Call a tool with its exchanged token. The task token is not available here by design."""
    try:
        response = client.post(
            tool.endpoint,
            json={"action": tool.action, "args": args},
            headers={"Authorization": f"Bearer {tool_token}"},
        )
    except httpx.HTTPError as exc:
        return "error", {"error": "tool-unreachable", "message": str(exc)}
    try:
        payload: Any = response.json()
    except ValueError:
        payload = {"error": "tool-response-not-json"}
    return ("ok" if response.is_success else "error"), payload
