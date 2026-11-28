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

import json
import logging
import secrets
import threading
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

import httpx2 as httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from joserfc.jwk import ECKey
from opentelemetry.trace import Tracer, TracerProvider
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from mandatary import __version__, evidence, replay
from mandatary.approvals import ApprovalSignatureError, signer_kid, verify_assertion
from mandatary.canonical import isoformat, utc_now
from mandatary.config import Settings
from mandatary.db import (
    AgentRow,
    ApproverRow,
    AttesterRow,
    Base,
    DelegationRow,
    MandateRow,
    PolicyVersionRow,
    PrincipalKeyRow,
    PrincipalRow,
    SigningKeyRow,
    TaskRow,
    ToolRow,
    make_engine,
    make_sessionmaker,
)
from mandatary.delegation import DelegationRefused, delegate, effective_counters
from mandatary.dpop import DPoPError, verify_proof
from mandatary.execution import Subject, action_record, aware, build_invocation, execute
from mandatary.exports import aibom, e23_inventory
from mandatary.forwarder import forward_once, ordered_events
from mandatary.identity import IdentityAdapter
from mandatary.identity.dev import DevIdentityAdapter
from mandatary.identity.oidc import EntraAdapter, OktaAdapter
from mandatary.identity.spiffe import SpiffeAdapter
from mandatary.issuer import (
    ISSUER_CHECKS_VERSION,
    IssuanceDenied,
    TokenInvalid,
    issue_task,
    verify_task_token,
)
from mandatary.keys import import_key, load_admin_token, load_signing_key, public_jwk, thumbprint
from mandatary.monitor import risk_signals
from mandatary.policy import Policy, decide, resolve_pack
from mandatary.registry import (
    RegistryError,
    approve_agent,
    enrol_agent,
    register_approver,
    register_attester,
    register_principal_key,
    register_tool,
    set_entitlement,
    update_config,
)
from mandatary.sealing import stored_seal
from mandatary.signoff import Signoff, SignoffError
from mandatary.telemetry import TRACER_NAME, default_provider, record_decision, task_span

logger = logging.getLogger(__name__)


@dataclass
class GatewayState:
    settings: Settings
    sessions: sessionmaker[Any]
    signing_key: ECKey
    admin_token: str
    identity: dict[str, IdentityAdapter]
    policy: Policy
    tool_client: httpx.Client
    signoff: Signoff
    tracer: Tracer
    siem_client: httpx.Client

    @property
    def tool_sender_key(self) -> ECKey:
        """The DPoP key tool tokens are bound to; generated per process, never persisted (ADR 0013)."""
        return self.signoff.tool_sender_key

    def forward_evidence_once(self) -> int:
        """Send one batch of unforwarded evidence to the SIEM. Returns how many were accepted."""
        with self.sessions() as session:
            return forward_once(session, self.settings, self.siem_client)

    def all_events(self) -> list[dict[str, Any]]:
        """Every evidence event, in write order."""
        with self.sessions() as session:
            return [dict(row.event) for row in ordered_events(session)]

    def sweep_expired_approvals(self) -> int:
        """Resolve every pending approval past its deadline to its fallback. Returns how many.

        Also forgets DPoP proofs that could no longer be fresh.
        """
        with self.sessions() as session:
            replay.purge(session, utc_now())
            return self.signoff.sweep(session)

    def sweep_expired_tasks(self) -> int:
        """End every active task whose token has expired, and seal it (ADR 0013). Returns how many."""
        with self.sessions() as session:
            return self.signoff.expire_tasks(session)


def _error(status: int, rule: str, message: str, corr_id: str | None = None) -> HTTPException:
    detail: dict[str, Any] = {"error": rule, "message": message}
    if corr_id:
        detail["corr_id"] = corr_id
    return HTTPException(status_code=status, detail=detail)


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
    # A registered attester's signed statement of the configuration the agent runs (ADR 0006).
    config_attestation: str | None = None


MODEL_CHECKS_VERSION = "model-checks@m7"
DIGEST = r"^sha256:[a-f0-9]{64}$"


class ModelCallReport(BaseModel):
    """A model invocation as the runtime saw it: who served it and the digests of what went in and out."""

    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    input_digest: str = Field(pattern=DIGEST)
    output_digest: str = Field(pattern=DIGEST)


class CloseRequest(BaseModel):
    summary: str | None = Field(default=None, max_length=2000)


class AttesterRegistration(BaseModel):
    name: str = Field(min_length=1)
    jwk: dict[str, Any]


class ConfigChange(BaseModel):
    config: dict[str, Any]
    what: str = Field(min_length=1, max_length=1000)


class AgentApproval(BaseModel):
    approved_by: str = Field(min_length=1)


class InvokeRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    # The agent's stated reason, shown to an approver if the call escalates. Never a credential.
    rationale: str | None = Field(default=None, max_length=4000)


class DelegationRequest(BaseModel):
    # The child mandate the parent asks for. The gateway fills in principal, parent, ids and dates.
    mandate: dict[str, Any]


class ApproverRegistration(BaseModel):
    sub: str = Field(min_length=1)
    display_name: str = Field(min_length=1)
    max_tier: int = Field(ge=3, le=4, strict=True)
    jwk: dict[str, Any]


class SignedDecision(BaseModel):
    signature: str


class KillRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)
    signature: str | None = None


class ToolRegistration(BaseModel):
    tool_id: str
    audience: str
    action: str
    endpoint: str
    impact_tier: int = Field(default=1, ge=1, le=4, strict=True)
    state_changing: bool = False
    spend_arg: str | None = Field(default=None, min_length=1)


class EntitlementLimits(BaseModel):
    """Ceilings on a mandate's cumulative limits. A ceiling that is set must be met by the mandate."""

    model_config = ConfigDict(extra="forbid")
    max_calls: int | None = Field(default=None, ge=0, strict=True)
    max_spend_cad: int | float | None = Field(default=None, ge=0)
    max_state_changes: int | None = Field(default=None, ge=0, strict=True)


class Entitlement(BaseModel):
    """The most any mandate a principal signs may grant (whitepaper 5.2, ADR 0011)."""

    model_config = ConfigDict(extra="forbid")
    tools: list[str] = Field(min_length=1)
    limits: EntitlementLimits | None = None

    def stored(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tools": sorted(set(self.tools))}
        limits = self.limits.model_dump(exclude_none=True) if self.limits else {}
        if limits:
            out["limits"] = limits
        return out


class PrincipalRegistration(BaseModel):
    sub: str
    idp: str
    jwk: dict[str, Any]
    entitlement: Entitlement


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
    clock: Callable[[], datetime] = utc_now,
    identity_http: httpx.Client | None = None,
    tracer_provider: TracerProvider | None = None,
    siem_client: httpx.Client | None = None,
) -> FastAPI:
    settings = settings or Settings()
    engine = engine or make_engine(settings.database_url)
    # Postgres is migrated by Alembic; SQLite (unit tests, quick local runs) is created directly.
    if create_tables if create_tables is not None else engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)
    dev_identity = DevIdentityAdapter.from_dir(settings.dev_key_dir)
    identities = build_identity_adapters(settings, dev_identity, identity_http or httpx.Client(timeout=10.0))
    policy = resolve_pack(settings.policy_pack)
    _record_policy_version(make_sessionmaker(engine), policy)
    signing_key = load_signing_key(settings.signing_key, settings.dev_key_dir)
    record_signing_key(make_sessionmaker(engine), signing_key)
    tracer = (tracer_provider or default_provider()).get_tracer(TRACER_NAME)
    tools_http = tool_client or httpx.Client(timeout=settings.tool_timeout_seconds)
    state = GatewayState(
        settings=settings,
        sessions=make_sessionmaker(engine),
        signing_key=signing_key,
        admin_token=load_admin_token(settings.admin_token, settings.dev_key_dir),
        identity=identities,
        policy=policy,
        tool_client=tools_http,
        signoff=Signoff(settings, signing_key, policy, tools_http, clock, tracer),
        tracer=tracer,
        siem_client=siem_client or httpx.Client(timeout=10.0),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        stop = threading.Event()

        def sweep_forever() -> None:
            while not stop.wait(settings.approval_sweep_seconds):
                try:
                    state.sweep_expired_approvals()
                    state.sweep_expired_tasks()
                except Exception:  # keep sweeping; the next pass retries
                    logger.exception("approval and task expiry sweep failed")

        def forward_forever() -> None:
            while not stop.wait(settings.siem_interval_seconds):
                try:
                    while state.forward_evidence_once():
                        pass
                except Exception:  # keep forwarding; the next pass retries
                    logger.exception("SIEM forwarding failed")

        sweeper = threading.Thread(target=sweep_forever, name="approval-sweeper", daemon=True)
        if settings.approval_sweep_seconds > 0:
            sweeper.start()
        if settings.siem_url:
            threading.Thread(target=forward_forever, name="siem-forwarder", daemon=True).start()
        yield
        stop.set()

    app = FastAPI(title="Mandatary gateway", version=__version__, lifespan=lifespan)
    app.state.gateway = state
    console = console_dir(settings)
    if console is not None:
        app.mount("/console", StaticFiles(directory=console, html=True), name="console")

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
        """The active signing key only: what tools and token validators trust."""
        return {"keys": [{**public_jwk(state.signing_key), "alg": "ES256", "use": "sig"}]}

    @app.get("/.well-known/mandatary-evidence-keys.json")
    def evidence_keys(session: DB) -> dict[str, Any]:
        """Every key the gateway has signed with, so evidence signed before a rotation verifies."""
        return {"keys": signing_key_history(session, state.signing_key)}

    @app.post("/v1/agents", status_code=201)
    def post_agent(record: dict[str, Any], session: DB, actor: Admin) -> dict[str, Any]:
        try:
            stored, corr_id = enrol_agent(session, record, actor)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"agent": stored, "corr_id": corr_id}

    @app.post("/v1/agents/{agent_id:path}/config")
    def post_agent_config(agent_id: str, body: ConfigChange, session: DB, actor: Admin) -> dict[str, Any]:
        """Register a changed configuration: lineage, suspension, and revocation of running tasks."""
        try:
            record, corr_id = update_config(session, agent_id, body.config, body.what, actor)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        running = session.scalars(
            select(TaskRow.corr_id).where(TaskRow.agent_id == agent_id, TaskRow.state == "active")
        ).all()
        revoked = 0
        for task_corr in running:
            try:
                state.signoff.kill(session, task_corr, "agent configuration changed", None, admin=True)
                revoked += 1
            except SignoffError:  # already killed by an ancestor's cascade
                session.rollback()
        return {**record, "corr_id": corr_id, "tasks_revoked": revoked}

    @app.post("/v1/agents/{agent_id:path}/approve")
    def post_agent_approval(agent_id: str, body: AgentApproval, session: DB, _: Admin) -> dict[str, Any]:
        try:
            record, corr_id = approve_agent(session, agent_id, body.approved_by)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {**record, "corr_id": corr_id}

    @app.get("/v1/agents/{agent_id:path}")
    def get_agent(agent_id: str, session: DB, _: Admin) -> dict[str, Any]:
        row = session.get(AgentRow, agent_id)
        if row is None:
            raise _error(404, "agent-not-registered", agent_id)
        return dict(row.record)

    @app.post("/v1/tools", status_code=201)
    def post_tool(body: ToolRegistration, session: DB, actor: Admin) -> dict[str, Any]:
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
                actor=actor,
                gateway=settings.issuer,
            )
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return body.model_dump()

    @app.post("/v1/principals", status_code=201)
    def post_principal(body: PrincipalRegistration, session: DB, actor: Admin) -> dict[str, Any]:
        try:
            kid = register_principal_key(
                session,
                body.sub,
                body.idp,
                body.jwk,
                body.entitlement.stored(),
                actor=actor,
                gateway=settings.issuer,
            )
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"kid": kid, "sub": body.sub, "idp": body.idp, "entitlement": body.entitlement.stored()}

    @app.put("/v1/principals/{sub}/entitlement")
    def put_entitlement(sub: str, body: Entitlement, session: DB, actor: Admin) -> dict[str, Any]:
        try:
            return set_entitlement(session, sub, body.stored(), actor=actor, gateway=settings.issuer)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc

    @app.get("/v1/principals")
    def list_principals(session: DB, _: Admin) -> dict[str, Any]:
        """Every principal key ever registered, so mandates and principal kills can be verified,
        with the entitlement of the principal it belongs to."""
        entitlements = {p.sub: p.entitlement for p in session.scalars(select(PrincipalRow))}
        rows = session.scalars(select(PrincipalKeyRow).order_by(PrincipalKeyRow.created_at))
        return {
            "principals": [
                {"kid": r.kid, "sub": r.sub, "idp": r.idp, "jwk": r.jwk, "entitlement": entitlements.get(r.sub)}
                for r in rows
            ]
        }

    @app.post("/v1/attesters", status_code=201)
    def post_attester(body: AttesterRegistration, session: DB, actor: Admin) -> dict[str, Any]:
        try:
            kid = register_attester(session, body.name, body.jwk, actor=actor, gateway=settings.issuer)
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"kid": kid, "name": body.name}

    @app.get("/v1/attesters")
    def list_attesters(session: DB, _: Admin) -> dict[str, Any]:
        rows = session.scalars(select(AttesterRow).order_by(AttesterRow.created_at))
        return {"attesters": [{"kid": r.kid, "name": r.name, "jwk": r.jwk} for r in rows]}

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
        # A missing proof is refused by the issuer like any invalid one, so it is recorded (ADR 0013).
        corr_id = str(uuid.uuid4())
        parent_mandate = body.mandate.get("parent_mandate_id") if isinstance(body.mandate, dict) else None
        delegation = session.get(DelegationRow, body.mandate.get("mandate_id")) if parent_mandate else None
        with task_span(
            state.tracer,
            "mandatary.task.issue",
            corr_id,
            {"mandatary.agent_id": str(body.mandate.get("agent_id", ""))},
            delegation.parent_corr_id if delegation else None,
        ) as span:
            try:
                issued = issue_task(
                    session,
                    settings,
                    state.identity,
                    state.signing_key,
                    mandate=body.mandate,
                    workload_credential=body.workload_credential,
                    dpop_proof=dpop or "",
                    config_digest=body.config_digest,
                    request_url=url_for("/v1/tasks"),
                    approval_policies=state.policy.approval_policies.keys(),
                    config_attestation=body.config_attestation,
                    corr_id=corr_id,
                )
            except IssuanceDenied as exc:
                span.set_attribute("mandatary.decision", "deny")
                span.set_attribute("mandatary.rules_fired", exc.rule)
                raise _error(403, exc.rule, str(exc), exc.corr_id) from exc
        return {
            "task_token": issued.task_token,
            "token_type": "DPoP",
            "expires_in": issued.expires_in,
            "corr_id": issued.corr_id,
        }

    def authenticate_agent(
        session: Session, authorization: str | None, dpop: str | None, method: str, path: str, *, active: bool
    ) -> tuple[dict[str, Any], TaskRow, Callable[[int, str, str], HTTPException]]:
        """Verify the task token and its DPoP proof; return the claims, the locked task and a refuser.

        Refusals after the token verifies are recorded in the task's correlation (ADR 0001).
        """
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "DPoP" or not token or not dpop:
            raise _error(401, "task-token-invalid", "Authorization: DPoP <task token> and a DPoP proof are required")
        try:
            claims = verify_task_token(token, state.signing_key, settings)
        except TokenInvalid as exc:
            raise _error(401, exc.rule, str(exc)) from exc
        subject = Subject(claims["corr_id"], claims["client_id"], claims["sub"], claims["mandate_id"], claims["depth"])

        def refuse(status: int, rule: str, message: str) -> HTTPException:
            evidence.append(
                session,
                subject.corr_id,
                "decision",
                subject.agent_id,
                **subject.common(),
                decision={"result": "deny", "policy_version": ISSUER_CHECKS_VERSION, "rules_fired": [rule]},
            )
            session.commit()
            return _error(status, rule, message, subject.corr_id)

        # Lock the task row: limit counters are read, decided on and updated in one transaction,
        # so concurrent calls cannot both spend the same remaining budget.
        task = session.get(TaskRow, subject.corr_id, with_for_update=True)
        if task is None or task.token_jti != claims["jti"] or (active and task.state != "active"):
            raise refuse(401, "task-not-active", "the task for this token is not active")
        try:
            jkt = verify_proof(dpop, method, url_for(path), settings.dpop_max_age_seconds, access_token=token)
        except DPoPError as exc:
            raise refuse(401, exc.rule, str(exc)) from exc
        if jkt != claims["cnf"]["jkt"] or jkt != task.jkt:
            raise refuse(401, "token-sender-mismatch", "DPoP key is not the key this task token is bound to")
        if not replay.remember(session, dpop, jkt, utc_now(), settings.dpop_max_age_seconds):
            raise refuse(401, "dpop-proof-replayed", "this DPoP proof has already been used")
        return claims, task, refuse

    @app.post("/v1/invoke")
    def post_invoke(
        body: InvokeRequest,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        claims, task, refuse = authenticate_agent(session, authorization, dpop, "POST", "/v1/invoke", active=True)
        subject = Subject(claims["corr_id"], claims["client_id"], claims["sub"], claims["mandate_id"], claims["depth"])
        agent = session.get(AgentRow, subject.agent_id)
        mandate_row = session.get(MandateRow, subject.mandate_id)
        if agent is None or mandate_row is None or mandate_row.mandate_hash != claims["mandate_hash"]:
            raise refuse(401, "task-token-invalid", "token does not match an accepted mandate and registered agent")
        if agent.config_digest != claims["config_digest"] or agent.record["lifecycle_state"] != "approved":
            raise refuse(403, "agent-config-changed", "agent registration changed since the token was issued")

        with task_span(
            state.tracer, "mandatary.invoke", subject.corr_id, {"mandatary.tool": body.tool}, task.parent_corr_id
        ) as span:
            response = invoke_authorized(session, body, subject, task, agent, mandate_row)
            record_decision(span, json.loads(bytes(response.body))["decision"])
            return response

    def invoke_authorized(
        session: Session, body: InvokeRequest, subject: Subject, task: TaskRow, agent: AgentRow, mandate_row: MandateRow
    ) -> JSONResponse:
        """Decide and carry out an authenticated invocation."""
        tool = session.get(ToolRow, body.tool)
        invocation = build_invocation(body.tool, tool, body.args)
        record = action_record(body.tool, body.args)
        counters = effective_counters(session, task)  # own use plus what is reserved for subagents
        signals = risk_signals(session, settings, task, utc_now(), body.tool)
        decision = decide(mandate_row.mandate, agent.record, invocation, counters, signals, state.policy)
        # Evidence before effect (invariant 3): the call and its decision are recorded before the
        # tool is contacted, the call is suspended, or the agent hears the outcome.
        evidence.append(session, subject.corr_id, "tool_call", subject.agent_id, **subject.common(), action=record)
        evidence.append(
            session,
            subject.corr_id,
            "decision",
            subject.agent_id,
            **subject.common(),
            action=record,
            decision=decision.as_evidence(),
        )
        content: dict[str, Any] = {"corr_id": subject.corr_id, "decision": decision.as_evidence()}
        if decision.result == "escalate" and tool is not None:
            approval = state.signoff.open(
                session,
                subject=subject,
                mandate=mandate_row.mandate,
                invocation=invocation,
                decision=decision,
                rationale=body.rationale,
            )
            session.commit()
            return JSONResponse(status_code=202, content=state.signoff.outcome(approval))
        if decision.result != "allow" or tool is None:
            session.commit()  # denied calls consume no limit
            return JSONResponse(status_code=403, content=content)
        status, payload = execute(
            session,
            settings=settings,
            signing_key=state.signing_key,
            sender_key=state.tool_sender_key,
            tool_client=state.tool_client,
            subject=subject,
            task=task,
            tool=tool,
            invocation=invocation,
            tracer=state.tracer,
        )
        return JSONResponse(
            status_code=200 if status == "ok" else 502,
            content={**content, "tool_status": status, "result": payload},
        )

    @app.post("/v1/model-calls", status_code=201)
    def post_model_call(
        body: ModelCallReport,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """The runtime reports a model invocation by digest (ADR 0008). Only the registered model."""
        claims, task, _ = authenticate_agent(session, authorization, dpop, "POST", "/v1/model-calls", active=True)
        subject = Subject(claims["corr_id"], claims["client_id"], claims["sub"], claims["mandate_id"], claims["depth"])
        agent = session.get(AgentRow, subject.agent_id)
        assert agent is not None
        model_io = body.model_dump()
        registered = agent.record["config"]["model"]
        with task_span(
            state.tracer,
            "mandatary.model.call",
            subject.corr_id,
            {"mandatary.model": f"{body.provider}/{body.model}"},
            task.parent_corr_id,
        ) as span:
            if (body.provider, body.model) != (registered["provider"], registered["id"]):
                refusal = {
                    "result": "deny",
                    "policy_version": MODEL_CHECKS_VERSION,
                    "rules_fired": ["model-not-in-configuration"],
                }
                evidence.append(
                    session,
                    subject.corr_id,
                    "decision",
                    subject.agent_id,
                    **subject.common(),
                    model_io=model_io,
                    decision=refusal,
                )
                session.commit()
                record_decision(span, refusal)
                raise _error(
                    403,
                    "model-not-in-configuration",
                    "the agent's approved configuration names a different model",
                    subject.corr_id,
                )
            event = evidence.append(
                session, subject.corr_id, "model_call", subject.agent_id, **subject.common(), model_io=model_io
            )
            session.commit()
        return {"corr_id": subject.corr_id, "event_id": event["event_id"]}

    @app.post("/v1/delegations", status_code=201)
    def post_delegation(
        body: DelegationRequest,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """A parent agent asks for an attenuated mandate for a subagent (invariant 5, ADR 0005)."""
        claims, task, refuse = authenticate_agent(session, authorization, dpop, "POST", "/v1/delegations", active=True)
        mandate_row = session.get(MandateRow, claims["mandate_id"])
        if mandate_row is None or mandate_row.mandate_hash != claims["mandate_hash"]:
            raise refuse(401, "task-token-invalid", "token does not match an accepted mandate")
        try:
            child, reserved = delegate(
                session,
                settings=settings,
                signing_key=state.signing_key,
                approval_policies=set(state.policy.approval_policies),
                parent_task=task,
                parent_mandate=mandate_row.mandate,
                request=body.mandate,
            )
        except DelegationRefused as exc:
            raise _error(403, exc.rule, str(exc), task.corr_id) from exc
        return {
            "mandate": child,
            "reserved": {
                "calls": reserved.calls,
                "spend_cad": f"{reserved.spend_cents / 100:.2f}",
                "state_changes": reserved.state_changes,
            },
        }

    @app.get("/v1/invoke/{approval_id}")
    def get_invoke(
        approval_id: str,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """The agent polls a suspended call. Its own task's approvals only."""
        claims, _, refuse = authenticate_agent(
            session, authorization, dpop, "GET", f"/v1/invoke/{approval_id}", active=False
        )
        try:
            row = state.signoff.lock(session, approval_id)
        except SignoffError as exc:
            raise refuse(exc.status, exc.rule, str(exc)) from exc
        if row.corr_id != claims["corr_id"]:
            raise refuse(404, "approval-unknown", approval_id)
        session.commit()
        return state.signoff.outcome(row)

    def approver_from(session: Session, authorization: str | None) -> ApproverRow:
        scheme, _, assertion = (authorization or "").partition(" ")
        if scheme != "Bearer" or not assertion:
            raise _error(401, "approver-unauthenticated", "an approver assertion is required")
        try:
            approver = session.get(ApproverRow, signer_kid(assertion))
            if approver is None:
                raise ApprovalSignatureError("approver-unauthenticated", "the key is not a registered approver's")
            verify_assertion(assertion, import_key(approver.jwk), approver.sub, settings.issuer)
        except ApprovalSignatureError as exc:
            raise _error(401, exc.rule, str(exc)) from exc
        return approver

    @app.post("/v1/approvers", status_code=201)
    def post_approver(body: ApproverRegistration, session: DB, actor: Admin) -> dict[str, Any]:
        try:
            kid = register_approver(
                session,
                body.sub,
                body.display_name,
                body.max_tier,
                body.jwk,
                actor=actor,
                gateway=settings.issuer,
            )
        except RegistryError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        return {"kid": kid, "sub": body.sub, "max_tier": body.max_tier}

    @app.get("/v1/approvers")
    def list_approvers(session: DB, _: Admin) -> dict[str, Any]:
        """Every approver key ever registered, so any recorded approval can be verified."""
        rows = session.scalars(select(ApproverRow).order_by(ApproverRow.created_at))
        return {
            "approvers": [
                {"kid": r.kid, "sub": r.sub, "display_name": r.display_name, "max_tier": r.max_tier, "jwk": r.jwk}
                for r in rows
            ]
        }

    @app.get("/v1/approvals")
    def get_approvals(session: DB, authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        approver = approver_from(session, authorization)
        return {"approvals": state.signoff.queue(session, approver)}

    @app.get("/v1/approvals/{approval_id}")
    def get_approval(
        approval_id: str, session: DB, authorization: Annotated[str | None, Header()] = None
    ) -> dict[str, Any]:
        approver = approver_from(session, authorization)
        try:
            row = state.signoff.lock(session, approval_id)
        except SignoffError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc
        session.commit()
        if approver.max_tier < row.min_approver_tier:
            raise _error(403, "approver-tier-insufficient", "this approval is routed to a higher tier")
        return state.signoff.entry(session, row, with_evidence=True)

    @app.post("/v1/approvals/{approval_id}/decision")
    def post_decision(approval_id: str, body: SignedDecision, session: DB) -> dict[str, Any]:
        """Resolve an approval. The signature is the credential: only a registered approver's key works."""
        try:
            return state.signoff.decide(session, approval_id, body.signature)
        except SignoffError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc

    @app.post("/v1/tasks/{corr_id}/kill")
    def post_kill(
        corr_id: str, body: KillRequest, session: DB, authorization: Annotated[str | None, Header()] = None
    ) -> dict[str, Any]:
        """Revoke a running task (invariant 7): the admin, or an approver's signed kill."""
        expected = f"Bearer {state.admin_token}"
        admin = authorization is not None and secrets.compare_digest(authorization.encode(), expected.encode())
        try:
            return state.signoff.kill(session, corr_id, body.reason, body.signature, admin)
        except SignoffError as exc:
            raise _error(exc.status, exc.rule, str(exc)) from exc

    @app.get("/v1/policies/{version}")
    def get_policy(version: str, session: DB, _: Admin) -> dict[str, Any]:
        row = session.get(PolicyVersionRow, version)
        if row is None:
            raise _error(404, "policy-version-unknown", version)
        return {"version": row.version, "name": row.name, "files": dict(row.files)}

    @app.post("/v1/tasks/{corr_id}/close")
    def post_close(
        corr_id: str,
        body: CloseRequest,
        session: DB,
        authorization: Annotated[str | None, Header()] = None,
        dpop: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """The agent ends its own task; the gateway records it and seals the chain (ADR 0007)."""
        claims, task, refuse = authenticate_agent(
            session, authorization, dpop, "POST", f"/v1/tasks/{corr_id}/close", active=True
        )
        if claims["corr_id"] != corr_id:
            raise refuse(403, "task-token-invalid", "a task token can close only its own task")
        with task_span(state.tracer, "mandatary.task.close", corr_id, None, task.parent_corr_id):
            try:
                return state.signoff.close(session, task, body.summary)
            except SignoffError as exc:
                raise _error(exc.status, exc.rule, str(exc), corr_id) from exc

    @app.get("/v1/evidence/{corr_id}/seal")
    def get_seal(corr_id: str, session: DB, _: Admin) -> dict[str, Any]:
        token = stored_seal(session, corr_id)
        if token is None:
            raise _error(404, "not-sealed", f"{corr_id} has no seal: the task is still running")
        return {"corr_id": corr_id, "seal": token}

    @app.get("/v1/evidence/{corr_id}/export")
    def get_export(corr_id: str, session: DB, _: Admin) -> dict[str, Any]:
        """Everything needed to verify a task offline: events, seal and the trusted keys now."""
        events = evidence.events_for(session, corr_id)
        if not events:
            raise _error(404, "correlation-unknown", corr_id)
        return {
            "corr_id": corr_id,
            "exported_at": isoformat(utc_now()),
            "events": events,
            "seal": stored_seal(session, corr_id),
            "keys": {
                "approvers": list_approvers(session, "admin")["approvers"],
                "principals": list_principals(session, "admin")["principals"],
                "evidence_keys": {"keys": signing_key_history(session, state.signing_key)},
            },
        }

    @app.get("/v1/exports/e23-inventory")
    def get_e23(session: DB, _: Admin) -> dict[str, Any]:
        return e23_inventory(session, settings, state.policy)

    @app.get("/v1/exports/aibom/{agent_id:path}")
    def get_aibom(agent_id: str, session: DB, _: Admin) -> dict[str, Any]:
        document = aibom(session, settings, state.policy, agent_id)
        if document is None:
            raise _error(404, "agent-not-registered", agent_id)
        return document

    @app.get("/v1/evidence/{corr_id}")
    def get_evidence(corr_id: str, session: DB, _: Admin) -> dict[str, Any]:
        events = evidence.events_for(session, corr_id)
        if not events:
            raise _error(404, "correlation-unknown", corr_id)
        return {"corr_id": corr_id, "events": events}

    return app


def build_identity_adapters(
    settings: Settings, dev: DevIdentityAdapter, http: httpx.Client
) -> dict[str, IdentityAdapter]:
    """The workload identity adapters this gateway accepts, keyed by agent record identity type."""
    enabled = {name.strip() for name in settings.identity_adapters.split(",") if name.strip()}
    unknown = enabled - {"dev", "spiffe", "entra-fic", "okta"}
    if unknown:
        raise ValueError(f"unknown identity adapters: {sorted(unknown)}")
    adapters: dict[str, IdentityAdapter] = {}
    if "dev" in enabled:
        adapters["dev"] = dev
    if "spiffe" in enabled:
        if not settings.spiffe_trust_domain or not settings.spiffe_bundle_url:
            raise ValueError("the spiffe adapter needs MANDATARY_SPIFFE_TRUST_DOMAIN and MANDATARY_SPIFFE_BUNDLE_URL")
        adapters["spiffe"] = SpiffeAdapter(settings.spiffe_trust_domain, settings.spiffe_bundle_url, http)
    if "entra-fic" in enabled:
        if not settings.entra_tenant_id or not settings.entra_audience:
            raise ValueError("the entra-fic adapter needs MANDATARY_ENTRA_TENANT_ID and MANDATARY_ENTRA_AUDIENCE")
        adapters["entra-fic"] = EntraAdapter(
            settings.entra_authority,
            settings.entra_tenant_id,
            settings.entra_audience,
            http,
            settings.workload_token_max_age_seconds,
        )
    if "okta" in enabled:
        if not settings.okta_issuer or not settings.okta_audience:
            raise ValueError("the okta adapter needs MANDATARY_OKTA_ISSUER and MANDATARY_OKTA_AUDIENCE")
        adapters["okta"] = OktaAdapter(
            settings.okta_issuer, settings.okta_audience, http, settings.workload_token_max_age_seconds
        )
    return adapters


def record_signing_key(sessions: sessionmaker[Any], key: ECKey) -> None:
    """Record the key now signing; retire any other active key. Public parts only."""
    with sessions() as session:
        if session.get(SigningKeyRow, key.kid) is None:
            now = utc_now()
            for row in session.scalars(select(SigningKeyRow).where(SigningKeyRow.retired_at.is_(None))):
                row.retired_at = now
            session.add(SigningKeyRow(kid=str(key.kid), jwk=public_jwk(key), active_from=now, retired_at=None))
            try:
                session.commit()
            except IntegrityError:
                session.rollback()  # another gateway process recorded it first


def signing_key_history(session: Session, active: ECKey) -> list[dict[str, Any]]:
    rows = session.scalars(select(SigningKeyRow).order_by(SigningKeyRow.active_from))
    return [
        {
            **row.jwk,
            "alg": "ES256",
            "use": "sig",
            "status": "active" if row.kid == active.kid else "retired",
            "active_from": isoformat(aware(row.active_from)),
            "retired_at": isoformat(aware(row.retired_at)) if row.retired_at else None,
        }
        for row in rows
    ]


def console_dir(settings: Settings) -> Path | None:
    """The built console (console/dist), if present. The gateway serves it at /console."""
    if settings.console_dir is not None:
        return settings.console_dir if settings.console_dir.is_dir() else None
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "console" / "dist"
        if (candidate / "index.html").is_file():
            return candidate
    return None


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
