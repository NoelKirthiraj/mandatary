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
"""OpenTelemetry traces linked to the evidence log by correlation identifier (ADR 0007).

Every span the gateway emits for a task is placed in one trace whose 128-bit trace id is the
task's correlation identifier, so the trace and the evidence chain are found by the same id. A
subagent's trace is its own and links to its parent's. Spans carry decisions, rule ids and tool
names, never argument values or credentials.

Export is configured with the standard OpenTelemetry environment (OTEL_EXPORTER_OTLP_ENDPOINT
and friends); without it, tracing is a no-op.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.trace import Link, NonRecordingSpan, Span, SpanContext, TraceFlags, Tracer, TracerProvider

TRACER_NAME = "mandatary"


def default_provider() -> TracerProvider:
    """An OTLP exporter if the standard environment names an endpoint; otherwise the global provider."""
    if not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") and not os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"):
        return trace.get_tracer_provider()
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider as SdkTracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = SdkTracerProvider(resource=Resource.create({"service.name": "mandatary-gateway"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    return provider


def task_context(corr_id: str) -> SpanContext:
    """A remote parent whose trace id is the correlation identifier."""
    ident = uuid.UUID(corr_id).int
    span_id = (ident & 0xFFFFFFFFFFFFFFFF) or 1
    return SpanContext(trace_id=ident, span_id=span_id, is_remote=True, trace_flags=TraceFlags(TraceFlags.SAMPLED))


@contextmanager
def task_span(
    tracer: Tracer, name: str, corr_id: str, attributes: dict[str, Any] | None = None, parent_corr_id: str | None = None
) -> Iterator[Span]:
    """A span in ``corr_id``'s trace, linked to ``parent_corr_id``'s trace for a subagent."""
    parent = trace.set_span_in_context(NonRecordingSpan(task_context(corr_id)))
    links = [Link(task_context(parent_corr_id))] if parent_corr_id else []
    base = {"mandatary.corr_id": corr_id, **({"mandatary.parent_corr_id": parent_corr_id} if parent_corr_id else {})}
    with tracer.start_as_current_span(
        name, context=parent, links=links, attributes={**base, **(attributes or {})}
    ) as span:
        yield span


def record_decision(span: Span, decision: dict[str, Any]) -> None:
    span.set_attribute("mandatary.decision", str(decision["result"]))
    span.set_attribute("mandatary.rules_fired", ",".join(decision["rules_fired"]))
    span.set_attribute("mandatary.policy_version", str(decision["policy_version"]))
