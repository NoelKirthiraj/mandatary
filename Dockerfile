# Copyright 2026 Noel Kirthiraj
# SPDX-License-Identifier: Apache-2.0
FROM node:26-slim AS console
WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console ./
RUN npm run build

FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY schemas ./schemas
COPY policies ./policies
COPY alembic ./alembic
COPY alembic.ini ./
COPY examples/__init__.py ./examples/__init__.py
COPY examples/demo_tools ./examples/demo_tools
COPY examples/mock_idp ./examples/mock_idp
COPY --from=console /console/dist ./console/dist
RUN uv sync --frozen --no-dev \
 && useradd --system --uid 10001 --no-create-home mandatary \
 && mkdir -p /var/lib/mandatary /demo \
 && chown mandatary /var/lib/mandatary /demo

ENV PATH="/app/.venv/bin:$PATH" PYTHONPATH=/app MANDATARY_DEV_KEY_DIR=/var/lib/mandatary
USER mandatary
EXPOSE 8080
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn mandatary.gateway:create_app --factory --host 0.0.0.0 --port 8080"]
