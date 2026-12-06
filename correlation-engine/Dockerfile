FROM ghcr.io/astral-sh/uv:0.8.8 AS uv
FROM python:3.12.13-slim
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY LICENSE LICENSE-MIT /app/
COPY runtime-telemetry /app/runtime-telemetry
COPY correlation-engine /app/correlation-engine
RUN uv sync --project correlation-engine --locked --no-dev --no-editable
ENV PATH="/app/correlation-engine/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["straightjacket-engine"]
