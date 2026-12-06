FROM python:3.12.13-slim
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:0.8.8 /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable
USER 10000:10000
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
ENTRYPOINT ["/app/.venv/bin/python", "-m", "straightjacket_agent_swarm"]
