# Workload companion

A trusted-localhost FastAPI/SQLite app for the workload lab, with a vanilla
JavaScript UI and locally built CSS. It consumes independent runtime, network
and sandbox-control interfaces; it does not own their collection or lifecycle.

## Run

From the repository root, with mise installed:

```sh
mise trust companions/workload/mise.live.toml
mise run companion-setup
mise run companion
```

Open **http://127.0.0.1:8000**. [Usage and safety](COMPANION.md).
The [processing companion](../processing/README.md) is a different
app, normally on :8001, with its own engine connection.

## Develop

Follow [AGENTS.md](AGENTS.md) and [architecture maintenance](ARCHITECTURE.md).
Keep the companion environment separate from Pulumi and the other projects.

```sh
mise run companion-check
mise run companion-browser
# If the browser is missing:
mise exec -- uv run --project companions/workload --locked playwright install chromium
```

Frontend tooling is in `package.json`:

```sh
npm --prefix companions/workload ci
npm --prefix companions/workload run build:css
npm --prefix companions/workload run check:format
```

Edit `frontend/styles.css`, not generated `static/style.css`.
Tests use fake contexts and temporary databases, never personal credentials.
Preserve ignored `.data/`, local edits and additive migrations.
[Remaining work](TODO.md).
