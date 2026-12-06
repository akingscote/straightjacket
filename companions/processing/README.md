# Processing companion

A separate localhost app for **one explicitly configured processing engine**.
The workload companion remains at `http://127.0.0.1:8000`; this app defaults to
`http://127.0.0.1:8001`. Neither app's selection or browser state controls the other.
No code, database or credentials are imported from `companions/workload/`.

## Run

From the repository root:

```sh
mise run engine-console-setup
mise run engine-tools
mise run engine-console
```

Before the first run, copy `connection.example.json` to the ignored
`companions/processing/.data/connection.json` and fill in the **existing engine's** display
name, explicit context, private kubeconfig path and verified `kube-system`
Namespace UID. Relative kubeconfig paths are resolved beside the connection file,
never through the terminal's default kubeconfig. Keep this file and credentials
private. It contains no signing keys or Grafana passwords.

The existing engine's UID is exported as `engine_cluster_uid` by its independent
Pulumi stack. Use existing isolated user credentials; do not initialize another
stack, replace credentials or run `bootstrap-secrets` merely to start this app.
The launcher fails visibly if configuration is missing or invalid.

For another local port or explicitly selected configuration:

```sh
mise run engine-console -- --port 8002 --connection-file /absolute/path/connection.json
```

The server always binds `127.0.0.1`. It trusts the localhost user and must not be
exposed publicly. `mise` resolves the engine's pinned tools without installing
anything implicitly. A missing tool or expired Azure credential is an error,
not a reason to fall back to another context.

## Use

Opening this app verifies its configured engine's API URL, TLS and Namespace UID,
then checks `engine-config` against that identity. The header reports the actual
connection state. There is no workload-cluster picker.

The compact navbar matches the workload companion's styling without its logo.
The title dropdown contains **Straightjacket Companion**, opening the workload app
in a new tab without changing either connection. Engine status and connection
controls remain on the right; the processing app's navigation stays local to Signals.

The network-readiness notice separately checks Calico/Tigera controller generations,
desired/updated/ready/available counts and the engine's exact Kubernetes API
egress addresses. Missing controllers, partial rollouts and stale endpoint IPs
remain visible even if engine counts can be read. AKS stop/start can change the
API endpoint: reconcile only the freshly verified exact addresses in the private
release after review. The console never changes networking. Ready controllers
are not proof of traffic enforcement; an allow/deny test is still required.

- **Logs and events** shows received/searchable/waiting counts for eight sources.
  Recorded telemetry and test replays remain separate. Allow the temporary read
  connection, then choose **Read counts**; optional refresh runs every 15 seconds.
  Old receipts are history, not proof of running collection. This is not a raw-log
  viewer and does not start traffic, collectors or workload actions.
- **Open Grafana / Open Flink** confirms local access, opens a fixed loopback
  tunnel, checks readiness, then opens the dashboard in a separate tab. Flink
  additionally requires acknowledgement that its unauthenticated UI can change
  or cancel jobs. A blocked popup leaves an explicit Open link.
  Grafana opens the provisioned **System overview**, linked to **Telemetry
  delivery**, **Collection coverage**, **Detection & review**, **Network
  destinations** and **Node resources**. These use
  retained engine data, not sample metrics; see [the dashboard guide](../../correlation-engine/GRAFANA.md).
  Node sampling is independent of this app. A snapshot is labelled as such, and
  stale node usage is never shown as a current healthy measurement.
- **Close access** closes the tunnel, not the service. Access ends after 30 minutes,
  disconnection, closing this app or an identity/transport failure. Using another
  dashboard tab does not stop its tunnel. There is no automatic upstream retry.
- Grafana retains verified HTTPS. Its certificate help downloads only the public
  engine CA for browser trust. Never bypass certificate warnings. Existing
  anonymous Viewer configuration and administrative credentials are unchanged.
  Iframe embedding is not enabled.

Count reads have a 25-second deadline followed by cleanup; dashboard startup has
the same bound. Engine-reader tokens remain server-side. Connection IDs and
browser tab IDs correlate cleanup, not authentication. Same-origin API checks,
fixed service/port allowlists and bounded subprocesses remain enforced.

## Develop

This directory has its own `.venv`, `pyproject.toml` and `uv.lock`, separate from
both the engine services and workload companion. Shared subprocess cleanup comes
from the independent `runtime-telemetry` package, not the workload app.

```sh
mise run engine-console-check
mise run engine-console-browser
npx --no-install prettier@3.10.1 --check companions/processing/src/straightjacket_engine_console/static/*.{js,html,css}
```

Browser tests use a fake engine and temporary state, never real cluster contexts.
If Chromium is missing, install it with this project's environment:
`mise exec -- uv run --project companions/processing --locked playwright install chromium`.
The source archive has an explicit allowlist excluding `.data`, kubeconfigs and
infrastructure state. Product marks retain their owners' rights; see
`src/straightjacket_engine_console/static/logos/ATTRIBUTION.md`.
