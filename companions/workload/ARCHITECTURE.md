# Companion architecture and explorer maintenance

Read [AGENTS.md](AGENTS.md), [operation](COMPANION.md) and the root contributor
instructions. Every capability change must review affected explorer descriptions,
relationships, links and implementation status in the same change.

## App boundaries

The workload companion is a trusted-localhost FastAPI/SQLite app with vanilla
JavaScript and local CSS. It is **one consumer**, not the owner of core APIs.

| Concern | Source of truth |
| --- | --- |
| Infrastructure | `../../src/straightjacket/lab.py`, `config.py`, `components/` |
| Workload scope / runtime | `../../src/straightjacket/namespaces.py`, `runtime_installer.py`; [sandbox guide](../../docs/workload-sandbox.md) |
| Certificates / CSI | `../../src/straightjacket/components/pki.py`; [PKI guide](../../docs/pki-csi.md) |
| Lifecycle / holds | `../../sandbox-controller/`; [controller protocol](../../docs/sandbox-controller.md) |
| Operator CLI | `../../cli/`; no companion database or process dependency |
| Native / network telemetry | `../../runtime-telemetry/`; independent collection, replay, SDK and controls |
| Engine services | `../../correlation-engine/`; independent infrastructure, service state and release |
| Processing companion | `../processing/`; separate environment, private data and engine-only connection |
| Routes / assembly | `src/straightjacket_companion/app.py`, `live_api.py` |
| Live reads / subprocess limits | `live.py`, `processes.py`, `tools.py` |
| Azure discovery / credential imports | `operations.py`; private per-cluster files, no default-context mutation |
| Policy review | `policy_workbench.py`, `profile_loader.py`, `redaction.py` |
| Profiles / Library | `profiles.py`, `policy_catalog.py`, `library.py`, `workloads.py` |
| Shared offline policy analysis | `../../profile-bundles/src/straightjacket_profiles/analysis.py` |
| Native / network adapters | `guest.py`, `runtime_logs.py`, `network_streams.py` |
| Credential bindings | `credential_gateway.py`, `../../cli/pkg/credentials/` |
| Browser navigation / explorer | `static/app.js`, `static/workload.js`, `static/architecture.js` |

Paths without a prefix above are relative to `src/straightjacket_companion/`.

The website under `../../docs/` is static documentation, not a platform component
or new runtime relationship. Documentation migration does not rename deployed
clusters or change the explorer's reference topology. The lab stack example now
names its AKS cluster `straightjacket`, independently of the Pulumi stack name
`dev`; the separate engine name is unchanged. This configuration change does not
rename existing Azure resources or change diagram relationships. The picker must
retain actual Azure-discovered names. See [deployment](../../docs/deployment.md)
for replacement review; repository URLs use `akingscote/straightjacket`.

Both local apps live under `companions/` for discoverability. This grouping does
not move engine services or core collection/control APIs into either app, share
their credentials, or change any runtime relationship in the explorer.

## Keep these distinctions visible

- The explorer is declared reference architecture, **not inventory, health,
  enforcement proof or simulated traffic**.
- Every non-system namespace is workload scope. A namespace prefix/label cannot
  bypass mandatory gVisor, restricted execution or default deny.
- One Pod is one sandbox. Sentry and host-side Gofer are not application
  containers; Directfs means not every filesystem call traverses Gofer RPC.
- Guest syscalls, Sentry diagnostics, Tetragon host events, application logs,
  flows, DNS, HTTP and packets are separate sources.
- The installer seeds [host canaries](../../docs/host-canaries.md) on workload
  nodes; an independent baseline Tetragon policy exports matching opens. The
  host-event viewer is optional. No central alert service or escape verdict is implied.
- Network collectors run independently of subscribers; native guest capture
  follows installed policy and renewable consumer memberships.
- The [managed web gate](../../docs/strict-telemetry.md#managed-workload-egress)
  is an explicit stack opt-in. Within it web grants require frame receipts
  from `sj.http.v1`. The node installer supplies private CRI identity metadata.
  Other signals use the independent exporter and `sj.signals.v1`. Neither
  requires a viewer, processing engine or [Kafka subscriber](../../docs/subscribers.md).
  Direct readers have separate authenticated broker access. Named groups
  checkpoint independently; replicas in a group split the partitions.
  Preserve the distinction between container attribution and sandbox membership.
- The Network view shows the [optional shared egress denies](../../docs/workload-sandbox.md#optional-shared-egress-denies):
  Pulumi renders the same transport list for workload Cilium endpoints and the
  Azure workload-subnet NSG. The NSG is not a DNS/TLS inspector or a live control
  in the companion; the system-pool credential gateway has a different path.
- Node PCAP is an explicit host-node session, not the companion's sandbox
  Ethernet viewer. Startup capture/strict zero-loss delivery remain planned.
- Pause is indefinite. Manual clients cannot release other actors' holds.
  Snapshots are runtime/memory evidence, not disk exports or a restore feature.
- TLS inspection defaults to a fixed-SAN leaf. Optional cert-manager prepares
  short-lived leaves for reviewed profile HTTPS policies and renews them without
  a companion process; Cilium-managed Envoy remains the data plane.
  Public trust mounts do not grant egress or imply universal client support.
  The [managed inspection view](../../docs/pki-csi.md#managed-profile-inspection)
  shows separate intermediate Key Vault/CSI custody, platform-only leaf Secrets,
  SDS delivery and certificate-before-policy preparation. It is opt-in source
  architecture, not a claim about the selected cluster. First-handshake signing
  remains unimplemented; do not substitute a custom proxy or AI-specific gateway.
- Transparent credential injection and the legacy explicit gateway are distinct.
  Neither accepts Secret values from the companion. Full HTTP observation is
  not automatically compatible with injection.
- The engine defaults to a separate AKS cluster and independent state.
  Its deterministic judge requires human review. Grafana exposes aggregates,
  not raw evidence or lifecycle authority.
- Workload examples belong in Library, not dedicated architecture
  views of example application internals.

## Explorer ownership

Dashboard owns workload/system entry points. Profiles owns the Simple/Advanced
configuration summary and review/apply view; selecting it never applies a bundle.
Library owns local example manifests and reviewed creation.
Processing opens the separate console, never an embedded engine connection.

The explorer has Context, Platform and detail views. Preserve semantic pastel
boundaries, nesting, visible responsibilities, container labels and labelled
flows. Hover/inspectors supplement the diagram rather than hiding all its detail.
Optional/unavailable capabilities must remain labelled honestly.

### Data and rendering contract

`components` maps stable IDs to `name`, `kind`, `summary`, `detail`, and app
`links`. Optional entries have `optional: true`; `drill` names another view.
`resource: "vault"` invokes the fixed metadata-only lookup.
Every component has an `appearance` entry with semantic tone and optional
locally bundled logo.

Each `views` entry defines `width`/`height` and:

| Field | Shape |
| --- | --- |
| `boxes` | `[x, y, width, height, label, tone]` |
| `nodes` | `[componentId, x, y, width, options?]`; options include height, name, body, containers, variant and example Pod |
| `edges` | `[fromId, toId, label, kind, waypoints?, labelPosition?]`; kind is control/data/observe |
| `annotations` | `[x, y, lines, tone]` |

Container entries use `{ id, label, component }`. Both edge endpoints must
exist in their view. Shared IDs keep descriptions and links consistent.
Use text nodes and existing safe URL handling, never arbitrary injected SVG/HTML.

Instance-specific targets such as `pod-container-a` retain owner-qualified names,
parent/sibling links and focus return. Render them as sibling SVG interaction
groups, not nested buttons. Use shared `bindTarget` handlers.

## Interaction invariants

Wheel zoom preserves the point under the pointer; drag pans without selecting.
Fit resets the camera; `+`/`-`, arrows and Home provide keyboard equivalents.
Same-view selection preserves camera state. Dispose observers, timers and
pointer capture when rebuilding.

Hover/focus shows an on-screen tooltip. Click/Enter/Space opens a visible
non-modal inspector; Escape/Close returns focus. On mobile the inspector is a
bounded bottom panel, not hidden below the canvas.

Selection must not execute a cluster action. Key Vault lookup is an explicit,
identity-checked metadata read. Never read Secret values or guess portal URLs.
Disconnects, selection changes and stale async responses clear resource links.

## Feature-change checklist

1. Establish the owner, scope/default, trust boundary, consumers and real
   data/control/observation paths.
2. Update descriptions, appearance, optional/status labels and app destinations.
3. Update affected views, edges, annotations and drill targets; remove orphans.
4. Preserve stable hashes and keyboard/touch interactions.
5. Align relevant guides and [TODO](TODO.md). If there is no architecture impact,
   explain why instead of inventing a component.
6. Exercise focused behaviour and inspect desktop/mobile rendering for clipping,
   overlap, readable labels and focus handling.

## Validation and local development

```sh
mise run companion-css
mise exec -- uv run --project companions/workload --locked pytest \
  companions/workload/tests/test_browser.py -k architecture
npm --prefix companions/workload run check:format
mise run companion-check
```

Use the full browser suite for shared routing changes. Use fake contexts,
temporary databases and a free loopback port, preserving personal data/services.
Edit `frontend/styles.css`, not generated CSS; add Tailwind `@source` entries for
new unscanned files. Never perform cloud changes merely to validate a diagram.
