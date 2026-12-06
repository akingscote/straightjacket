# Twelve-agent software-design swarm

An optional **off-the-shelf AutoGen 0.7.5** distributed-runtime example: twelve
separate agent Pods and one separate gRPC router Pod, each a non-root gVisor
sandbox. Roles cover product, architecture, API/backend/frontend development,
testing, security, accessibility, performance, reliability, documentation and
release review. Every contribution is broadcast to all twelve roles through the
router using acknowledged fan-out; this is hub-routed communication, **not** a
direct network mesh. Completion requires all twelve receipts for every contribution.

The team discusses a small task-list service in two ordered rounds (24 model
calls). It can propose snippets but never executes generated code, browses,
installs packages or accesses Kubernetes. Contributions and peer-message receipts
are application stdout, not native gVisor telemetry. AutoGen's distributed runtime
is experimental; AutoGen is maintenance-mode software. It is chosen here because
its existing gRPC runtime genuinely spans separate Pods. Newer single-process
orchestration is not presented as distributed isolation.

The companion expands `pod-template.yaml` using the canonical `roles.json`,
adding a private router Service and an exact scoped Cilium policy. The **Library**
entry is `agent-swarm`; it can be viewed/edited offline. No runtime AutoGen
dependency is added to the companion.

## Prerequisites and use

1. Build/push this directory's Dockerfile, then edit **every** placeholder image
   in Library to the immutable digest from your own registry. The placeholder is
   deliberately unusable, and deployment blocks until replaced. Nothing is
   downloaded or installed inside running sandboxes.
2. Separately review/install the
   [generic Envoy Gateway credential route](../../../../docs/credential-gateway.md).
   Obtain an OpenAI API key and enable the desired model in your provider account.
   Set `SWARM_MODEL` to an exact provider model permitted by your account;
   Envoy injects only the credential and does not translate model names.
   Real provider keys remain in the system-pool gateway, not the agents/router,
   their environment, manifests, companion notes or SQLite database.
3. Select the lab cluster in the companion and deploy the Library entry into a
   **new restricted namespace**, normally `swarm-example`. The gateway policy
   must allow that exact namespace. Review all fifteen bundle resources plus the
   namespace and possible capacity/provider costs before confirmation.
4. The review dry-runs the namespace. After confirmation it creates that namespace,
   dry-runs **all** bundle resources, then creates each without replacement.
   Completed writes and the in-progress identity are reported on failure or
   cancellation; there is no automatic rollback. Creation does not prove image
   availability, runtime readiness, model access or network enforcement.
5. Follow `swarm-router` application logs for 24 contributions and
   `discussion_completed`. Each agent logs `peer_message` receipts. Observe the
   same Pods through Hubble, packet capture or guest syscalls as appropriate;
   those are distinct sources. No special telemetry-only Pod is required.

Only same-bundle TCP/50051, two exact internal DNS names and TCP/8080 to the
Envoy credential gateway are granted. There is no direct workload Internet grant or
general DNS wildcard. The router waits up to two minutes for every role and the
discussion has a 30-minute bound. Startup failures and model errors fail visibly;
there is no model-call retry. Agent Pods remain until their 30-minute Pod
deadline (or explicit operator cleanup), even after the router finishes. Finished
Pod objects and the namespace are not automatically deleted.

Resource requests are 25m CPU / 128Mi per Pod before RuntimeClass overhead;
limits are 500m / 256Mi per Pod. Thirteen sandboxes may cause existing AKS
autoscaling and costs. No node sizes, pool counts or scale limits are changed.
Do not raise those limits or reduce isolation to make the example fit.

The ready-to-paste Library command appears once connected and a valid new
namespace is entered. It supplies the exact context, credentials and namespace;
it uses `kubectl create`, not apply/replace. Re-running a bundle command against
an existing namespace is not a retry/rollback mechanism. For a fresh run, choose
a fresh namespace and review the proxy's exact caller scope again.

## Verification without cloud or real keys

```sh
cd companions/workload/assets/agent-swarm
uv sync --locked
uv run --locked ruff format --check src tests
uv run --locked ruff check src tests
uv run --locked mypy src
uv run --locked pytest
```

This directory has its own environment and lockfile. Pytest imports the sibling
gateway's source for the integration test; its HTTP dependencies are development
dependencies only and are not included in the agent image.
The test starts twelve AutoGen workers on real local gRPC, uses the real OpenAI
SDK and a synthetic loopback HTTP endpoint, observes all 288 broadcast
deliveries and substitutes deterministic responses. It does **not** prove live
Envoy route behavior, cross-Pod networking, gVisor operation or provider access.
