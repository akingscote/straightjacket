# Legacy explicit credential gateway

This optional Envoy Gateway mode requires an application gateway URL.
For normal upstream URLs, use [transparent injection](transparent-credentials.md).
Both are generic HTTP infrastructure, not provider-specific core adapters.

## Required harness behavior versus this implementation

The intended harness preserves normal provider URLs/configuration and keeps real
credentials outside workload environments, files and memory.
The explicit gateway below **does not satisfy that transparent requirement**:
it is a compatibility workaround, not transparent interception.

## Trust model

```text
restricted workload -> private credential-gateway:8080
  -> exact method/path route
  -> Secret-backed header replacement outside the sandbox
  -> fixed verified HTTPS origin:443
```

Envoy Gateway runs on the system pool in `straightjacket-system`. The Service is
ClusterIP, not public. Destinations cannot be selected by an arbitrary Host
header; authority is rewritten to the reviewed origin. Injection overwrites the
selected header. There is no dynamic resolver or Secret-value browser field.

Node/cluster administrators and platform Secret readers remain trusted.
An authorised caller can spend through its permitted route: apply provider-side
budgets, rate limits, expiry and least privilege. Network policy is not a billing
control. [Singleton binding limits](credential-bindings.md).

## Optional infrastructure deployment

```yaml
straightjacket:credential_gateway:
  enabled: true
  version: v1.10.0
```

Review the explicit-stack Pulumi preview before up. Installation adds the pinned
controller, extension CRDs, private Gateway/listener and stable alias Service,
not provider Secrets, routes or egress grants. It must not replace existing Gateway
API CRDs, resize node pools or introduce a public listener. Check system capacity.

## Create the Secret outside the companion

With the explicit credentials from [deployment](deployment.md), read the complete
header value privately (`Bearer <token>` for Authorization, raw key for x-api-key):

```sh
read -rs -p 'Complete credential header value: ' SJ_CREDENTIAL
printf '\n'
printf '%s' "$SJ_CREDENTIAL" |
  mise -C runtime-telemetry -E live exec -- kubectl \
    --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
    --namespace straightjacket-system \
    create secret generic provider-key --from-file=credential=/dev/stdin
unset SJ_CREDENTIAL
```

Never enable shell tracing, store the key in manifests/Pulumi, or paste it into
browser notes. This is create-only. Rotate through reviewed Secret management
and verify consumption before revoking the old key. The PKI vault stays PKI-only.

## Configure a route with sj

After [CLI setup](https://github.com/akingscote/straightjacket/blob/main/cli/README.md#setup), with the platform, caller Pods and
Secret already present:

```sh
mise run sj -- credentials configure --cluster lab -n workloads \
  --selector app=worker --upstream api.example.com --path /v1 \
  --method GET,POST --secret provider-key
```

Default is server-side dry-run. Add `--apply` only after review.
`-o json` prints the non-secret plan; `--render` produces offline manifests.
The path is a **prefix**, not exact equality.

The fixed binding contains a Backend, HTTPRouteFilter, HTTPRoute and two scoped
Cilium policies. Reviews pin ownership, identities and resource versions, expire
after two minutes, and revalidate before writes. The shared `managed-by=companion`
label is an ownership contract, not an app dependency.

Only one `default` binding is supported. In-place origin/Secret/header/caller
retargeting is refused to avoid mixing old credentials with new destinations.
Retire an old binding through separate review; same-reference value rotation is
different. Partial/uncertain writes remain visible, without rollback/retry.

## Configure a route in the companion

Use **Dashboard > Workload > Networking > Credential injection**, select legacy
explicit-gateway mode, and provide exact caller namespace/labels, origin,
path prefix, methods, Secret reference and header name.
Readiness checks do not read Secret values or prove provider authorisation.
Do not edit the binding concurrently from multiple clients.

Applications use the printed gateway URL without the real provider credential.
Library examples are clients of this capability, not its owner.
The configuration clients do not install the gateway, create Secrets or call
providers.

## Review and teardown

Verify caller isolation, exact verified upstream TLS, header replacement,
unavailable-secret failure, protected logs and network scope. Cilium allows are
additive; unrelated broad allows are not removed.
Remove only reviewed owned routing resources, revoke unused credentials and
preview optional infrastructure removal. Never remove unrelated policy to make
the gateway work.
