# Credential bindings: current scope and safe multi-binding requirements

The legacy bindings below configure an **explicit gateway**, requiring callers
to change their destination. They do not meet the harness's
[transparent-injection requirement](credential-gateway.md#required-harness-behavior-versus-this-implementation).
Adding multiple bindings alone would not resolve that separate gap.

The new [transparent mode](transparent-credentials.md) instead owns one
`CiliumClusterwideNetworkPolicy/sj-credential-transparent-default` and preserves
original upstream URLs. It currently has its own single binding slot, with the
same explicit-retirement requirement before retargeting. The generic multi-binding
requirements below still apply; transparent transport is not multi-tenant isolation.

## What the current singleton means

The gateway installation is reusable infrastructure, but its current configuration
clients manage only one binding named `default`. Its five fixed resources are:

```text
straightjacket-system/Backend/sj-credential-default-upstream
straightjacket-system/HTTPRouteFilter/sj-credential-default-inject
straightjacket-system/HTTPRoute/sj-credential-default
CALLER_NAMESPACE/CiliumNetworkPolicy/sj-credential-default-source
straightjacket-system/CiliumNetworkPolicy/sj-credential-default-gateway
```

That binding chooses one caller namespace/selector, one HTTPS origin, one Secret
reference/header, and one reviewed path/method scope. It can serve many selected
Pods in that namespace. It cannot safely represent independent teams/providers/
credentials concurrently.

The CLI refuses in-place backend/filter retargeting. This is a deliberate safety
constraint: Kubernetes writes and Envoy reconciliation are not one atomic
transaction. Changing an upstream before changing its credential could send the
**old key to the new origin**. Moving a caller namespace can also leave its old
source allow behind. Retiring a binding before replacement is currently required.

Rotating the **value under the same Secret reference** is different and remains
supported through the operator's reviewed Secret-management process. Neither
`sj` nor the companion accepts or displays that value. Verify reconciliation and
provider authorization before revoking the old key.

## This is a core capability gap, not a demonstration limitation

Multiple independent bindings need a first-class lifecycle:

- Stable binding IDs, ownership and optimistic revisions; no collisions with
  the legacy `default` resources.
- Fixed origin/Secret/header associations and an explicit, reconciled
  activation/retirement protocol. No mixed credential/origin window.
- Caller isolation at the actual data plane. Merely adding different HTTPRoute
  names or Host headers on the same permitted listener is insufficient:
  a caller could choose another binding's Host/path.
- Independently enforceable listener/port or gateway-instance boundaries, or a
  reviewed authenticated caller identity. Cilium must constrain the binding's
  real network destination, not just a user-supplied route label.
- Explicit overlap/conflict checks, drift detection, status and partial-write
  recovery. Secret rotation remains separate from origin retargeting.
- Migration and compatibility for existing clients/bindings without silently
  adopting foreign resources or expanding caller access.

Separate gateway instances cost additional system capacity; shared instances
with dedicated listeners need safe port/listener allocation and connection
draining before reuse. These choices require a core design/implementation review,
not simply a `--name` flag. No multi-binding support is claimed by this change.

## Showing configuration and injection without exposing the key

Use explicit-context, pinned kubectl. These objects contain references, not
provider key values:

```bash
mise -C cli exec -- kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  -n straightjacket-system get httproutefilter sj-credential-default-inject \
  -o jsonpath='header={.spec.credentialInjection.header}{"\n"}overwrite={.spec.credentialInjection.overwrite}{"\n"}secretRef={.spec.credentialInjection.credential.valueRef.name}{"\n"}'
mise -C cli exec -- kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  -n straightjacket-system get backend sj-credential-default-upstream \
  -o jsonpath='upstream={.spec.endpoints[*].fqdn.hostname}{"\n"}port={.spec.endpoints[*].fqdn.port}{"\n"}sni={.spec.tls.sni}{"\n"}trust={.spec.tls.wellKnownCACertificates}{"\n"}'
mise -C cli exec -- kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  -n straightjacket-system get httproute sj-credential-default \
  -o jsonpath='{range .spec.rules[*]}{.matches[*].method}{" "}{.matches[*].path.value}{" -> "}{.backendRefs[*].name}{" filter="}{.filters[*].extensionRef.name}{"\n"}{end}{.status.parents[*].conditions}{"\n"}'
```

Show `overwrite: true`, the header name, Secret **name**, exact upstream, verified
TLS and accepted/resolved route. Then show successful inference from a workload
with no provider credential (or an intentionally invalid placeholder). Together
these demonstrate configured and functioning injection; the manifests alone do
not prove live behavior.

Do not fetch Secret data or dump Envoy's unrestricted admin configuration to a
screen/file: runtime configuration can contain credential material. No safe
workflow requires showing the actual injected header value.

Header injection does **not** automatically add the separate full-HTTP observer
to this gateway path. Capturing provider tool requests/results here is a distinct
core observability integration, especially if used to claim hosted-search
detection.
