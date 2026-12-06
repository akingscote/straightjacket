# Transparent HTTP credential injection

This is a **generic platform capability**, not a Codex/OpenAI adapter.
The operator binds an exact caller namespace/Pod selector, HTTPS hostname,
HTTP path/method scope, header name and platform Secret reference.
Applications keep their original upstream URLs.

The implementation uses the pinned **Cilium/Envoy native HTTP `headerMatches`**
with `mismatch: REPLACE` and a Secret reference delivered through **Envoy SDS**.
There is no new proxy service, sidecar or provider-specific injection code.
The existing optional explicit Envoy Gateway remains a separate legacy mode.

## Platform prerequisites

- Build the independent core CLI: `mise run sj-build`. The companion uses this
  same checkout's `cli/.data/bin/sj`, not a duplicate implementation. It never
  builds or installs tools as a side effect of configuration.
- Use the reviewed Cilium 1.20.4 / Envoy images with policy Secret synchronization
  into `cilium-secrets`, SDS-only delivery and the existing transparent TLS path.
- Provision a lab-issued interception certificate covering the upstream name.
  `pki.additional_domains` extends the existing certificate SANs **without**
  extending the shared DNS/egress allowlist. Preserve existing entries, preview
  and approve the PKI update, and wait for CSI synchronization. Do not add a
  provider hostname to global `workload.allowed_domains` just to issue a cert.
- Create the credential Secret separately in `straightjacket-system`. It must
  have exactly one nonempty entry, `credential`, containing the complete header
  value. For `Authorization`, that normally includes `Bearer `. CLI and
  companion accept only the Secret name; neither reads its contents.
- Complete the companion's reviewed safe **Hubble source-redaction** rollout.
  The CLI verifies the ConfigMap revision against the fully ready Cilium
  DaemonSet. HTTP headers other than `traceparent`/`tracestate`, query strings
  and user-info are redacted. The chart now preserves this safe default.
  Cilium's access log sees rewritten headers, so redaction is mandatory.

For example, a platform certificate update may include:

```yaml
straightjacket:pki:
  additional_domains: [api.openai.com]
```

This fragment is not a complete stack file. Keep the existing certificate
revision, rotation settings and other configuration. No cloud changes or
certificate issuance happen merely by rendering a credential policy.

## CLI and companion

For an already deployed restricted gVisor workload:

```sh
sj credentials status --transparent
sj credentials configure --transparent \
  --namespace example --selector app=worker \
  --upstream api.example.com --path /v1 --method GET,POST \
  --header Authorization --secret provider-key
```

The second command is a **server-side dry-run**. Add `--apply` after reviewing
the exact scope. `--tls-secret` selects another platform-only interception
certificate; its default is `lab-proxy-tls`. Upstream certificate verification
always uses `lab-origin-trust`; there is no verification bypass.

In the companion, open **Credential injection**, choose **Transparent HTTPS**,
fill the same generic fields, inspect prerequisites, and **Review & apply**.
The modal displays the actual core-rendered policy, context and Secret reference.
The core revalidates the same saved review before applying it, including
cluster/API identity, caller UIDs/versions, policy inventory and two-minute
expiry. A CLI failure is visible; an uncertain write is not reported as success.
No browser-provided shell command or Secret value is accepted.

The independent machine interface is
`sj credentials apply-reviewed --plan-file FILE`, consuming the JSON from
`configure --transparent --output json`. Only transparent plans are accepted.
It recomputes the permitted document rather than trusting supplied manifests.

## Safety and scope

- One clusterwide policy, `sj-credential-transparent-default`, selects only the
  reviewed workload namespace/application labels. It grants exact DNS and
  inspected TCP/443, with exact SNI and HTTP authority plus path/method rules.
- The Secret is never mounted in workload Pods. Native Envoy adds a missing
  header or replaces a wrong one; there is no inline credential or fallback
  value in the policy. Missing/unavailable SDS credentials cannot satisfy the
  injection rule. Secret contents/readiness and successful provider authorization
  still require operator verification.
- Preflight rejects potentially overlapping Cilium/native Kubernetes allows
  that could bypass the credential rule, and conflicting denies. It never
  deletes unrelated policies to make configuration succeed.
- Full-body HTTP capture is deliberately incompatible with these bindings:
  it can expose injected credentials. Hubble metadata/DNS observation remains
  separate. The companion refuses to disable Hubble redaction while a
  transparent binding exists. Do not change policies/redaction concurrently or
  bypass these guards with administrative writes.
- A caller authorized for a route can use the provider within that scope.
  Injection does not enforce spending limits or make the application trustworthy.
  Node/platform administrators remain inside the credential trust boundary.
  The trusted upstream must not reflect credentials back in response bodies;
  injection does not sanitize arbitrary provider responses.
- The initial transparent implementation has one binding slot. Changing its
  caller, origin, Secret reference or scope requires separately retiring it;
  rotating the value under the same Secret reference does not retarget it.
  After verifying ownership and stopping dependent demo traffic, retire with
  `kubectl delete ciliumclusterwidenetworkpolicy sj-credential-transparent-default`.
  Do not remove another operator's binding or delete its Secret.

## Client compatibility and evidence

Transparent networking cannot bypass a client's **local** login check before
it sends a request. Such clients may require a harmless placeholder using their
normal API-key login mechanism. That is not a real provider credential, a custom
provider or a gateway URL, but it is also not zero client setup. Qualify each
client honestly; never silently put the real key in its environment/auth file.

Configuration/static tests do not establish live injection.
Live acceptance must demonstrate original-URL requests with absent and invalid
headers, correct upstream authorization, wrong caller/origin/path denial, safe
telemetry and missing-Secret refusal. Do not display real injected headers.
