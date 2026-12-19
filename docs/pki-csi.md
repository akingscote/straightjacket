# Certificates and trust

CFSSL issues inspection certificates locally; Key Vault and Secrets Store CSI
distribute proxy material. Admission mounts public trust into workload containers.
This describes source behaviour, not live qualification.

## Boundaries

| Material | Location / use |
| --- | --- |
| Root signing key | Local ignored `.local/pki/<stack>/`, private permissions; never uploaded or logged |
| Public lab root | Key Vault and `straightjacket-system/lab-root-ca`, key `ca.crt` |
| Proxy leaf/private key | Key Vault certificate, CSI and `lab-proxy-tls`; never application trust |
| Public upstream CA bundle | Kubernetes `lab-origin-trust`, from locked certifi; not a signing key |
| Workload public trust | ConfigMap with public roots plus lab CA |

Proxy certificate/key values are not Pulumi resource inputs/outputs. Public
trust bundles can be. Preserve the local root through teardown; losing it
requires coordinated root replacement.

The root lasts five years; proxy leaves last 90 days. ECDSA profiles use digital
signature, not RSA key-encipherment usage. The default deployment issues a **fixed-SAN leaf**
for `workload.allowed_domains` plus exact optional `pki.additional_domains`.
Certificate names alone do not grant DNS or egress.

The PKI vault is PKI-only: its proxy identity can read all its secrets.
Provider credentials belong to the separate
[credential capability](transparent-credentials.md), not this vault.
Node trust stores are never modified.

## Provisioning and secret flow

```text
local CFSSL (root stays local)
  -> Key Vault (public root + proxy leaf/key)
  -> CSI certificate-cache mounts
  -> Kubernetes Secrets -> Cilium / Envoy
public roots + public lab CA -> namespace ConfigMaps -> workload file mounts
```

The deployment identity needs Secrets Officer and Certificates Officer on the
dedicated vault. The proxy reader is bound to the exact
`straightjacket-system:proxy-pki` service account. A workload CSI identity reads
only the public root and binds an exact namespace/service-account subject.
Never wildcard federation or reuse proxy-key access for applications.

The vault uses RBAC, soft delete and purge protection. Its public HTTPS endpoint
is used for local import; private endpoints/DNS/network ACL restrictions are not
configured by this lab.

## CSI consumers and rotation

A SecretProviderClass alone fetches nothing. The certificate-cache DaemonSet
mounts CSI data on Linux nodes so Secret synchronisation stays alive.
Proxy leaf/key are imported as one version and extracted into the TLS Secret,
avoiding torn key/certificate updates.

The cache Pod-template digest forces remounts when sync definitions change.
Rotation alone may update existing Secrets without creating newly added ones.
Cilium consumes the Kubernetes Secrets, not Key Vault directly.
Private proxy material therefore exists in node CSI memory/volumes and
Kubernetes/Envoy secret handling; restrict their readers.

After renewal, check the actual CSI version, Kubernetes Secret and Envoy-served
certificate. Never disable verification to work around stale data.

## Automatic workload trust

The platform validates and combines locked public roots with the **public** lab
CA. Kyverno distributes the ConfigMap to non-system namespaces and mounts it at:

```text
/etc/ssl/certs/ca-certificates.crt
/etc/pki/tls/certs/ca-bundle.crt
/etc/ssl/ca-bundle.pem
/etc/pki/tls/cacert.pem
/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
/etc/ssl/cert.pem
```

Mutation covers new Pods and explicit standard-controller/CronJob paths,
including app/init containers. Ephemeral containers cannot use these subPath
mounts and are not auto-injected. A native Deny backstop requires the contract
when Kyverno is unavailable. Reserved-volume/overlapping-mount conflicts fail,
not silently replace user data.

This is a conventional PEM-path contract, not universal client detection.
Custom JVM stores, embedded roots, overrides and certificate pinning need explicit
support. Image-specific roots in a replaced bundle file are not merged.
Missing namespace bundles keep new Pods unready rather than running untrusted.

### Snapshot rotation and existing Pods

These are **subPath file mounts**: running containers do not receive ConfigMap
updates. Clients may also cache trust. After root/bundle replacement, refresh
manually created namespace copies and explicitly recreate/roll affected Pods
after review. Automatic namespace copies reconcile separately.
Nothing automatically restarts workloads or nodes.

## Explicit application trust / CSI alternative

The bootstrap namespace includes an optional public-CA-only CSI example for
application-specific paths. Another namespace needs its own exact federation,
service account and SecretProviderClass; do not broaden the original subject.
Mount the public CA, **never `lab-proxy-tls`**.
Live directory mounts and subPath snapshots have different reload semantics.

## Managed profile inspection

Opt in with `straightjacket:pki.managed_inspection: true` in the stack's `pki`
object, then preview and approve deployment. This adds the pinned cert-manager
controller and a separate intermediate-signing vault. It does not replace
Cilium-managed Envoy, install a custom proxy, enable payload collection or add
an inference/provider-specific adapter.

The default fixed-SAN baseline and its existing Key Vault/CSI distribution stay
available. In managed mode, additional profile HTTPS policies can introduce new
exact hostnames through the existing reviewed live profile workflow, without
another Pulumi deployment or manual certificate SAN edits:

1. Save the profile's explicit DNS and HTTPS policy intent. DNS permission alone
   remains insufficient; HTTPS rules bind exact FQDN, SNI and HTTP authority.
2. Review the profile. The preview includes deterministic `Certificate` requests
   and effective TLS Secret references; immutable source policy snapshots remain
   unchanged. Certificate requests do not add DNS or egress rules.
3. Apply. Certificates are prepared first. Only after current issuance readiness
   and renewed profile/policy/workload/cluster checks are policy grants written.
   Expired reviews, issuer failures and concurrent changes stop the operation.
4. cert-manager renews leaves independently of the companion. Cilium distributes
   their platform TLS Secrets to Envoy through SDS. Workload trust mounts remain
   unchanged when a destination is added.

This is **profile-update issuance**, not first-handshake issuance for unknown
names. The bundled Cilium Envoy build does not enable the on-demand certificate
selector. Certificate readiness is not proof that every Envoy has acknowledged
the new policy/Secret; verify actual HTTPS after changes. No uninspected fallback
is installed. The generic real-time inspection path remains independent of the
processing engine and viewers, with its existing explicit-loss telemetry contract.

### Signer and leaf custody

CFSSL uses the original local root to issue a 90-day, path-length-zero
intermediate. Only that intermediate/private key is imported to a **separate**
signing vault. Its exact `straightjacket-system:inspection-pki` federation can
read only `inspection-issuer`. A dedicated system-node CSI consumer synchronizes
the issuer Secret; the all-node proxy reader has no access to the signing vault.
cert-manager watches the platform namespace, not arbitrary workload namespaces.

Managed leaves are the approved exception to the static Key Vault/CSI path:
cert-manager creates 24-hour ECDSA leaves directly in platform-only Kubernetes
TLS Secrets, rotating keys and renewing eight hours before expiry. Root and leaf
private values are never Pulumi resource inputs or companion API responses.
The companion reads Certificate/Issuer metadata and status, never Secret values.

Renew the intermediate through a reviewed certificate-revision deployment well
before its expiry; the root is not an online controller credential. Profile
preparation refuses an intermediate with less than two days remaining. Automatic
leaf renewal is not automatic intermediate/root rotation. Keep enough overlap
for existing leaf chains and verify served chains after rotation.

Requests are bounded to 100 exact names per certificate and 100 Certificate
objects in the platform namespace. Failed reviews can leave prepared certificates
but no new policy grants; partial results name those resources. Certificates are
not silently deleted when profiles change. Review references before retiring
unused Certificate objects; the controller owns their generated Secrets.

The initial integration covers reviewed profile policies and infrastructure
profile extras. Standalone workbench/credential bindings retain their explicit
certificate prerequisites. Existing full-body-capture compatibility guards are
unchanged; this feature does not promise arbitrary policy combinations or
credential-safe payload recording.

With [mandatory web egress](strict-telemetry.md#managed-workload-egress), the stack
also prepares a managed certificate for the baseline HTTPS hosts before it
installs their blocking listeners. Change the reviewed stack/profile inputs,
not live companion grants. This mode cannot be combined with the credential
gateway or the legacy per-Pod body mirror. It still does not issue a certificate
for an unknown host on first contact.

## Dynamic TLS inspection roadmap

First-handshake destination issuance is **not implemented**. Managed
profile-update issuance above covers new explicitly approved hostnames without
manual certificate work. There is no universal Internet wildcard.

### Wildcards versus forward-proxy issuance

Palo Alto-style outbound inspection uses a trusted signing CA to issue a
replacement certificate for the destination. It does not depend on one wildcard
certificate covering the Internet. A wildcard such as `*.example.com` covers
one subdomain label, not `example.com`, `a.b.example.com` or unrelated domains.
Straightjacket currently rejects wildcards in both inspected destinations and
additional certificate names; changing certificate coverage must never widen
network authorisation implicitly.

Three implementation options have different scopes:

| Option | Benefit | Required change / limitation |
| --- | --- | --- |
| Domain-specific wildcard leaf | Fewer leaf renewals for sibling names | Explicit certificate-only wildcard support; exact destination grants remain separate |
| Policy-driven issuance | Provision a destination certificate before enabling its approved route | Reconcile issuance, Secret delivery and proxy readiness; not handshake-time issuance |
| On-demand forward proxy | Generate/cache a destination leaf as connections arrive | Protected online intermediate signer, bounded issuance and a compatible interception proxy |

The implemented opt-in is the second option, not an unrestricted wildcard allowlist.
The operator-facing requirement is: adding an authorised destination to the
active profile enables automatic inspection for supported HTTPS clients, without
manual SAN edits, separate certificate configuration, workload commands or Pod
recreation merely to add that destination. Profiles own the additional native
policy intent and drive certificate preparation before reviewed network writes.
DNS visibility/permission alone is not an HTTPS grant: this must be an explicit,
reviewed destination intent, with the concrete requested hostname checked against
the profile before signing or connecting.
The legacy bootstrap `workload.allowed_domains` and optional certificate-only
additional names remain separate for backwards compatibility.

Keep the root signing key offline/local and use a separately protected
intermediate for online issuance. Keep Cilium-managed Envoy as the data plane;
do not introduce a custom proxy. SDS distributes pre-issued Secrets and is not
a certificate issuer. Any future first-handshake implementation must verify
support in the actual pinned Envoy build rather than assuming upstream extensions
are included.

The design must authorise the caller and exact destination before issuance,
validate the real upstream certificate/name, bind the SNI and HTTP authority to
the authorised origin, and refuse mismatches. Bound cache size, certificate
lifetime, concurrent issuance and handshake time; report signer failures without
falling back to uninspected egress. Preserve workload identity in telemetry if
traffic moves through a shared proxy. Pinning, client certificates and unsupported
TLS protocols still need explicit compatibility decisions.

### Existing trust mounts still apply

Workloads already receive the public lab CA in the combined trust bundle, not
the proxy leaf or a signing key. Dynamic leaves issued through an intermediate
can chain to that same root; the proxy must serve the intermediate chain. New
destination leaves then require no workload trust changes or Pod restarts.

Present this as one logical public trust bundle. The current multiple file mounts
are compatibility paths, not per-destination certificates. Do not remove paths
merely to simplify the implementation: first qualify supported client/image
combinations and their actual trust lookups. Simplify operator configuration,
while keeping automatic injection and reporting incompatible clients explicitly.

Mounting a complete bundle at a client's actual trust-file path replaces the
need for an image-specific CA-install command for that compatible client.
The platform prepares this bundle outside workload containers; do not add
`update-ca-certificates`, `update-ca-trust`, init-container installation scripts
or exec-based trust updates to workloads. These commands normally generate
bundle files and/or hashed certificate directories; the existing mount contract
provides the bundle, not every distribution's generated directory or hooks.
Placing a CA at an arbitrary path does not make it trusted. Custom trust stores
and pinning remain outside this automatic contract. For a client that supports
an explicit CA-file setting, prefer reviewed declarative configuration pointing
at the mounted bundle, without overwriting an application's intentional trust
configuration. Such client-specific support is not automatically injected today.
Root/bundle replacement still follows the existing reviewed recreation procedure
for subPath snapshots.

Primary references: [Palo Alto SSL Forward Proxy](https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-overview/ssl-forward-proxy),
[Cilium TLS inspection](https://docs.cilium.io/en/stable/security/tls-visibility/),
and [RFC 9525 wildcard matching](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3).

Keep exact caller/origin authorisation, SNI/authority checks and verified upstream
TLS. A new certificate must not create a network grant.
[Backlog](https://github.com/akingscote/straightjacket/blob/main/companions/workload/TODO.md#dynamic-tls-inspection).

## Review checklist

Verify root-key isolation, exact identities, mount consumers, sync definitions,
certificate SANs/expiry, public-only workload trust and real inspected HTTPS
with normal verification. Check negative cases and client incompatibility too.
Keep credentials and private material out of logs, browser notes and source.
