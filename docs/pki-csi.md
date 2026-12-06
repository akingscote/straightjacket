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
signature, not RSA key-encipherment usage. Deployment issues a **fixed-SAN leaf**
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

## Dynamic TLS inspection roadmap

On-demand destination issuance is **planned, not implemented**. It needs a
separately protected online signer, offline root, bounded cache, rotation and
audit. There is no universal Internet wildcard.

Keep exact caller/origin authorisation, SNI/authority checks and verified upstream
TLS. A new certificate must not create a network grant.
[Backlog](https://github.com/akingscote/straightjacket/blob/main/companions/workload/TODO.md#dynamic-tls-inspection).

## Review checklist

Verify root-key isolation, exact identities, mount consumers, sync definitions,
certificate SANs/expiry, public-only workload trust and real inspected HTTPS
with normal verification. Check negative cases and client incompatibility too.
Keep credentials and private material out of logs, browser notes and source.
