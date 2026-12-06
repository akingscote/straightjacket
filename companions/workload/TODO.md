# Companion backlog

Only remaining work is listed here. Implemented behaviour belongs in the
[user guide](COMPANION.md), not a rolling development-session log.
Core work and capability gaps are tracked in [ROADMAP.md](../../ROADMAP.md).

## Network policy combinations and telemetry

- [ ] Extend reviewed profile analysis for resolved endpoint identities, named
  ports, namespace-label peers and further native expressions; retain Unknown
  rather than inventing live-access guarantees.
- [ ] Improve full-capture startup latency and ready/waiting-for-traffic states;
  prevent duplicate active starts without weakening ownership or cleanup.
- [ ] Qualify packet hook placement, allowed/denied traffic, new-Pod attachment
  and concurrent HTTP mirrors on multiple Pods/nodes.
- [ ] Keep collection detail separate from presentation severity. Extend mappings
  only for sources that actually expose those concepts.
- [ ] Qualify transparent credentials, wrong callers/origins/paths, missing
  Secrets and protected telemetry. Full-body capture integration remains work.

## Dynamic TLS inspection

- [ ] Add policy-bound destination issuance with a protected online signer and
  offline root, bounded cache, rotation, audit and fail-closed behaviour.
- [ ] Qualify new authorised names, mismatches, concurrency and rotation without
  granting egress merely because a certificate exists.

See [current PKI](../../docs/pki-csi.md#dynamic-tls-inspection-roadmap).

## Navigation and management

- [ ] Add an explicitly scoped aggregated multi-Pod log stream.
- [ ] Extend resource relationships and resource-scoped Events where useful.
- [ ] Replace remaining configuration drafts only with individually reviewed,
  validated operations; saving a draft is not applying policy.
- [ ] Preserve independent severity/detail controls and visible unknown/gap states.

## Checkpoints and monitoring

- [ ] Integrate future independent filesystem acquisition/forensic APIs without
  presenting runtime checkpoints as complete disk exports.
- [ ] Prove independent restoration into a replacement Kubernetes Pod before
  exposing an old-snapshot Restore action.
- [ ] Expand Azure monitoring/Sentinel guidance and verification while retaining
  the distinction between configuration, platform-only routes and ingestion.
  The companion must not silently enable paid collection.
- [ ] Qualify recovery, safe scaling and concurrent consumers for the separate
  engine. Keep its ownership and connection outside the workload app.

## Non-negotiable boundaries

No automatic resume, arbitrary shell endpoint, implicit tool installation,
hidden cloud writes or public exposure. Native collection belongs to core APIs;
viewer filtering/loss must not redefine their guarantees. Preserve private local
data, optimistic revisions, explicit cluster identities and partial failures.
