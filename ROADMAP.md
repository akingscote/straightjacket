# Roadmap

Straightjacket is a proof of concept, not a production security guarantee.
These are priorities, not promised features or release dates.

- **Reliable core collection:** runtime startup barriers, acknowledged durable
  delivery and explicit backpressure. Current bounded capture can lose events;
  a lossy viewer must not define the core guarantee.
- **Credential isolation:** safe concurrent named bindings and credential-path
  HTTP observation without leaking injected values.
- **Real-time TLS inspection:** generic, profile-authorised inspection through
  Cilium-managed Envoy, independent of AI frameworks or downstream processing.
  Managed profile-update certificates are opt-in; extend workflow/capture
  compatibility and qualification without claiming first-handshake issuance.
- **Forensics:** snapshot-time filesystem acquisition, clear consistency/coverage
  metadata, and better offline inspection. Memory checkpoints are not disk images.
- **Processing:** richer detection, retention management, OTLP and policy proposals.
  Any future automated release must release only its own hold; timeouts never resume.
- **Qualification:** repeatable live failure, recovery, load and multi-consumer
  tests. Source tests and recordings are not proof of a currently deployed system.

[Companion backlog](https://github.com/akingscote/straightjacket/blob/main/companions/workload/TODO.md) ·
[Strict telemetry contract](https://github.com/akingscote/straightjacket/blob/main/docs/strict-telemetry.md)

## Known gaps

Credential-path full HTTP observation and safe simultaneous independent credential
bindings need core work. IP-literal HTTPS needs separately designed certificate/
authority support, not an uninspected escape. Restricted gVisor can reject raw
socket tools locally; `EPERM` is not proof of network-policy denial.
Encrypted DNS, guest-internal loopback, PCAPng and complete filesystem/process
reconstruction are not promised by the existing sources.

Qualification must follow the same identities through collection, durable engine
ingestion, detection and authorised response. A source viewer alone proves none
of those downstream stages. New-Pod attachment, multiple concurrent consumers,
failure recovery and scaling need explicit live acceptance.
