const components = {
  operator: {
    name: "User",
    kind: "Person",
    summary:
      "Uses local credentials to provision the lab and explicitly select a cluster.",
    detail:
      "Pulumi declares infrastructure; mise pins tools and uv locks Python dependencies. The companion trusts the localhost user. Azure and Kubernetes authorize operations; there is no app login or generic shell endpoint.",
    links: [["Managed tools", "#links"]],
  },
  clients: {
    name: "Companion / CLI / SDK",
    kind: "Local consumers",
    summary:
      "Companion, sj CLI and SDK consumers of independent workload interfaces.",
    detail:
      "The independent telemetry interfaces, SDK and versioned NDJSON CLI are primary; the companion is one downstream consumer. The Go/Cobra sj CLI lives in cli/ and uses pinned, explicit-context Kubernetes transport for manual pause/resume/snapshot and existing independent telemetry adapters for traces. Standard kubeconfig/current-context selection needs no registration; optional --context/--kubeconfig overrides or saved aliases are supported. Each operation pins its resolved context, API server and cluster UID; target, protocol, ownership/hold and final runtime checks always apply. The faster lifecycle default omits extra dry-run/repeated preflight; --safe enables them without changing server-side enforcement. Invalid explicit selections never fall back. Native sj snapshot download uses a private SAS receipt and verifies all four artifacts without Azure login, mise or an external downloader; it never creates another snapshot. It never needs a companion process or issues direct runsc commands. Network controllers collect continuously with bounded durable replay; guest syscalls use installed-policy subscriptions and bounded memory replay. Consumer Stop never stops the network controllers or other readers; sj collect is a separate, acknowledged cluster-wide service. Dashboard keeps infrastructure above collapsible Workload/System sections. Profiles has a Simple summary and an Advanced policy editor backed by the shared offline profile-bundles processor. Unresolved policy semantics remain unknown. Neither view proves live permissions or changes syscall capture. The separately deployed engine can request reviewed, enrolled pause holds; its deterministic judge requires explicit human release. Pause never expires. Frontend assets use no-store caching. Azure identities survive refresh but readiness and current public/private API hostnames are rechecked before Kubernetes access. Outdated companion credentials require an explicit refresh confirmation and validated atomic replacement of only that cluster's private file; cancellation preserves drafts and credentials. Client selection never changes the terminal's default context.",
    links: [
      ["Profile summary", "#profiles"],
      ["Workload syscalls", "#gvisor-telemetry"],
      ["gVisor diagnostics (System)", "#capability/gvisor-diagnostics"],
      ["Network controllers", "#insight/network"],
      ["Pause / resume", "#capability/gvisor-pause"],
      ["Snapshot", "#capability/gvisor-snapshot"],
      [
        "Credential route configuration",
        "#architecture/network/credential-gateway",
      ],
      ["Data Processing", "#architecture/correlation"],
      ["Processing companion", "http://127.0.0.1:8001"],
    ],
  },
  lab: {
    name: "Straightjacket",
    kind: "AKS security lab",
    summary:
      "Ephemeral AKS with workload sandboxing, fail-closed admission and default-deny networking.",
    detail:
      "Every namespace outside the explicit platform-owned system list is workload scope, including default and kube- lookalikes. This is a declared reference architecture, not discovered topology, health or proof of enforcement.",
    drill: "platform",
    links: [
      ["Dashboard", "#dashboard"],
      ["Profiles", "#profiles"],
    ],
  },
  api: {
    name: "AKS API + admission",
    kind: "Managed control plane",
    summary: "Authenticates requests and enforces admission before scheduling.",
    detail:
      "Kyverno CEL policies default and validate workload runtime, placement, restricted execution and trust mounts. Native ValidatingAdmissionPolicy/Deny backstops remain effective if Kyverno webhooks deregister. The scheduler selects verified workload nodes through RuntimeClass.",
    drill: "trust",
    links: [["Workload admission", "#capability/kyverno"]],
  },
  system: {
    name: "System pool",
    kind: "Fixed platform capacity",
    summary:
      "One fixed system node in non-HA dev; reusable default two. Platform controllers run here.",
    detail:
      "The explicit non-HA dev configuration uses one 4-vCPU system node, sized separately from 2-vCPU workload nodes. Its failure, restart or upgrade interrupts platform controllers; a single-node choice requires regional Azure validation. System nodes retain CriticalAddonsOnly taints. Cilium, Envoy, Tetragon and certificate-cache node agents also run on applicable system nodes: they are not exclusive to the workload pool. All enabled pools use Secure Boot and vTPM. Dedicated Hosts are opt-in, not the default.",
    links: [["Observed system nodes", "#pool/system"]],
  },
  workload: {
    name: "Workload pool",
    kind: "Autoscaled Linux nodes",
    summary:
      "gVisor-ready workload nodes host isolated application Pod sandboxes.",
    detail:
      "The dev workload pool starts at one node and scales from one to two through AKS Cluster Autoscaler, independently of the optional processing pool. Unschedulable Pods with resource requests drive node scale-out; CPU usage alone does not. Pulumi preserves the autoscaler's live count. The privileged installer maintains a protected runtime-ready label. Workload Pods require gVisor and restricted execution; platform agents use explicit system namespaces, not a workload exemption label.",
    drill: "runtime",
    links: [["Observed workload nodes", "#pool/workloads"]],
  },
  processing: {
    name: "Data Processing",
    kind: "Independent downstream consumer",
    summary:
      "Separate AKS cluster and project for the FOSS engine; the lab does not depend on it.",
    detail:
      "Source implementation, not live inventory. The standalone top-level correlation-engine/ project owns its services, authenticated APIs, dependencies and independent Pulumi infrastructure/state. The source names the dev cluster data-processing-straightjacket-dev; existing AKS resources are not renamed in place. Adopting the name on an existing cluster requires separately approved replacement and data migration; the picker retains actual Azure-discovered names. Its Azure CNI Overlay/Calico platform needs exact calico-system and tigera-operator admission exemptions, separate from the workload lab's system list; running engine services alone do not prove network-policy enforcement. Each cluster explicitly selects a fixed one-node system baseline for non-HA dev, plus one workload or processing node: four baseline VMs. The reusable system-count default remains two. A system-node failure, restart or upgrade interrupts platform controllers. Workload and processing pools independently autoscale 1-2 in their respective clusters. Ingestion/operator identity belongs to the engine cluster; only the control adapter receives scoped workload-cluster credentials. The lab and other consumers do not depend on this engine. Same-cluster placement remains an explicit optional adapter. Node scale-out is not service HA or verified sizing; scale-in must respect durable state. No cluster or service is deployed by this view.",
    drill: "correlation",
    links: [
      ["Data Processing architecture", "#architecture/correlation"],
      ["Processing companion", "http://127.0.0.1:8001"],
    ],
  },
  "source-bridge": {
    name: "Source bridges",
    kind: "Optional / independent adapter",
    optional: true,
    summary:
      "Independent network, gVisor SDK and node/application log adapters feed durable ingestion.",
    detail:
      "The network bridge subscribes to the same-user Unix socket broker for explicitly selected network, DNS, HTTP or packet sources. Use --sources network dns for metadata-only collection; the default selects all four, and selecting a disabled source fails visibly without enabling it. The bounded native bridge uses the independent gVisor Session SDK for installed-policy guest syscalls and Sentry diagnostics, plus explicit-context Kubernetes log streams for owned Tetragon exporters and exact workload containers. Four independent source senders each retain one ordered in-flight batch, avoiding cross-source transport blocking. Idle log connections resume only for the same Pod/container identity, with timestamp-replay uncertainty visible. Original capture/epoch/sequence remain distinct from durable journal positions. Bounded batches advance only after durable acceptance; drain-only recovery needs no replacement capture. Startup gaps and native loss remain visible, not a lossless promise. Stopping this consumer releases only its memberships, not another consumer or the network controllers. Workload and engine identities are verified separately. Telemetry and engine tool pins belong to their own projects; no companion process/configuration, public broker or shared SQLite mount is required.",
    links: [
      ["Existing source interfaces", "#architecture/network/network-broker"],
    ],
  },
  "node-metrics": {
    name: "Node metric sampler",
    kind: "Independent / explicit opt-in",
    optional: true,
    summary:
      "CPU, memory and node conditions from both clusters, separate from event collection.",
    detail:
      "The engine-owned local sampler reads node inventory and metrics.k8s.io through two explicit identity-checked kubeconfigs. It writes bounded gauge history directly to PostgreSQL using a metrics-only credential and verified TLS, not through the companion or the eight-source Kafka stream. Setup requires explicit approval; opening a dashboard never starts it. One-time snapshots are labelled, and readings expire after three minutes rather than appearing healthy forever. No paid Azure monitoring, node agent, workload policy change or Kubernetes write authority is added. Only node names, pools and measurements reach Grafana; credentials and node UIDs stay private.",
    links: [["Processing companion", "http://127.0.0.1:8001"]],
  },
  "engine-ingress": {
    name: "Ingestion / durable outbox",
    kind: "Optional / authenticated service",
    optional: true,
    summary:
      "Preserves original observations and evidence before acknowledging source progress.",
    detail:
      "Validates cluster/broker identity, versioned events and explicit missing ranges. Raw objects are retained before a PostgreSQL transaction commits receipts, source progress and Kafka-publish intents. Delivery is at least once with stable identities; failed storage is never acknowledged as durable success. Private service authentication is separate from the companion's trusted-localhost boundary.",
    links: [],
  },
  kafka: {
    name: "Apache Kafka",
    kind: "Optional / Apache-2.0",
    optional: true,
    summary:
      "Bounded durable processing transport, separate from source replay and permanent evidence.",
    detail:
      "Self-hosted Apache Kafka feeds Flink and independent query projections. It does not own source collection or authorize workload actions. Bounded outbox groups retain stable source partition keys and advance only after every delivery acknowledgement. Health metrics and session state are distinct from source loss. Retention and quotas are explicit; a single broker on one processing node is not highly available. Stable event IDs handle redelivery without claiming exactly-once Kubernetes effects. Kafka has no bundled web UI; a separate Kafka UI is not installed.",
    links: [
      ["Processing companion", "http://127.0.0.1:8001"],
      ["Separate inspection log", "#architecture/network/inspection-log"],
      [
        "Apache Kafka licence",
        "https://github.com/apache/kafka/blob/trunk/LICENSE",
      ],
    ],
  },
  flink: {
    name: "Apache Flink",
    kind: "Optional / Apache-2.0",
    optional: true,
    summary:
      "Fast rules and stateful temporal correlation produce candidate findings, not direct actions.",
    detail:
      "A real Java KafkaSource-to-KafkaSink job emits a finding promptly on five distinct denied network attempts within 60 seconds. Bounded state, replay isolation and persistent checkpoints preserve uncertainty. Compatible upgrades retain the serialized observation identity and POJO layout; REST readiness alone is not recovered-job proof. Narrow ConfigMap access supports HA metadata; Flink has no sandbox-control credentials. Other detection packs remain future work. Exactly-once internal state does not make outputs or Kubernetes effects exactly once. Signals can open a fixed, identity-checked loopback tunnel after explicit acknowledgement: its administrative UI has no built-in login and can cancel or modify jobs. The tunnel closes after 30 minutes or when leaving Signals/disconnecting.",
    links: [
      ["Processing companion", "http://127.0.0.1:8001"],
      [
        "Apache Flink licence",
        "https://github.com/apache/flink/blob/master/LICENSE",
      ],
    ],
  },
  coordinator: {
    name: "Incident coordinator",
    kind: "Optional / PostgreSQL state",
    optional: true,
    summary:
      "Owns audited incidents, evidence preservation, alerts and identity-bound control decisions.",
    detail:
      "The engine's control adapter alone receives a scoped workload-cluster credential; Flink, judge, ingestion and operator authentication never reuse it. Core controllers accept independently RBAC-authorized consumers rather than an engine-specific allowlist. Durable exact intents, protocol-1 rollout discovery and fresh Pod/runtime bindings precede control. Only enrolled Pod UIDs and the reviewed rule can request pause. The deterministic judge retains for human review; explicit revision-checked release affects its own controller-owned hold. Other incident/manual holds remain active. A target-cluster outage is unknown control, not a reason to resume, and retained evidence remains accessible through the processing cluster.",
    links: [
      ["Existing lifecycle interface", "#architecture/runtime/lifecycle"],
    ],
  },
  judge: {
    name: "Judge workers",
    kind: "Optional / deterministic review",
    optional: true,
    summary:
      "Deterministic uncertainty and human review, isolated from the fast detection path.",
    detail:
      "The first judge returns an uncertain, bounded assessment: denied attempts do not prove benign intent, and no verdict automatically resumes a sandbox. Workers receive no cluster credentials or execution tools. The replaceable judge interface leaves Microsoft Foundry as a future optional adapter, requiring separate evidence-consent, authentication, residency, licensing and cost review. No hosted model receives evidence now. Captured prompts/logs remain untrusted data; hidden provider reasoning cannot be recovered from TLS traffic.",
    links: [],
  },
  evidence: {
    name: "Evidence retention",
    kind: "Optional / persistent evidence",
    optional: true,
    summary:
      "Retains original accepted observations and hash-bound incident evidence.",
    detail:
      "Original records are stored before acknowledgement in bounded immutable packs; individual SHA-256 references and legacy objects remain readable. Durable byte reservations survive failed ingress transactions, and PostgreSQL maps individual objects to pack locations. This avoids per-event directory scans and network-file flushes without evicting pending work. Bounded HTTP assembly distinguishes complete messages from incomplete exchanges. The operator reads through a read-only mount and audited API; source-progress counts use a restricted database view. Azure storage encryption does not protect a compromised running service. Retention maintenance, SBOM enrichment and snapshot analysis remain future work; never resume a suspected workload to obtain a snapshot.",
    links: [],
  },
  "event-query": {
    name: "ClickHouse Server",
    kind: "Optional / Apache-2.0",
    optional: true,
    summary:
      "Self-hosted FOSS event analytics and investigation projections, not ClickHouse Cloud.",
    detail:
      "Stores event/cluster IDs, signal and mode, ingress time, entities and raw-evidence references without replacing PostgreSQL incident/action state. Bounded Kafka batches avoid one tiny MergeTree part per observation. Explicit partition commits follow ClickHouse acknowledgement and durable query receipts. Raw packet/body content remains in protected evidence storage; metadata projections are not proof of complete capture. No commercial ClickHouse service or enterprise subscription is required.",
    links: [
      [
        "ClickHouse Server licence",
        "https://github.com/ClickHouse/ClickHouse/blob/master/LICENSE",
      ],
    ],
  },
  "operator-api": {
    name: "Operator API / Grafana",
    kind: "Optional / separate interfaces",
    optional: true,
    summary:
      "Authenticated operator APIs and six curated aggregate Grafana dashboards.",
    detail:
      "The private operator API retains cases, timeline/graph projections, audited evidence reads, per-source ingestion/projection counts and revision-checked human decisions. The rejected incident-review page remains removed. The independent processing companion in companions/processing owns Signals on localhost:8001 and a fixed engine-only connection, not the workload app's picker/database. Six Grafana dashboards cover overview, delivery, coverage, review, network destinations and node resources. Private transactional indexes expose aggregate counts and reviewed DNS/IP/port labels, not raw events, Pod identities, URLs, headers, bodies or report text. Blocked domains require observed DNS policy drops; IP/port rankings count egress observations, not unique connections. Node metrics use the separate opt-in sampler or labelled snapshots, with expiring usage and visible collection status. Kafka lag and live capture health are not fabricated. Calico/API-egress readiness remains a separate console check. Verified TLS, existing login settings and saved dashboards are preserved. Flink is administrative, not read-only. Neither app owns collection or automatic workload control.",
    links: [
      ["Processing companion", "http://127.0.0.1:8001"],
      [
        "Grafana OSS licence",
        "https://github.com/grafana/grafana/blob/main/LICENSE",
      ],
    ],
  },
  otel: {
    name: "OpenTelemetry inputs",
    kind: "Planned / additional sources",
    summary:
      "Future logs, metrics and genuine distributed spans complement the existing source interfaces.",
    detail:
      "Adapters preserve source versus observed time, optional trace context and attribution confidence. Application-supplied trace IDs are not attestation or control authority. HTTP inspection is not equivalent to distributed tracing. Security-required ingestion is not silently sampled; display sampling remains a separate consumer choice.",
    links: [],
  },
  pki: {
    name: "Local CFSSL",
    kind: "Operator machine",
    summary:
      "Keeps the signing root local; issues static leaves or an optional online intermediate.",
    detail:
      "The default path signs a fixed-SAN leaf during deployment. Optional managed inspection signs a path-length-zero intermediate into a separate signing vault; cert-manager then issues short-lived leaves for reviewed profile destinations. The root signing key never enters Key Vault, Pulumi inputs/outputs, the companion or node trust stores. Public upstream roots come separately from locked certifi. This is profile-update issuance, not first-handshake signing or a universal wildcard.",
    drill: "trust",
    links: [
      ["PKI reference", "#product/cfssl"],
      ["Managed inspection", "#architecture/inspection"],
    ],
  },
  "inspection-vault": {
    name: "Inspection signing vault",
    kind: "Optional / separate Key Vault",
    optional: true,
    summary: "Stores only the online intermediate, never the offline root key.",
    detail:
      "A separate vault and exact inspection-pki federation isolate signing authority from the existing proxy reader and workload public-trust identity. Its dedicated CSI consumer runs on system nodes only. This public-endpoint lab vault is not a Private Endpoint deployment.",
    links: [["Certificate trust", "#capability/tls"]],
  },
  "inspection-cache": {
    name: "Issuer CSI consumer",
    kind: "Optional / system-node Deployment",
    optional: true,
    summary:
      "Mounts the intermediate and synchronizes the platform-only issuer Secret.",
    detail:
      "A dedicated service account can read only the inspection-issuer secret in the separate signing vault. Unlike the proxy certificate-cache DaemonSet, this consumer is restricted to system nodes. Workload Pods receive no signing material.",
    links: [["Managed inspection", "#architecture/inspection"]],
  },
  "inspection-controller": {
    name: "cert-manager / CA Issuer",
    kind: "Optional / managed certificate controller",
    optional: true,
    summary:
      "Issues and renews 24-hour exact-hostname leaves in platform Secrets.",
    detail:
      "Enabled by pki.managed_inspection. The namespace-scoped controller signs through the protected intermediate; it is not a custom proxy. Leaves go directly to Kubernetes TLS Secrets and Envoy SDS, not back through Key Vault/CSI. Renewal runs independently of the companion. Intermediate renewal remains a reviewed offline-root operation; no first-handshake issuance is claimed. Full-body capture currently rejects managed-profile HTTPS policies in the legacy mirror. The separate mandatory web gate prepares managed leaves for both baseline and profile grants through Pulumi.",
    links: [
      ["Profiles", "#profiles"],
      ["TLS inspection", "#capability/tls"],
      ["Mandatory web gate", "#architecture/network/inspection-gate"],
    ],
  },
  "inspection-review": {
    name: "Reviewed profile update",
    kind: "Optional / operator control path",
    optional: true,
    summary:
      "Prepares certificates before applying approved HTTPS policy grants.",
    detail:
      "The shared compiler derives certificate requests from exact HTTPS rules without granting DNS or egress. The profile review shows certificate preparation, waits for current readiness, then rechecks policy, Pod, namespace and cluster identities before native writes. Failure or expiry leaves grants unapplied and reports any certificates already created. No Secret values are read and no workload commands run. Collection remains independent and keeps its existing explicit-loss contract.",
    links: [["Profiles", "#profiles"]],
  },
  vault: {
    name: "Azure Key Vault",
    kind: "PKI-only RBAC vault",
    summary:
      "Stores public lab trust and proxy TLS material, never the root signing key.",
    detail:
      "Exact Entra Workload Identity federation lets the proxy CSI reader access the PKI vault. Application CSI examples can read only public lab trust. Lookup below reads the selected cluster's SecretProviderClass and Azure resource metadata, never certificate or Secret values. The base vault has a public HTTPS endpoint, not a configured Private Endpoint.",
    resource: "vault",
    drill: "trust",
    links: [["TLS inspection & certificates", "#capability/tls"]],
  },
  blob: {
    name: "Private snapshot Blob",
    kind: "Optional Azure storage",
    summary:
      "Completed leave-running checkpoints, uploaded by a dedicated workload identity.",
    detail:
      "The optional sandbox controller provisions private LRS Blob storage and account-scoped RBAC. Immutable operation-scoped artifacts publish manifest.json last. Downloads use short-lived read-only HTTPS SAS URLs and the operator's data-plane permissions. Restore into a replacement Pod and snapshot-to-SBOM processing are not implemented.",
    optional: true,
    links: [
      ["Saved snapshots", "#snapshots"],
      ["Snapshot a sandbox", "#capability/gvisor-snapshot"],
    ],
  },
  cloud: {
    name: "Azure Monitor / Sentinel",
    kind: "Optional paid collection",
    summary:
      "Explicit opt-in diagnostic and runtime collection routes; off by default.",
    detail:
      "Local Hubble, Tetragon stdout and metrics do not require paid Azure ingestion. Platform-only diagnostics and a configured runtime pipeline are different states; configuration does not prove ingestion. The companion discovers routes and links but never enables billable collection.",
    optional: true,
    links: [["Cloud monitoring", "#capability/sentinel"]],
  },
  "workload-nsg": {
    name: "Workload NSG deny rules",
    kind: "Azure network boundary",
    optional: true,
    summary: "Shared transport denies, independent of the host datapath.",
    detail:
      "The NSG exists by default; its shared outbound denies are opt-in. Pulumi renders the same TCP/UDP 53 and 853 and UDP 443 denies for Cilium workload endpoints (world) and the workload-subnet NSG (Internet service tag). Azure also covers node processes and any processing nodes on this subnet, not the system pool. It sees neither namespaces nor hostnames. TCP 443 still relies on Cilium and Envoy for exact-domain HTTPS inspection. This view does not report live enforcement.",
    links: [
      ["Workload endpoint policy", "#architecture/network/cilium"],
      [
        "Shared egress deny rules",
        "https://akingscote.github.io/straightjacket/workload-sandbox.html#optional-shared-egress-denies",
      ],
    ],
  },
  origin: {
    name: "Allowed external origin",
    kind: "External system",
    summary:
      "Exact configured destinations over inspected HTTPS, not broad internet access.",
    detail:
      "DNS lookup permission alone never authorizes a connection. Cilium FQDN/port rules and Envoy TLS/HTTP authority checks must agree. Envoy validates upstream public trust. The reviewed development HTTP/80 extension is separate; QUIC and arbitrary external ports are not implicitly allowed.",
    drill: "network",
    links: [["Network policies", "#capability/network-policies"]],
  },
  installer: {
    name: "gVisor installer",
    kind: "Privileged workload-node DaemonSet",
    summary:
      "Reconciles pinned runsc, containerd integration and verified runtime readiness.",
    detail:
      "Verifies the pinned archive/checksum and active CRI handler; preserves AKS containerd configuration. Restarts containerd only when needed. Reconciles inert host canary files on workload nodes, including scale-out and reimage. File coverage is separate from runtime readiness and Tetragon policy state. It also supervises the node-owned telemetry agent and packages the separate fixed, protocol-1 node-PCAP helper. Node capture requires explicit CLI/SDK scope acknowledgement and a reviewed installer rollout; it is not started implicitly. This is custom lab integration, not Microsoft's managed sandboxing runtime.",
    links: [
      ["gVisor settings", "#product/gvisor"],
      ["Canary opens (host events)", "#insight/tetragon"],
    ],
  },
  containerd: {
    name: "containerd / runsc",
    kind: "Node runtime",
    summary:
      "The gvisor RuntimeClass selects the custom runsc handler on ready workload nodes.",
    detail:
      "The installer adds a dedicated containerd import/drop-in rather than replacing the managed configuration. runsc uses systrap, not nested KVM. System workloads keep their normal runtime; missing or unready gVisor cannot silently fall back to runc.",
    links: [["gVisor settings", "#product/gvisor"]],
  },
  pod: {
    name: "Workload Pod sandbox",
    kind: "gVisor isolation boundary",
    summary:
      "One Sentry per Pod sandbox; application and init containers share its guest kernel.",
    detail:
      "The diagram shows a reference multi-container Pod, not a deployed workload. Containers in one Pod share its network namespace; loopback traffic between them is not Pod-to-Pod endpoint policy enforcement. Lifecycle and guest capture are sandbox-wide, even when events retain container attribution.",
    links: [["Pods & containers", "#insight/nodes"]],
  },
  app: {
    name: "Containers A + B",
    kind: "Restricted application processes",
    summary:
      "Application stdout is separate from runtime diagnostics and guest syscall observations.",
    detail:
      "New workload containers run non-root, without privilege escalation or Linux capabilities, and receive public CA trust file mounts. These are example containers; the diagram does not imply applications are deployed. Custom certificate stores and certificate pinning need explicit integration.",
    links: [
      ["Application logs", "#insight/logs"],
      ["Library", "#library"],
    ],
  },
  sentry: {
    name: "Sentry / guest syscalls",
    kind: "Per-sandbox gVisor kernel",
    summary:
      "Handles guest syscalls in user space; host eBPF does not see equivalent guest activity.",
    detail:
      "The installed native SecCheck policy selects sandbox-wide raw guest syscall points and context. Workload > Telemetry > Workload syscalls displays that profile/policy and only subscribes; it cannot change capture rules. Native Sentry diagnostics support warning/info/debug controls separately under System > Telemetry > gVisor diagnostics. Neither application stdout nor host Tetragon events substitute for guest syscalls. Capture selects observations, not syscall allow/deny decisions.",
    links: [
      ["Workload syscalls", "#gvisor-telemetry"],
      ["gVisor diagnostics (System)", "#capability/gvisor-diagnostics"],
    ],
  },
  gofer: {
    name: "Gofer",
    kind: "Host-side filesystem helper",
    summary:
      "A separate runsc helper outside Sentry's sandbox provides access to the configured container filesystem.",
    detail:
      "Gofer is not the guest kernel, an application container or a network proxy. runsc can use separate gofer processes for the containers in a multi-container Pod; the diagram groups that role rather than claiming an observed process count. With Directfs, the Gofer supplies restricted mount file descriptors and Sentry can perform file-descriptor-relative operations directly, so not every file operation needs a Gofer RPC. This is a reference of the runtime architecture, not a live check of filesystem mode or processes.",
    links: [
      ["gVisor settings", "#product/gvisor"],
      [
        "gVisor Gofer and Directfs",
        "https://gvisor.dev/blog/2023/06/27/directfs/",
      ],
    ],
  },
  application: {
    name: "Application container",
    kind: "Example workload container",
    summary:
      "Runs application processes inside its Pod's shared Sentry, with its own image/root filesystem but a shared Pod network namespace.",
    detail:
      "This is an illustrative container, not a discovered workload. Restricted admission requires non-root execution, no privilege escalation and dropped Linux capabilities. Application stdout/stderr is distinct from Sentry diagnostics and guest seccheck. Containers in the same Pod share its sandbox-wide pause/resume and guest capture; same-Pod loopback is not a separate Cilium endpoint-policy boundary.",
    links: [
      ["Application logs", "#insight/logs"],
      ["Pods & containers", "#insight/nodes"],
    ],
  },
  "cilium-agent-container": {
    name: "cilium-agent",
    kind: "Platform agent container",
    summary:
      "Watches Kubernetes endpoints and policies, programs the host eBPF datapath and handles the DNS proxy.",
    detail:
      "The cilium-agent container owns node-side CNI and endpoint-policy reconciliation. It configures selected L7 redirection to the separate cilium-envoy container; it is not the application's guest kernel. It also supplies flow observations for Hubble. The named container is a reference to the platform agent, not a live Pod selection.",
    links: [
      ["Cilium policies", "#product/cilium"],
      ["Network flows", "#insight/flows"],
    ],
  },
  "envoy-container": {
    name: "cilium-envoy",
    kind: "Platform L7 proxy container",
    summary:
      "Runs Envoy's HTTP/TLS proxy for flows explicitly redirected by Cilium.",
    detail:
      "This container terminates configured inspection TLS, applies HTTP/authority constraints and verifies upstream trust using Cilium-synchronized TLS contexts. It is not a sidecar inside each application Pod and does not automatically receive every network flow. Proxy key material must not be copied into application trust.",
    links: [["TLS inspection", "#capability/tls"]],
  },
  "tetragon-container": {
    name: "tetragon",
    kind: "Host tracing agent container",
    summary:
      "Loads host-kernel eBPF programs, watches tracing policy and produces Tetragon events.",
    detail:
      "This is the host instrumentation process, separate from the export-stdout log consumer. Host events may be attributed to Pods, but they are not equivalent to syscalls handled inside gVisor Sentry. Host enforcement against runtime processes can affect the entire sandbox.",
    links: [
      ["Host events", "#insight/tetragon"],
      ["Host policies (System)", "#capability/host-policies"],
    ],
  },
  "tetragon-export": {
    name: "export-stdout",
    kind: "Tetragon log-export container",
    summary:
      "Exposes Tetragon's exported JSON events through container stdout for log consumers.",
    detail:
      "This container is the log-output path, not the eBPF policy loader or a guest syscall collector. Reading its stdout does not imply durable storage or paid Azure ingestion. Application logs, native Sentry diagnostics and guest seccheck remain separate sources.",
    links: [["Host event viewer", "#insight/tetragon"]],
  },
  agent: {
    name: "Shared telemetry agent",
    kind: "Inside existing installer",
    summary:
      "One collector per sandbox/source, shared by companion, CLI and SDK consumers.",
    detail:
      "A private node Unix socket and fixed Kubernetes exec bridge expose installed-policy inspection and subscriptions without a public port, separate broker or new DaemonSet. The first subscriber starts the installed native policy; the last release stops capture. Policy changes or invalid configuration close affected streams visibly and require a fresh subscription. Consumers cannot supply capture rules. Workload output uses the companion's Operations console; CLI and SDK consumers need no companion. Bounded memory replay retains separate upstream, collector-queue and replay loss. Core delivery is not yet lossless. Guest events are memory-only; native diagnostic files are volatile and rotated. This agent does not pause, resume or snapshot workloads.",
    links: [
      ["Workload syscalls", "#gvisor-telemetry"],
      ["gVisor diagnostics (System)", "#capability/gvisor-diagnostics"],
    ],
  },
  "capture-policy": {
    name: "Native capture policy",
    kind: "Mounted ConfigMap",
    summary:
      "Installed profile and native SecCheck trace points, independent of viewers.",
    detail:
      "assets/runtime/telemetry-policy.yaml declares the workload-observation capture profile and guest-activity policy: selected raw file, process and socket syscall points with identity context. Pulumi mounts its JSON in the installer; the node agent supplies only its owned Unix sink. A new node-agent deployment is required before older installations support this interface. This is separate from the deployment policy bundle and is not inferred from a selected local draft. Inspection does not start collection. Subscriptions are bound to the inspected policy revision and the exact Pod sandbox. No startup history, durable delivery, payload buffers or syscall enforcement is claimed.",
    links: [["Observed capture policy", "#gvisor-telemetry"]],
  },
  lifecycle: {
    name: "Sandbox controller",
    kind: "Optional workload-node DaemonSet",
    summary:
      "Identity-bound SandboxOperation pause, resume and leave-running snapshot requests.",
    detail:
      "Independent of the companion and telemetry agent. Node-local CRI/Pod UID/runtime checks bind each operation to the intended sandbox. Protocol-1 SandboxControl ledgers retain controller-owned, manual and unknown holds, with authenticated admission and CAS/process fencing. Admission handles omitted primary-request subresource metadata while preserving controller-only status/ledger writes and immutable specifications. Namespace-only CLI pause/resume uses eight concurrent workers over a fixed Pod-UID cohort, reports partial outcomes and never rolls back successful actions. After its reviewed rollout, the controller runs up to eight independent pause/resume workers per node; same-sandbox native fences and ledger CAS remain serial. This is not an atomic namespace freeze. Release affects only the actor's named hold; legacy resume cannot bypass protected/unknown holds. Require a homogeneous controller rollout and fresh native identity before coordinated actions. Pause is indefinite; client wait timeouts and restarts never resume a Pod. Snapshot rejects active/unresolved holds and briefly suspends an otherwise running sandbox before the controller uploads all artifacts using Workload Identity. The operator CLI can explicitly issue a ten-minute container read/list SAS using the operator's Azure login; it is not stored in Kubernetes or the manifest, and a download prefix does not narrow its authorization. Companion download links remain per-file. Matching-runtime offline statefile inspection is not a disk export or process-attribution service. Replacement-Pod restore is not exposed.",
    optional: true,
    links: [
      ["Pause / resume", "#capability/gvisor-pause"],
      ["Snapshot", "#capability/gvisor-snapshot"],
    ],
  },
  cilium: {
    name: "Cilium + host eBPF",
    kind: "CNI / endpoint policy",
    summary:
      "Default-deny Pod networking, DNS/FQDN policy and selected L7 redirection.",
    detail:
      "The Cilium agent configures host datapaths; eBPF is not inside Sentry. Inter-Pod traffic reaches host endpoint enforcement, including same-node peers. Allowed L7 traffic may be redirected to Envoy. Cilium replaces kube-proxy. DNS proxy visibility is not an egress authorization grant.",
    drill: "network",
    links: [
      ["Cilium policies", "#product/cilium"],
      ["Network policies", "#capability/network-policies"],
      ["Shared Azure deny rules", "#architecture/network/workload-nsg"],
    ],
  },
  envoy: {
    name: "Cilium Envoy",
    kind: "Host-side L7 proxy",
    summary: "Inspects selected HTTP/TLS flows and verifies upstream TLS.",
    detail:
      "Envoy remains the Cilium-managed node proxy, not a custom implementation or workload sidecar. The default path uses a fixed-SAN leaf synchronized through CSI. Optional managed profile inspection uses cert-manager leaves delivered through SDS after certificate preparation; neither mode signs on the first handshake. Both verify upstream TLS against a separate public CA bundle. Generic transparent credentials use native headerMatches REPLACE with platform Secret references, preserving original URLs. Exact caller/origin scope, safe Hubble redaction and conflicting-policy checks remain required; full-body capture is incompatible with injection. Managed profile certificates do not silently change the separate credential-binding workflow or capture compatibility rules. Certificates never grant shared egress. The optional explicit Envoy Gateway is a separate legacy mode; source support is not proof of live authorization.",
    links: [
      ["TLS inspection", "#capability/tls"],
      ["Envoy reference", "#product/envoy"],
      ["Managed certificates", "#architecture/inspection"],
      ["Mandatory web gate", "#architecture/network/inspection-gate"],
      [
        "Credential injection gateway",
        "#architecture/network/credential-gateway",
      ],
    ],
  },
  dns: {
    name: "Cluster DNS",
    kind: "DNS service / Cilium proxy path",
    summary:
      "Profile DNS rules permit lookups; allowed names do not open network connections.",
    detail:
      "DNS baselines and profile-only additions resolve to native Cilium DNS matching. Exact destination, transport and TLS restrictions remain independent. Broad provider wildcards include customer-controlled destinations and are not an authorization or trust decision.",
    links: [["Domain lists", "#domains"]],
  },
  peer: {
    name: "Another Pod sandbox",
    kind: "Separate workload endpoint",
    summary:
      "Pod-to-Pod connectivity requires explicit ingress and egress allows.",
    detail:
      "Namespace names do not grant trust. Both selected endpoint directions must permit the connection; otherwise default-deny remains. Same-Pod loopback is a different boundary from communication between Pod sandboxes.",
    links: [["Network policies", "#capability/network-policies"]],
  },
  hubble: {
    name: "Hubble Relay",
    kind: "Network observation",
    summary:
      "Exports bounded allowed/denied flow and selected L7 metadata from Cilium.",
    detail:
      "Independent Cilium-network and DNS controllers read separate Hubble streams. DNS is handled by Cilium's DNS proxy, not Envoy. Relay tunnels require explicit loopback acknowledgement. Hubble itself is not durable or lossless; the separate broker retains bounded replay after receipt. The direct companion viewer remains available.",
    links: [["Network flow viewer", "#insight/flows"]],
  },
  "network-broker": {
    name: "Network telemetry controllers",
    kind: "Independent local service / SDK",
    summary:
      "Continuous network, DNS, HTTP and packet sources with independent concurrent consumers.",
    detail:
      "Explicitly started outside the companion. Four source interfaces share private Unix-socket subscriptions and bounded durable SQLite replay. Consumers retain their own sequence cursors; closing one never stops collection or another consumer. Source loss, replay gaps, startup and lease-rollover gaps remain explicit. No automatic pause/resume, public port or lossless-delivery claim. New Pods attach after discovery, not before first execution.",
    links: [
      ["Cilium network events", "#insight/network"],
      ["DNS observations", "#insight/dns"],
      ["Decrypted HTTP", "#insight/http"],
      ["Packet capture", "#insight/packets"],
    ],
  },
  "packet-capture": {
    name: "Raw packet collector",
    kind: "Fixed installer helper",
    summary:
      "Continuous sandbox packets and separate explicit node-wide sessions, not Hubble metadata.",
    detail:
      "The continuous helper derives the exact gVisor sandbox network namespace from CRI and streams Ethernet observations to the independent broker. A separate protocol-1 helper captures all current/new host interfaces, including host loopback, on one explicitly selected workload node. It independently verifies node UID and host-netns scope; platform/other workload traffic requires separate acknowledgement. sj start pcap runs in the foreground, Ctrl+C stops only that session, and sj export pcap writes Linux cooked PCAP plus identity/interface/loss metadata. Node sessions go directly to their CLI/SDK owner, not the sandbox broker or this app's packet viewer. No arbitrary PID, path, interface or BPF input is accepted. Both paths retain visible loss and leave TLS encrypted. Guest-internal loopback and earlier drops are not guaranteed covered. System-pool node capture and strict zero-loss delivery are not implemented. This reference does not prove deployment or live coverage.",
    links: [["Sandbox packets / PCAP export", "#insight/packets"]],
  },
  "http-collector": {
    name: "Decrypted HTTP collector",
    kind: "Separate Envoy ext_proc observer",
    summary:
      "Streams sensitive HTTP headers, body chunks and trailers independently of Hubble.",
    detail:
      "Explicitly acknowledged controllers manage scoped HTTPS mirrors with exact DNS/FQDN/SNI/TLS restrictions and cleanup leases. An egress-scope workload retains only its exact inspected policy, never the shared domains or HTTP/80 grant; capture checks its UID/generation and selector and restores that scoped path on cleanup. Stable DNS-only rules for inspected origins may coexist without broadening the selected scope. Wildcards, extra routes/ports, capture-label selectors and unknown policies fail compatibility review. Read-only observation messages use private Unix sockets. HTTP/SSE body chunks can reveal actual provider-hosted search events in real time even when direct searched-site access is denied; this observes the provider API, not its internal network or an automatic semantic verdict. Collection does not block workloads. Hubble redaction does not sanitize this source, including manual Authorization keys. The companion subscribes explicitly and displays bounded decoded previews in Operations. The independent CLI highlights paired request/response URLs and statuses, streams readable multiline bodies and omits repeated sequence/Pod-UID bookkeeping from payload blocks. Its HTTP text view hides routine zero-drop health heartbeats, but retains loss/error notices and leaves raw replay unchanged. Opening that page never starts collection or routing. Neither original TLS framing nor arbitrary encrypted-protocol decryption is claimed.",
    links: [
      ["Decrypted HTTP consumer", "#insight/http"],
      ["Compare the blocking gate", "#architecture/network/inspection-gate"],
    ],
  },
  "inspection-gate": {
    name: "HTTP inspection gate",
    kind: "Workload-node ext_proc DaemonSet",
    optional: true,
    summary:
      "Once enabled, Cilium Envoy waits for Kafka acceptance before releasing each HTTP request or response frame.",
    detail:
      "The inspection_gate stack option renders mandatory redirects for approved HTTP/80 and HTTPS/443 destinations in all non-system namespaces. Managed certificates precede grants. The installer publishes private CRI-verified sandbox and container membership; the gate checks source address, SNI and authority, never caller-supplied identity headers. Stale bindings and missing receipts stop further delivery. Earlier bytes cannot be recalled. This is separate from the observer. No unknown-host signing, credential injection, guest loopback or live qualification is claimed.",
    links: [
      [
        "Existing non-blocking observer",
        "#architecture/network/http-collector",
      ],
      [
        "Deployment and failure contract",
        "https://akingscote.github.io/straightjacket/strict-telemetry.html#managed-workload-egress",
      ],
      [
        "Managed certificates",
        "#architecture/inspection/inspection-controller",
      ],
      ["Node identity source", "#architecture/runtime/installer"],
    ],
  },
  "signal-exporter": {
    name: "Signal exporter",
    kind: "Independent SDK consumer",
    optional: true,
    summary:
      "Forwards independent network, gVisor, container and platform observations to sj.signals.v1.",
    detail:
      "The export service follows the private network broker with durable cursors and discovers running Pods for its own renewable guest and Sentry memberships. Container logs, Tetragon host events, Kyverno admission logs, Kubernetes Events and node metrics have separate attribution. Capture limits, attachment gaps and native loss remain visible. It does not control web forwarding or hold workloads. Node-wide PCAP and paid monitoring are not implicitly enabled.",
    links: [
      ["Native sessions", "#architecture/runtime/agent"],
      ["Network controllers", "#architecture/network/network-broker"],
    ],
  },
  "inspection-log": {
    name: "Restricted signal topics",
    kind: "Independent Kafka service",
    optional: true,
    summary:
      "sj.http.v1 carries inspected web frames; sj.signals.v1 carries the other exported signals.",
    detail:
      "Use a separately provisioned, replicated service with pinned cluster/topic IDs, mutual TLS, scoped identities and finite retention. Only the broker acknowledges publication. HTTP records keep the exchange ID, sequence and sensitive body bytes. The signal exporter retains source positions and coverage information. This is not the optional processing engine's single-broker example.",
    links: [["Processing engine Kafka", "#architecture/correlation/kafka"]],
  },
  "signal-subscribers": {
    name: "Kafka subscribers",
    kind: "Distributed processing hosts",
    optional: true,
    summary:
      "Each live reader gets its own copy. Each named group has independent offsets, and replicas within a group split the work.",
    detail:
      "sj subscribe and the Python SDK connect directly using a private mTLS identity and pinned Kafka and workload cluster IDs. No Kubernetes access is required. Select a namespace/Pod, Pod UID, container or gVisor sandbox. Shared sandbox membership is opt-in and never proves which container sent HTTP traffic. Filters are not access controls. Replay is bounded by Kafka retention. Processing does not block HTTP forwarding.",
    links: [
      [
        "Create a subscriber",
        "https://akingscote.github.io/straightjacket/subscribers.html",
      ],
    ],
  },
  tetragon: {
    name: "Tetragon",
    kind: "Host eBPF observation",
    summary:
      "Host-kernel events exported by tetragon / export-stdout, not guest syscall telemetry.",
    detail:
      "The platform baseline exports exact-path workload-host canary opens to stdout without a companion or central sink. An open is not proof of escape. Development v6 separately includes an observe-only profile policy for file-open metadata and TCP connections. Profile loaders accept that bundled specification, not arbitrary cluster-wide probes, signals or overrides. Host events are not guest syscalls, and collector readiness is not ingestion proof.",
    links: [
      ["Host events", "#insight/tetragon"],
      ["Tetragon policies", "#product/tetragon"],
    ],
  },
  kyverno: {
    name: "Kyverno + native guards",
    kind: "Admission / namespace reconciliation",
    summary:
      "Mutates safe defaults and denies runtime, placement and restricted-execution bypasses.",
    detail:
      "Modern CEL policies cover Pods, standard controller templates and CronJobs explicitly. Namespace reconciliation excludes explicit system names in both triggers and targets. Native API-server Deny backstops protect the boundary if Kyverno deregisters its webhooks. Admission does not execute pause/snapshot commands.",
    links: [
      ["Workload admission", "#capability/kyverno"],
      ["Admission policies", "#product/kyverno"],
    ],
  },
  identity: {
    name: "Entra Workload Identity",
    kind: "Exact service-account federation",
    summary:
      "OIDC tokens grant narrowly scoped Azure RBAC, not wildcard workload credentials.",
    detail:
      "The proxy PKI service account has the dedicated vault reader role. The bootstrap workload example can read only the public root; other namespaces need their own exact federation for optional CSI access. Snapshot uploads use a separate account-scoped identity. No credentials are embedded in manifests.",
    links: [["Workload Identity reference", "#product/workload-identity"]],
  },
  csi: {
    name: "CSI + certificate cache",
    kind: "Managed provider / cache DaemonSet",
    summary:
      "Real cache mounts fetch PKI material and keep synchronized Secrets present.",
    detail:
      "CSI runs on Linux nodes, not solely beside Kyverno on the system pool. A SecretProviderClass alone does not fetch or synchronize anything: actual read-only certificate-cache mounts consume it. Private proxy material reaches Kubernetes Secrets and Envoy; it is not copied into application trust.",
    links: [
      ["CSI reference", "#product/csi"],
      ["TLS inspection & certificates", "#capability/tls"],
    ],
  },
  secrets: {
    name: "Envoy TLS contexts",
    kind: "Kubernetes Secrets / Cilium sync",
    summary:
      "lab-proxy-tls holds private proxy material; lab-origin-trust holds public upstream roots.",
    detail:
      "lab-root-ca contains only the public ca.crt. Optional sj-inspection-* leaves are generated by cert-manager directly into platform Secrets; the existing lab-proxy-tls still uses Key Vault/CSI. Cilium delivers both through SDS and never fetches directly from Key Vault. lab-origin-trust comes from locked certifi. The companion never reads private Secret values.",
    links: [["TLS inspection", "#capability/tls"]],
  },
  trust: {
    name: "Public workload trust",
    kind: "Namespace ConfigMaps / file mounts",
    summary:
      "Kyverno distributes public roots and injects standard-path trust mounts for new Pods.",
    detail:
      "One logical bundle of public roots plus the lab CA is mounted read-only at six conventional Linux CA-file compatibility paths. No update-ca-certificates command runs in workloads. New managed destination leaves chain to the existing root and need no per-destination Pod restart. Root replacement still needs reviewed recreation because subPath mounts are snapshots. Node OS trust is unchanged; custom stores, pinning and ephemeral containers need explicit support.",
    links: [["TLS inspection & trust", "#capability/tls"]],
  },
  datapath: {
    name: "Cilium endpoint enforcement",
    kind: "Host-kernel eBPF datapath",
    summary:
      "Default-deny ingress and egress for workload endpoints, with selected L7 redirection to Envoy.",
    detail:
      "The agent programs endpoint policy in the host kernel. Traffic between Pod sandboxes crosses endpoint enforcement even on the same node. Same-Pod loopback is not a separate endpoint. DNS permission does not grant network access; allowed HTTPS still passes Envoy inspection and upstream trust checks. The optional egress-scope label excludes only shared DNS/HTTPS and reviewed HTTP/80 grants, never default deny or admission. A matching exact inspected policy is required; the label alone grants nothing. Pulumi renders the exclusions without rewriting immutable profile snapshots. Companion reconciliation preserves that deployed capability rather than upgrading platform selectors implicitly.",
    drill: "network",
    links: [["Network policies", "#capability/network-policies"]],
  },
  probes: {
    name: "Tetragon host probes",
    kind: "Host-kernel eBPF programs",
    summary:
      "Host tracing and policy hooks feed Tetragon, not equivalent guest syscall events.",
    detail:
      "Tetragon loads eBPF programs into the host kernel and exports observations through its agent and export-stdout container. gVisor handles application syscalls inside Sentry, so host tracing is not a substitute for guest seccheck. Enforcement against host runtime processes may affect a whole Pod sandbox.",
    links: [["Host events", "#insight/tetragon"]],
  },
  future: {
    name: "Snapshot-to-SBOM",
    kind: "Future work / unavailable",
    summary:
      "The original diagram's proposed snapshot analysis is not implemented.",
    detail:
      "Stored checkpoints can be browsed and downloaded. There is no snapshot-to-SBOM processor, replacement-Pod restore service or automated fleet analysis in this repository. This item deliberately has no execution control.",
    links: [["Saved snapshots", "#snapshots"]],
  },
  driver: {
    name: "Secrets Store CSI",
    kind: "Managed driver + Azure provider",
    summary:
      "Node-local CSI mounts use exact Workload Identity to fetch the configured Key Vault objects.",
    detail:
      "The AKS-managed driver and Azure provider run on Linux nodes. A SecretProviderClass describes the objects, but an actual certificate-cache mount triggers retrieval and Secret synchronization. CSI does not change host OS trust. The proxy reader can fetch the PKI vault; the workload example is scoped to the public root only.",
    links: [["Secrets Store CSI reference", "#product/csi"]],
  },
  "credential-gateway": {
    name: "Envoy credential gateway",
    kind: "Optional / Kubernetes platform service",
    optional: true,
    summary:
      "Legacy explicit-URL injection; transparent mode uses Cilium Envoy.",
    detail:
      "Optional Envoy Gateway 1.10.0 runs its controller and one managed data plane on the existing system pool in straightjacket-system, outside gVisor workload sandboxes. Its internal ClusterIP listener receives HTTP on 8080. A Kubernetes HTTPRouteFilter references a Secret's credential key and overwrites one reviewed header; a fixed Envoy Backend permits one exact FQDN on verified HTTPS/443. DynamicResolver is not enabled, and workload-supplied Host/destination choices cannot select another origin. The companion or independent sj credentials configure command manages the same five owned route/policy resources through Kubernetes, never through the proxy or a companion dependency. The CLI defaults to server dry-run; --apply rechecks identities and versions before sequential writes. Partial writes remain explicit. Neither client requests the Secret object or its value. The CLI refuses in-place upstream/Secret/header retargeting to avoid mixed credential bindings; Secret-value rotation is a separate operator process. Cilium grants one caller namespace/Pod selector to the private data plane and that data plane to one upstream. This is separate from Cilium's TLS-inspection Envoy path and is not installed by Library. Source implementation and successful writes are not live routing or enforcement proof.",
    drill: "network",
    links: [["Credential injection", "#capability/credential-gateway"]],
  },
  "credential-secret": {
    name: "HTTP credential Secret",
    kind: "Optional / platform-only Secret",
    optional: true,
    summary:
      "Platform Envoy consumes credentials; workload Pods receive no Secret mount.",
    detail:
      "An operator separately creates and rotates one Secret in straightjacket-system through the reviewed Secret-management process, not source, command arguments, Pulumi state or companion notes. Transparent mode synchronizes it to Cilium's protected SDS namespace; legacy mode uses Envoy Gateway. Envoy consumes the credential entry as the complete HTTP header value and replaces the header before forwarding. The Secret is never mounted in workload Pods; the companion and sj CLI use its reference only. The existing PKI-only Key Vault remains unchanged. Kubernetes and host administrators can access platform Secrets. Safe Hubble redaction is mandatory for transparent mode. Access is namespace/label and network scoped, not end-user authentication; writers in the allowed namespace can create matching labels. Upstream budget, rate and permission controls remain necessary.",
    links: [],
  },
  "credential-upstream": {
    name: "Configured HTTPS upstream",
    kind: "Optional / external service",
    optional: true,
    summary: "One reviewed hostname, path prefix and HTTP method set.",
    detail:
      "The Envoy credential gateway forwards to one exact hostname on HTTPS/443 using system CA trust, with a reviewed path prefix and HTTP methods. Caller Pods use the private gateway URL without receiving the credential. This route does not grant those Pods direct upstream access. Other additive network policies must be reviewed separately. Request bodies, upstream permissions, rate limits and billing remain application/operator responsibilities; credential injection is not application authentication or content inspection.",
    links: [],
  },
};

const appearance = {
  operator: ["external", "user.svg"],
  clients: ["external", "straightjacket.svg"],
  lab: ["workload", "aks.svg"],
  api: ["system", "kubernetes.svg"],
  system: ["system", "aks.svg"],
  workload: ["workload", "aks.svg"],
  processing: ["future", "aks.svg"],
  "source-bridge": ["future"],
  "node-metrics": ["future"],
  "engine-ingress": ["future"],
  kafka: ["future"],
  flink: ["future", "flink.png"],
  coordinator: ["future"],
  judge: ["future"],
  evidence: ["future"],
  "event-query": ["future"],
  "operator-api": ["future"],
  otel: ["future"],
  pki: ["trust", "cloudflare.svg"],
  "inspection-vault": ["trust", "keyvault.svg"],
  "inspection-cache": ["trust"],
  "inspection-controller": ["system"],
  "inspection-review": ["external", "straightjacket.svg"],
  vault: ["trust", "keyvault.svg"],
  blob: ["external"],
  cloud: ["system", "sentinel.svg"],
  "workload-nsg": ["system"],
  origin: ["external"],
  installer: ["agent", "gvisor.svg"],
  containerd: ["runtime", "gvisor.svg"],
  pod: ["runtime", "gvisor.svg"],
  peer: ["runtime", "gvisor.svg"],
  app: ["agent"],
  sentry: ["runtime", "gvisor.svg"],
  gofer: ["trust", "gvisor.svg"],
  application: ["agent"],
  "cilium-agent-container": ["agent", "cilium.svg"],
  "envoy-container": ["agent", "envoy.svg"],
  "tetragon-container": ["agent", "tetragon.svg"],
  "tetragon-export": ["agent", "tetragon.svg"],
  agent: ["runtime", "gvisor.svg"],
  "capture-policy": ["runtime", "gvisor.svg"],
  lifecycle: ["agent", "gvisor.svg"],
  cilium: ["agent", "cilium.svg"],
  envoy: ["agent", "envoy.svg"],
  dns: ["trust", "cilium.svg"],
  hubble: ["external", "hubble.png"],
  "network-broker": ["external", "straightjacket.svg"],
  "packet-capture": ["agent", "cilium.svg"],
  "http-collector": ["agent", "envoy.svg"],
  "inspection-gate": ["agent", "envoy.svg"],
  "signal-exporter": ["external", "straightjacket.svg"],
  "inspection-log": ["trust"],
  "signal-subscribers": ["external"],
  tetragon: ["agent", "tetragon.svg"],
  kyverno: ["system", "kyverno.svg"],
  identity: ["system", "identity.svg"],
  csi: ["trust", "keyvault.svg"],
  secrets: ["trust", "keyvault.svg"],
  trust: ["trust"],
  datapath: ["kernel", "cilium.svg"],
  probes: ["kernel", "tetragon.svg"],
  future: ["future"],
  driver: ["trust", "keyvault.svg"],
  "credential-gateway": ["system", "envoy.svg"],
  "credential-secret": ["trust"],
  "credential-upstream": ["external"],
};

const applicationParts = ["A", "B", "C", "D"].map((letter) => ({
  id: `container-${letter.toLowerCase()}`,
  label: `Container ${letter}`,
  component: "application",
}));

// Coordinates belong to the reference views, never to discovered cluster state.
const views = {
  context: {
    title: "1 / Context",
    subtitle: "The lab, its users and external dependencies",
    description:
      "Local tools control an ephemeral Azure lab. External systems remain outside the workload trust boundary.",
    width: 1100,
    height: 920,
    boxes: [
      [340, 160, 400, 245, "AKS / workload lab", "workload"],
      [340, 450, 400, 185, "Data Processing", "future"],
    ],
    nodes: [
      ["operator", 35, 40, 260],
      ["clients", 35, 240, 260],
      ["network-broker", 35, 460, 280],
      ["pki", 35, 680, 260],
      ["lab", 400, 240, 280],
      ["vault", 800, 40, 265],
      ["origin", 800, 240, 265],
      ["blob", 800, 440, 265],
      ["processing", 400, 495, 280, { height: 120 }],
      ["cloud", 400, 700, 280],
      ["operator-api", 800, 680, 265, { height: 130 }],
    ],
    edges: [
      ["operator", "clients", "uses", "control"],
      ["clients", "lab", "Kubernetes APIs", "control"],
      ["lab", "network-broker", "separate telemetry sources", "observe"],
      ["network-broker", "clients", "independent subscriptions", "observe"],
      ["network-broker", "processing", "opt-in ingestion", "observe"],
      ["processing", "operator-api", "authenticated APIs", "observe"],
      [
        "operator-api",
        "clients",
        "separate processing companion",
        "observe",
        [
          [1100, 745],
          [1100, 875],
          [20, 875],
          [20, 295],
        ],
        [550, 875],
      ],
      ["lab", "processing", "gVisor / node / app logs", "observe"],
      [
        "pki",
        "vault",
        "leaf + public root",
        "control",
        [
          [325, 730],
          [325, 20],
          [930, 20],
        ],
      ],
      ["lab", "vault", "CSI / identity", "control"],
      ["lab", "origin", "inspected egress", "data"],
      ["lab", "blob", "optional snapshot", "control"],
      ["lab", "cloud", "opt-in collection", "observe"],
    ],
  },
  platform: {
    title: "2 / Platform",
    subtitle: "Deployment boundaries and capability ownership",
    description:
      "Your original topology, expanded rather than flattened: two multi-container sandboxes, node agents, host eBPF, admission and separate certificate paths. Example Pods, not live inventory.",
    width: 1800,
    height: 1600,
    detailed: true,
    boxes: [
      [260, 150, 1100, 870, "", "workload"],
      [1400, 150, 370, 400, "", "system"],
      [285, 1285, 1485, 240, "", "future"],
      [285, 220, 260, 655, "Custom DaemonSets", "group"],
      [575, 220, 755, 240, "Platform DaemonSets / node agents", "group"],
      [
        575,
        865,
        755,
        135,
        "Host Linux kernel / eBPF - outside the gVisor guest",
        "kernel",
      ],
    ],
    nodes: [
      [
        "clients",
        20,
        210,
        210,
        {
          height: 145,
          body: [
            "Explicit cluster context",
            "Companion, CLI or SDK",
            "Independent consumers",
          ],
        },
      ],
      [
        "api",
        1400,
        20,
        370,
        {
          body: [
            "New Pod / controller request",
            "API-server native Deny backstops",
          ],
        },
      ],
      [
        "workload",
        285,
        167,
        1040,
        {
          height: 55,
          variant: "heading",
          name: "Workload Linux node(s)",
          body: [
            "Dev: 1-2 nodes / autoscaled / Secure Boot + vTPM / protected gVisor-ready label / Dedicated Host opt-in",
          ],
        },
      ],
      [
        "system",
        1420,
        167,
        330,
        {
          height: 55,
          variant: "heading",
          name: "System Linux node(s)",
          body: ["2 fixed / Secure Boot + vTPM"],
        },
      ],
      [
        "installer",
        305,
        270,
        220,
        {
          height: 235,
          body: [
            "Pinned runsc + containerd",
            "CRI / readiness reconciliation",
            "Capture policy / host canaries",
          ],
        },
      ],
      [
        "agent",
        320,
        385,
        190,
        {
          height: 95,
          name: "Telemetry agent",
          body: ["Shared sandbox sessions", "Private Unix socket"],
        },
      ],
      [
        "lifecycle",
        305,
        550,
        220,
        {
          height: 130,
          body: [
            "Pause / explicit Resume",
            "Leave-running checkpoint",
            "SandboxOperation API",
          ],
        },
      ],
      [
        "csi",
        305,
        725,
        220,
        {
          height: 115,
          name: "Certificate cache",
          body: [
            "Actual read-only CSI mounts",
            "Keep synced Secrets present",
            "All Linux nodes",
          ],
        },
      ],
      [
        "envoy",
        595,
        270,
        225,
        {
          height: 145,
          body: [
            "HTTP proxy / TLS inspection",
            "Host filtering + upstream TLS",
          ],
          containers: [
            {
              id: "cilium-envoy",
              label: "cilium-envoy",
              component: "envoy-container",
            },
          ],
        },
      ],
      [
        "cilium",
        840,
        270,
        225,
        {
          height: 145,
          name: "Cilium agent",
          body: ["Policy watch / eBPF config", "DNS proxy + FQDN rules"],
          containers: [
            {
              id: "cilium-agent",
              label: "cilium-agent",
              component: "cilium-agent-container",
            },
          ],
        },
      ],
      [
        "tetragon",
        1085,
        270,
        225,
        {
          height: 145,
          body: ["Policy watch / host eBPF", "Canary opens + host events"],
          containers: [
            {
              id: "tetragon",
              label: "tetragon",
              component: "tetragon-container",
            },
            {
              id: "export-stdout",
              label: "export-stdout",
              component: "tetragon-export",
            },
          ],
        },
      ],
      [
        "pod",
        575,
        520,
        330,
        {
          height: 215,
          variant: "sandbox",
          name: "gVisor sandbox 1",
          pod: "Pod 1",
          containers: applicationParts.slice(0, 2),
        },
      ],
      [
        "peer",
        975,
        520,
        330,
        {
          height: 215,
          variant: "sandbox",
          name: "gVisor sandbox 2",
          pod: "Pod 2",
          containers: applicationParts.slice(2),
        },
      ],
      [
        "datapath",
        595,
        915,
        455,
        {
          height: 65,
          name: "Cilium endpoint enforcement",
          body: ["Default-deny / explicit peers / redirect selected L7"],
        },
      ],
      [
        "probes",
        1080,
        915,
        230,
        { height: 65, body: ["Host events, not guest syscalls"] },
      ],
      [
        "kyverno",
        1420,
        260,
        330,
        {
          height: 125,
          body: [
            "CEL mutation + validation",
            "gVisor / placement / restricted Pods",
            "Public trust mounts before scheduling",
          ],
        },
      ],
      [
        "credential-gateway",
        1420,
        410,
        330,
        {
          height: 120,
          body: [
            "HTTP header from platform Secret",
            "Fixed HTTPS upstream / optional",
          ],
        },
      ],
      [
        "identity",
        1420,
        565,
        330,
        {
          height: 100,
          body: [
            "Exact service-account federation",
            "Separate PKI and snapshot RBAC",
          ],
        },
      ],
      [
        "driver",
        1420,
        715,
        330,
        {
          height: 90,
          body: [
            "Managed on Linux nodes",
            "Mount-triggered / read-only PKI fetch",
          ],
        },
      ],
      [
        "vault",
        1420,
        855,
        330,
        {
          height: 110,
          body: [
            "Public root CA + proxy leaf / key",
            "Never the root signing key",
          ],
        },
      ],
      [
        "pki",
        1420,
        1000,
        330,
        {
          height: 90,
          body: [
            "Deployment-time fixed-SAN leaf",
            "Root signing key remains local",
          ],
        },
      ],
      [
        "trust",
        575,
        1090,
        755,
        {
          height: 125,
          body: [
            "Public CA bundle / namespace ConfigMaps / new-Pod admission mounts",
            "/etc/ssl/certs/ca-certificates.crt  /etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem  /etc/pki/tls/cacert.pem  + two other CA paths",
            "No proxy keys in application trust. Node OS trust is unchanged.",
          ],
        },
      ],
      [
        "blob",
        20,
        550,
        210,
        {
          height: 130,
          body: [
            "Private snapshot storage",
            "Workload Identity upload",
            "manifest.json published last",
          ],
        },
      ],
      [
        "future",
        20,
        725,
        210,
        { height: 110, body: ["Snapshot analysis / SBOM", "NOT IMPLEMENTED"] },
      ],
      [
        "origin",
        20,
        910,
        210,
        {
          height: 110,
          name: "Allowed origin",
          body: [
            "Exact allowed destinations",
            "Inspected HTTPS / verified TLS",
          ],
        },
      ],
      [
        "network-broker",
        20,
        1080,
        260,
        {
          height: 160,
          body: [
            "Network + DNS + HTTP + packets",
            "Concurrent consumers / bounded replay",
            "No automatic workload pause",
          ],
        },
      ],
      [
        "processing",
        305,
        1300,
        1445,
        {
          height: 65,
          variant: "heading",
          name: "Data Processing",
          body: [
            "Own project/state / dev: 1 fixed system node + processing 1-2 / non-HA / no lab dependency",
          ],
        },
      ],
      [
        "kafka",
        315,
        1390,
        300,
        {
          height: 110,
          body: [
            "OPT-IN / durable transport",
            "Independent consumers / bounded replay",
          ],
        },
      ],
      [
        "flink",
        645,
        1390,
        300,
        {
          height: 110,
          body: [
            "OPT-IN / fast correlation",
            "Findings, not direct workload actions",
          ],
        },
      ],
      [
        "coordinator",
        975,
        1390,
        340,
        {
          height: 110,
          body: [
            "OPT-IN / audited decisions",
            "Controller-owned holds before release",
          ],
        },
      ],
      [
        "evidence",
        1345,
        1390,
        400,
        {
          height: 110,
          body: [
            "OPT-IN / private persistent evidence",
            "Separate from source and browser replay",
          ],
        },
      ],
    ],
    annotations: [
      [
        1420,
        1125,
        [
          "Also on applicable system nodes:",
          "Cilium / Envoy / Tetragon / CSI cache",
          "Kyverno is not the whole system pool.",
        ],
        "system",
      ],
      [
        595,
        1038,
        [
          "Every non-system namespace is workload scope. Same-Pod loopback is not a separate Cilium endpoint.",
        ],
        "workload",
      ],
    ],
    edges: [
      ["cilium", "network-broker", "network / DNS observations", "observe"],
      ["envoy", "network-broker", "separate HTTP observations", "observe"],
      ["network-broker", "clients", "source subscriptions", "observe"],
      ["kafka", "flink", "events", "observe"],
      ["flink", "coordinator", "findings", "observe"],
      ["coordinator", "evidence", "retain", "control"],
      [
        "network-broker",
        "kafka",
        "opt-in ingestion",
        "observe",
        [
          [150, 1260],
          [465, 1260],
        ],
        [150, 1290],
      ],
      [
        "coordinator",
        "lifecycle",
        "owned hold / explicit release",
        "control",
        [
          [1145, 1550],
          [250, 1550],
          [250, 615],
        ],
        [750, 1550],
      ],
      [
        "clients",
        "api",
        "Explicit-context Kubernetes APIs",
        "control",
        [
          [245, 280],
          [245, 65],
        ],
        [800, 65],
      ],
      [
        "api",
        "kyverno",
        "Admission",
        "control",
        [
          [1380, 65],
          [1380, 322],
        ],
        [1480, 245],
      ],
      [
        "kyverno",
        "peer",
        "Mutate + validate before scheduling",
        "control",
        [
          [1380, 322],
          [1380, 490],
          [1140, 490],
        ],
        [1150, 490],
      ],
      [
        "lifecycle",
        "pod",
        "Pause / Resume / checkpoint",
        "control",
        [
          [555, 615],
          [555, 500],
          [740, 500],
        ],
        [730, 510],
      ],
      [
        "pod",
        "agent",
        "Guest syscalls + Sentry diagnostics",
        "observe",
        [
          [740, 800],
          [555, 800],
          [555, 435],
        ],
        [770, 820],
      ],
      [
        "peer",
        "agent",
        "",
        "observe",
        [
          [1140, 800],
          [555, 800],
          [555, 435],
        ],
      ],
      ["pod", "datapath", "Pod networking", "data", [[740, 850]], [740, 860]],
      [
        "peer",
        "datapath",
        "",
        "data",
        [
          [1140, 840],
          [1030, 840],
        ],
      ],
      [
        "cilium",
        "datapath",
        "Program endpoint policy",
        "control",
        [
          [920, 435],
          [920, 895],
        ],
        [1040, 885],
      ],
      [
        "datapath",
        "envoy",
        "Selected L7 to Envoy",
        "data",
        [
          [940, 895],
          [940, 480],
          [707, 480],
        ],
        [1050, 845],
      ],
      [
        "envoy",
        "origin",
        "Inspected HTTPS only",
        "data",
        [
          [565, 342],
          [565, 885],
          [245, 885],
          [245, 965],
        ],
        [400, 905],
      ],
      [
        "probes",
        "tetragon",
        "Host events / canary opens",
        "observe",
        [
          [1345, 947],
          [1345, 342],
        ],
        [1235, 835],
      ],
      ["lifecycle", "blob", "upload", "control"],
      ["identity", "driver", "OIDC / scoped RBAC", "control"],
      ["vault", "driver", "Fetch configured objects", "control"],
      ["pki", "vault", "Leaf + public root", "control"],
      [
        "driver",
        "csi",
        "CSI mount / mount-driven Secret synchronization",
        "control",
        [
          [1380, 760],
          [1380, 1065],
          [415, 1065],
        ],
        [870, 1075],
      ],
      [
        "csi",
        "envoy",
        "CSI Secret sync",
        "control",
        [
          [550, 782],
          [550, 445],
          [707, 445],
        ],
        [710, 455],
      ],
      [
        "kyverno",
        "trust",
        "Public bundle only",
        "control",
        [
          [1785, 322],
          [1785, 1152],
        ],
        [1500, 1152],
      ],
    ],
  },
  runtime: {
    title: "3 / Components",
    subtitle: "Sandbox runtime & shared interfaces",
    description:
      "Telemetry is node-owned and shared across consumers, with explicit loss reporting rather than a lossless-delivery guarantee. Lifecycle control remains an independent optional DaemonSet.",
    width: 1100,
    height: 835,
    boxes: [
      [
        5,
        130,
        1065,
        550,
        "Workload Linux node / host-root trust boundary",
        "workload",
      ],
      [315, 180, 335, 300, "Pod sandbox / one guest kernel", "runtime"],
      [690, 180, 350, 300, "Existing gvisor-installer DaemonSet", "group"],
    ],
    nodes: [
      ["clients", 350, 20, 320],
      [
        "capture-policy",
        15,
        200,
        245,
        {
          height: 130,
          body: [
            "Native SecCheck trace points",
            "Policy-owned subscriptions",
            "Profile + policy revision",
          ],
        },
      ],
      [
        "app",
        340,
        230,
        280,
        {
          height: 100,
          body: ["Restricted / shared Pod sandbox"],
          containers: applicationParts.slice(0, 2),
        },
      ],
      ["sentry", 340, 370, 280],
      ["gofer", 15, 370, 245],
      ["installer", 720, 230, 290],
      ["agent", 720, 370, 290],
      ["containerd", 340, 550, 280],
      ["lifecycle", 720, 550, 290],
      ["blob", 720, 715, 290],
      ["tetragon", 15, 550, 245],
    ],
    edges: [
      [
        "capture-policy",
        "agent",
        "Installed configuration",
        "control",
        [
          [275, 265],
          [275, 150],
          [1055, 150],
          [1055, 415],
        ],
        [830, 155],
      ],
      ["agent", "sentry", "Trace setup", "control"],
      ["app", "sentry", "guest syscalls", "data"],
      ["sentry", "gofer", "File access", "data"],
      [
        "sentry",
        "agent",
        "seccheck / diagnostics",
        "observe",
        [
          [670, 415],
          [670, 500],
          [865, 500],
        ],
      ],
      [
        "agent",
        "clients",
        "exec / shared streams",
        "observe",
        [
          [1080, 415],
          [1080, 120],
          [510, 120],
        ],
      ],
      [
        "clients",
        "lifecycle",
        "SandboxOperation",
        "control",
        [
          [1090, 80],
          [1090, 595],
        ],
        [1040, 360],
      ],
      [
        "installer",
        "containerd",
        "reconcile runtime",
        "control",
        [
          [665, 275],
          [665, 525],
          [480, 525],
        ],
      ],
      ["containerd", "sentry", "runsc / systrap", "control"],
      ["lifecycle", "containerd", "runsc control", "control"],
      ["lifecycle", "blob", "identity / upload", "control"],
      [
        "containerd",
        "tetragon",
        "host events only",
        "observe",
        [
          [480, 660],
          [140, 660],
        ],
      ],
    ],
  },
  network: {
    title: "3 / Components",
    subtitle: "Network enforcement & observation",
    description:
      "Cilium and Envoy enforce workload policy on the host. The optional web gate makes broker acceptance mandatory on approved routes. The legacy credential gateway and observer are separate, incompatible paths.",
    width: 1480,
    height: 1560,
    boxes: [
      [
        20,
        25,
        1060,
        700,
        "AKS / workload and host network boundaries",
        "workload",
      ],
      [1100, 25, 360, 700, "Optional gateway / system pool", "system"],
      [
        20,
        1165,
        1440,
        375,
        "Opt-in gated egress / independent signal distribution, not live deployment status",
        "future",
      ],
    ],
    nodes: [
      ["pod", 65, 85, 270],
      ["peer", 765, 85, 270],
      ["cilium", 400, 270, 300],
      ["dns", 65, 400, 270],
      ["envoy", 765, 400, 270],
      ["hubble", 400, 520, 300],
      [
        "workload-nsg",
        765,
        755,
        270,
        {
          height: 145,
          body: [
            "Deny external DNS + QUIC ports",
            "Subnet-wide; no hostname checks",
          ],
        },
      ],
      ["origin", 765, 1010, 270],
      ["tetragon", 65, 260, 270],
      ["packet-capture", 65, 565, 270],
      ["http-collector", 765, 565, 270],
      ["network-broker", 400, 790, 300, { name: "Network controllers" }],
      ["clients", 400, 1010, 300],
      [
        "credential-gateway",
        1120,
        400,
        320,
        {
          height: 155,
          body: [
            "Private HTTP / TCP 8080",
            "Overwrite header from Secret",
            "Fixed HTTPS upstream / system trust",
          ],
        },
      ],
      ["credential-secret", 1120, 170, 320, { height: 130 }],
      ["credential-upstream", 1120, 810, 320, { height: 120 }],
      [
        "inspection-gate",
        55,
        1220,
        320,
        {
          height: 140,
          body: [
            "Cilium Envoy / HTTP and HTTPS",
            "Node-local CRI identity binding",
            "No receipt: withhold the frame",
          ],
        },
      ],
      [
        "inspection-log",
        575,
        1300,
        330,
        {
          height: 140,
          body: [
            "sj.http.v1 / sensitive body bytes",
            "sj.signals.v1 / other sources",
            "Independent replicated broker",
          ],
        },
      ],
      [
        "signal-subscribers",
        1105,
        1300,
        320,
        {
          height: 140,
          body: [
            "Direct mTLS / sj subscribe",
            "Pod, container or sandbox filters",
            "Independent copies or shared work",
          ],
        },
      ],
      [
        "signal-exporter",
        55,
        1380,
        320,
        {
          height: 140,
          body: [
            "Network, DNS, packets",
            "Guest, runtime, logs, host events",
            "Admission, Events, node metrics",
          ],
        },
      ],
    ],
    edges: [
      [
        "envoy",
        "inspection-gate",
        "blocking ext_proc",
        "control",
        [
          [1080, 460],
          [1080, 1145],
          [215, 1145],
        ],
        [620, 1145],
      ],
      ["inspection-gate", "inspection-log", "mTLS publish / ACK", "control"],
      ["signal-exporter", "inspection-log", "mTLS publish", "data"],
      ["inspection-log", "signal-subscribers", "read committed", "observe"],
      ["pod", "cilium", "host endpoint", "data"],
      ["cilium", "peer", "explicit peer allow", "data"],
      ["cilium", "dns", "DNS rules", "control"],
      ["cilium", "envoy", "selected L7 redirect", "data"],
      [
        "cilium",
        "credential-gateway",
        "allowed callers / HTTP 8080",
        "data",
        [
          [1085, 315],
          [1085, 475],
        ],
        [900, 315],
      ],
      [
        "credential-secret",
        "credential-gateway",
        "Secret reference / header value",
        "control",
      ],
      ["credential-secret", "envoy", "SDS / transparent binding", "control"],
      [
        "credential-gateway",
        "credential-upstream",
        "inject header / verified HTTPS",
        "data",
      ],
      [
        "clients",
        "credential-gateway",
        "route configuration / Kubernetes API",
        "control",
        [
          [745, 1055],
          [745, 975],
          [1465, 975],
          [1465, 475],
        ],
        [1050, 975],
      ],
      [
        "envoy",
        "workload-nsg",
        "upstream TLS",
        "data",
        [
          [1060, 460],
          [1060, 825],
        ],
        [1000, 736],
      ],
      ["workload-nsg", "origin", "verified upstream TLS", "data"],
      ["cilium", "hubble", "flow metadata", "observe"],
      ["dns", "hubble", "DNS queries / responses", "observe"],
      ["pod", "packet-capture", "raw packet observations", "observe"],
      ["envoy", "http-collector", "decrypted HTTP", "observe"],
      ["hubble", "network-broker", "network + DNS sources", "observe"],
      ["packet-capture", "network-broker", "sandbox packets", "observe"],
      [
        "packet-capture",
        "clients",
        "explicit node sessions / PCAP",
        "observe",
        [
          [350, 640],
          [350, 1060],
        ],
        [190, 1010],
      ],
      ["http-collector", "network-broker", "HTTP source", "observe"],
      ["network-broker", "clients", "concurrent subscriptions", "observe"],
      [
        "pod",
        "tetragon",
        "host activity only",
        "observe",
        [
          [40, 200],
          [40, 490],
        ],
      ],
    ],
  },
  correlation: {
    title: "3 / Components",
    subtitle: "Data Processing",
    description:
      "Declared reference, not live inventory. A separate processing AKS consumes the lab's interfaces. Non-HA dev explicitly selects one fixed system node per cluster, with independent autoscaled user pools; deployment and live E2E require review.",
    width: 1600,
    height: 1270,
    boxes: [
      [20, 80, 650, 960, "Source interfaces / independent adapters", "group"],
      [690, 80, 880, 960, "Data Processing", "future"],
      [
        690,
        1070,
        880,
        170,
        "Separate workload AKS / authenticated protocol-1 control API",
        "workload",
      ],
    ],
    nodes: [
      [
        "network-broker",
        40,
        145,
        280,
        { height: 120, name: "Network controllers" },
      ],
      ["source-bridge", 350, 145, 280, { height: 120 }],
      ["agent", 40, 390, 280, { height: 120 }],
      ["otel", 350, 390, 280, { height: 120 }],
      ["tetragon", 40, 540, 280, { height: 110 }],
      ["app", 350, 540, 280, { height: 110, name: "Application stdout" }],
      ["node-metrics", 350, 700, 280, { height: 130 }],
      ["engine-ingress", 750, 145, 300, { height: 120 }],
      ["kafka", 1110, 145, 300, { height: 120 }],
      ["evidence", 750, 390, 300, { height: 120 }],
      ["flink", 1110, 390, 300, { height: 120 }],
      ["event-query", 750, 620, 300, { height: 120 }],
      ["coordinator", 1110, 620, 300, { height: 120 }],
      ["operator-api", 750, 870, 300, { height: 130 }],
      ["judge", 1110, 870, 300, { height: 120 }],
      ["lifecycle", 1110, 1120, 300, { height: 105 }],
      ["pod", 750, 1120, 300, { height: 105 }],
    ],
    annotations: [
      [
        45,
        320,
        [
          "Bridge shares broker host/UID.",
          "No public broker or shared SQLite mount.",
        ],
        "group",
      ],
      [
        45,
        710,
        [
          "Lab: 1 system + 1-2 workload nodes.",
          "Engine: 1 system + 1-2 processing nodes.",
          "Separate credentials and lifecycle.",
          "Initial total: 4 VMs, before surge.",
        ],
        "future",
      ],
      [
        45,
        830,
        [
          "Node autoscaling is not service HA.",
          "Stateful scale-in must be safe.",
          "FOSS does not remove Azure costs.",
          "No services start from this diagram.",
        ],
        "future",
      ],
      [
        45,
        960,
        [
          "Judge failure never resumes a sandbox.",
          "Human release affects only its own hold.",
          "Other incidents/manual holds remain.",
          "Foundry adapter is future / opt-in.",
        ],
        "future",
      ],
    ],
    edges: [
      ["network-broker", "source-bridge", "SDK", "observe"],
      [
        "agent",
        "source-bridge",
        "native SDK",
        "observe",
        [
          [335, 450],
          [335, 205],
        ],
        [335, 355],
      ],
      [
        "tetragon",
        "source-bridge",
        "node export logs",
        "observe",
        [
          [25, 595],
          [25, 280],
          [490, 280],
        ],
        [195, 285],
      ],
      [
        "app",
        "source-bridge",
        "container logs",
        "observe",
        [
          [650, 595],
          [650, 205],
        ],
        [650, 350],
      ],
      [
        "source-bridge",
        "engine-ingress",
        "private authenticated batches",
        "observe",
        undefined,
        [690, 125],
      ],
      [
        "otel",
        "engine-ingress",
        "future OTLP",
        "observe",
        [
          [660, 450],
          [660, 205],
        ],
        [660, 355],
      ],
      ["engine-ingress", "kafka", "outbox", "observe"],
      ["engine-ingress", "evidence", "retain raw evidence", "data"],
      ["kafka", "flink", "events", "observe"],
      [
        "kafka",
        "event-query",
        "projection",
        "observe",
        [
          [1080, 205],
          [1080, 680],
        ],
        [1080, 325],
      ],
      ["flink", "coordinator", "findings", "observe"],
      [
        "coordinator",
        "evidence",
        "preserve",
        "control",
        undefined,
        [1080, 565],
      ],
      ["coordinator", "judge", "assess", "control"],
      [
        "judge",
        "coordinator",
        "verdict only",
        "observe",
        [
          [1510, 930],
          [1510, 680],
        ],
        [1500, 815],
      ],
      ["event-query", "operator-api", "projection status", "observe"],
      [
        "node-metrics",
        "operator-api",
        "node samples / aggregate SQL",
        "observe",
        [
          [660, 765],
          [660, 935],
        ],
        [660, 850],
      ],
      [
        "evidence",
        "operator-api",
        "evidence",
        "observe",
        [
          [720, 450],
          [720, 935],
        ],
        [720, 815],
      ],
      [
        "coordinator",
        "operator-api",
        "cases / alerts",
        "observe",
        undefined,
        [1090, 820],
      ],
      [
        "operator-api",
        "coordinator",
        "human decision",
        "control",
        [
          [1070, 935],
          [1070, 680],
        ],
        [1050, 860],
      ],
      [
        "coordinator",
        "lifecycle",
        "hold / explicit release",
        "control",
        [
          [1550, 680],
          [1550, 1172],
        ],
        [1430, 1065],
      ],
      ["lifecycle", "pod", "runsc", "control"],
    ],
  },
  trust: {
    title: "3 / Components",
    subtitle: "Admission, identity & trust distribution",
    description:
      "Default fixed-SAN distribution. Private proxy material and public workload trust stay separate; the optional managed-inspection view shows live profile certificate preparation.",
    width: 1100,
    height: 800,
    boxes: [
      [
        20,
        230,
        1060,
        545,
        "AKS / public trust is not proxy key material",
        "trust",
      ],
    ],
    nodes: [
      ["pki", 45, 50, 270],
      ["vault", 415, 50, 270],
      ["api", 785, 50, 270],
      ["identity", 45, 280, 270],
      ["csi", 415, 280, 270],
      ["kyverno", 785, 280, 270],
      ["secrets", 415, 475, 270],
      ["trust", 785, 475, 270],
      ["envoy", 415, 670, 270],
      ["app", 785, 670, 270],
    ],
    edges: [
      ["pki", "vault", "fixed-SAN leaf + public CA", "control"],
      ["vault", "csi", "mounted PKI", "control"],
      ["identity", "csi", "OIDC / RBAC", "control"],
      ["api", "kyverno", "admission + guards", "control"],
      ["csi", "secrets", "mount-driven sync", "control"],
      ["secrets", "envoy", "Cilium Secret sync", "control"],
      ["kyverno", "trust", "public bundle only", "control"],
      [
        "pki",
        "trust",
        "public root + certifi",
        "control",
        [
          [345, 95],
          [345, 435],
          [920, 435],
        ],
      ],
      ["trust", "app", "new-Pod file mounts", "control"],
    ],
  },
  inspection: {
    title: "3 / Components",
    subtitle: "Optional managed inspection certificates",
    description:
      "cert-manager prepares approved hosts for Cilium Envoy. With the blocking gate, route and certificate changes go through the stack rather than the live profile writer. This is not first-handshake signing or live inventory.",
    width: 1100,
    height: 880,
    boxes: [
      [20, 240, 310, 420, "Workload public trust only", "workload"],
      [
        380,
        240,
        700,
        420,
        "Optional platform signing / managed Envoy",
        "system",
      ],
    ],
    nodes: [
      ["pki", 45, 55, 270],
      ["inspection-vault", 415, 55, 270],
      ["inspection-review", 785, 55, 270],
      ["trust", 45, 285, 270],
      ["inspection-cache", 415, 285, 270],
      ["inspection-controller", 785, 285, 270],
      ["app", 45, 495, 270],
      ["envoy", 415, 495, 270],
      ["secrets", 785, 495, 270],
      ["origin", 415, 730, 270],
    ],
    edges: [
      ["pki", "inspection-vault", "intermediate only", "control"],
      ["pki", "trust", "public root + public roots", "control"],
      [
        "inspection-vault",
        "inspection-cache",
        "dedicated CSI identity",
        "control",
      ],
      ["inspection-cache", "inspection-controller", "issuer Secret", "control"],
      [
        "inspection-review",
        "inspection-controller",
        "reviewed Certificate requests",
        "control",
      ],
      [
        "inspection-controller",
        "secrets",
        "short-lived leaves / renewal",
        "control",
      ],
      ["secrets", "envoy", "Cilium SDS", "control"],
      ["trust", "app", "automatic read-only bundle", "control"],
      ["app", "envoy", "approved HTTPS only", "data"],
      ["envoy", "origin", "verified upstream TLS", "data"],
    ],
    annotations: [
      [
        40,
        690,
        [
          "Certificate readiness precedes policy writes.",
          "A certificate is not an egress grant.",
          "Use the gate, not the legacy body mirror.",
          "Hubble HTTP metadata remains available.",
        ],
        "trust",
      ],
    ],
  },
};

const svgNS = "http://www.w3.org/2000/svg";
const nodeHeight = 90;

function element(tag, text, attributes = {}, svg = false) {
  const result = svg
    ? document.createElementNS(svgNS, tag)
    : document.createElement(tag);
  if (text !== null) result.textContent = text;
  for (const [name, value] of Object.entries(attributes))
    result.setAttribute(name, value);
  return result;
}

function svg(tag, attributes = {}, text = null) {
  return element(tag, text, attributes, true);
}

function wrap(text, length) {
  const lines = [""];
  for (const word of text.split(" ")) {
    const last = lines.length - 1;
    if (lines[last] && lines[last].length + word.length + 1 > length)
      lines.push(word);
    else lines[last] += (lines[last] ? " " : "") + word;
  }
  return lines;
}

function textLines(group, text, x, y, length, className) {
  wrap(text, length).forEach((line, index) =>
    group.append(svg("text", { x, y: y + index * 17, class: className }, line)),
  );
}

function anchor(text, href, external = false) {
  return element("a", text, {
    href,
    ...(external ? { target: "_blank", rel: "noopener noreferrer" } : {}),
  });
}

export function createArchitecture({ certificateResources, getContext }) {
  const host = document.getElementById("architecture-explorer");
  let resourceRequest = 0;
  let context = "";
  let currentView = "platform";
  let selected = null;
  let detailHost = null;
  let observedConnection = null;
  let renderedView = null;
  let zoom = null;
  let pan = { x: 0, y: 0 };
  let fitted = true;
  let viewportSize = { width: 0, height: 0 };
  let disposeViewport = () => {};
  let returnFocus = null;
  let targets = new Map();

  function closeDetails() {
    returnFocus = selected;
    location.hash = `architecture/${currentView}`;
  }

  function invalidateResources(force = false) {
    const next = getContext();
    if (!force && next === context) return;
    context = next;
    resourceRequest++;
    if (selected === "vault" && detailHost) details("vault");
  }

  function connectionChanged(value) {
    const next = value?.fresh ? value.id : null;
    if (observedConnection && observedConnection !== next)
      invalidateResources(true);
    observedConnection = next;
  }

  function details(id) {
    resourceRequest++;
    selected = id;
    const item = targets.get(id);
    host
      .querySelectorAll("[data-architecture-node]")
      .forEach((node) =>
        node.setAttribute(
          "aria-pressed",
          String(node.dataset.architectureNode === id),
        ),
      );
    detailHost.replaceChildren(
      element("button", "Close details", {
        type: "button",
        class: "secondary architecture-detail-close",
        "aria-label": "Close component details",
      }),
      element("p", item.optional ? `${item.kind} / opt-in` : item.kind, {
        class: "architecture-eyebrow",
      }),
      element("h3", item.name, { id: "architecture-detail-heading" }),
      element("p", item.summary, { class: "architecture-summary" }),
      element("p", item.detail),
    );
    detailHost.querySelector("button").addEventListener("click", closeDetails);
    if (item.parent) {
      const owner = element("p", null);
      owner.append(
        element("span", "Reference element associated with "),
        anchor(
          targets.get(item.parent).name,
          `#architecture/${currentView}/${item.parent}`,
        ),
        element("span", ". Not a discovered container or process."),
      );
      detailHost.append(owner);
      const siblings = element("div", null, { class: "architecture-actions" });
      for (const [targetId, target] of targets) {
        if (target.parent === item.parent && targetId !== id)
          siblings.append(
            anchor(target.name, `#architecture/${currentView}/${targetId}`),
          );
      }
      detailHost.append(siblings);
    }
    const relationships = views[currentView].edges.filter(
      ([from, to]) => from === id || to === id,
    );
    if (relationships.length) {
      detailHost.append(element("h4", "Connections in this view"));
      const list = element("ul", null, { class: "architecture-relationships" });
      for (const [from, to, label, kind] of relationships) {
        const other = from === id ? to : from;
        const row = element("li", null);
        row.append(
          element("span", `${from === id ? "To" : "From"} `),
          anchor(
            components[other].name,
            `#architecture/${currentView}/${other}`,
          ),
          element(
            "span",
            `: ${label || { observe: "Observation", control: "Control / trust", data: "Data path" }[kind]}`,
          ),
        );
        list.append(row);
      }
      detailHost.append(list);
    }
    const actions = element("div", null, { class: "architecture-actions" });
    if (item.drill && item.drill !== currentView)
      actions.append(
        anchor(
          `Explore ${views[item.drill].subtitle.toLowerCase()}`,
          `#architecture/${item.drill}`,
        ),
      );
    for (const [label, href] of item.links || [])
      actions.append(anchor(label, href, /^https?:\/\//.test(href)));
    if (item.resource === "vault") {
      const lookup = element("button", "Locate selected cluster's Key Vault", {
        type: "button",
        class: "secondary",
      });
      const status = element("div", null, {
        role: "status",
        class: "architecture-resource",
      });
      lookup.addEventListener("click", async () => {
        const request = ++resourceRequest;
        const binding = getContext();
        lookup.disabled = true;
        status.replaceChildren(
          element(
            "p",
            "Locating Key Vault from the selected cluster's CSI reference...",
          ),
        );
        try {
          const result = await certificateResources();
          if (request !== resourceRequest || binding !== getContext()) return;
          const reference = result.resources[0];
          if (!reference)
            throw new Error(
              "No synchronized Key Vault reference was found in the selected cluster.",
            );
          const url = new URL(reference.url);
          if (url.origin !== "https://portal.azure.com")
            throw new Error(
              "The resource lookup did not return an Azure portal URL.",
            );
          const link = anchor(
            `Open ${reference.vault} in Azure portal`,
            url.href,
            true,
          );
          status.replaceChildren(
            link,
            element("p", url.href, { class: "architecture-resource-url" }),
          );
        } catch (error) {
          if (request === resourceRequest && binding === getContext())
            status.replaceChildren(
              element("p", error.message, { class: "error", role: "alert" }),
            );
        } finally {
          if (request === resourceRequest) lookup.disabled = false;
        }
      });
      actions.append(lookup, status);
    }
    detailHost.append(actions);
  }

  function render(path = "") {
    disposeViewport();
    const [requestedView, requestedNode] = path.split("/");
    currentView = Object.hasOwn(views, requestedView)
      ? requestedView
      : "platform";
    const view = views[currentView];
    targets = new Map(view.nodes.map(([id]) => [id, components[id]]));
    const sameView = renderedView === currentView;
    if (!sameView) {
      zoom = null;
      fitted = true;
      pan = { x: 0, y: 0 };
      viewportSize = { width: 0, height: 0 };
    }
    renderedView = currentView;
    const level = ["context", "platform"].includes(currentView)
      ? currentView
      : "runtime";
    selected = null;
    resourceRequest++;
    context = getContext();
    host.replaceChildren();
    const levels = element("nav", null, {
      class: "architecture-levels",
      "aria-label": "Architecture levels",
    });
    for (const [id, label, description] of [
      ["context", "1. Context", "People & external systems"],
      ["platform", "2. Platform", "Full colour-coded topology"],
      ["runtime", "3. Components", "Runtime, network, trust & correlation"],
    ]) {
      const link = anchor("", `#architecture/${id}`);
      if (id === level) link.setAttribute("aria-current", "step");
      link.append(element("strong", label), element("span", description));
      levels.append(link);
    }
    host.append(levels);
    if (level === "runtime") {
      const focus = element("nav", null, {
        class: "architecture-focus",
        "aria-label": "Component views",
      });
      for (const [id, label] of [
        ["runtime", "Runtime & telemetry"],
        ["network", "Networking"],
        ["trust", "Admission & PKI"],
        ["inspection", "Managed TLS"],
        ["correlation", "Data Processing"],
      ]) {
        const link = anchor(label, `#architecture/${id}`);
        if (id === currentView) link.setAttribute("aria-current", "page");
        focus.append(link);
      }
      host.append(focus);
    }
    const heading = element("div", null, { class: "architecture-heading" });
    heading.append(
      element("p", view.title, { class: "architecture-eyebrow" }),
      element("h2", view.subtitle, { id: "architecture-heading" }),
      element("p", view.description),
    );
    host.append(heading);
    const layout = element("div", null, { class: "architecture-layout" });
    const workspace = element("div", null, {
      class: "architecture-workspace",
    });
    const canvas = element("div", null, {
      class: "architecture-canvas",
      tabindex: "0",
      role: "region",
      "aria-label": "Interactive architecture diagram",
      "aria-describedby": "architecture-canvas-help",
    });
    const diagram = svg("svg", {
      viewBox: `0 0 ${view.width} ${view.height}`,
      class: `architecture-svg${view.detailed ? " architecture-svg-detailed" : ""}`,
      role: "group",
      "aria-labelledby": "architecture-svg-title architecture-svg-description",
    });
    diagram.append(
      svg("title", { id: "architecture-svg-title" }, view.subtitle),
      svg(
        "desc",
        { id: "architecture-svg-description" },
        "Reference architecture, not live state. Wheel to zoom, drag to pan. Tab to a component and press Enter or Space for details. Arrows are relationships, not observed traffic.",
      ),
    );
    const definitions = svg("defs");
    for (const kind of ["control", "data", "observe"]) {
      const marker = svg("marker", {
        id: `architecture-arrow-${kind}`,
        viewBox: "0 0 10 10",
        refX: "9",
        refY: "5",
        markerWidth: "7",
        markerHeight: "7",
        orient: "auto-start-reverse",
      });
      marker.append(
        svg("path", {
          d: "M 0 0 L 10 5 L 0 10 z",
          class: `architecture-arrow-${kind}`,
        }),
      );
      definitions.append(marker);
    }
    diagram.append(definitions);
    for (const [x, y, width, height, label, tone] of view.boxes) {
      diagram.append(
        svg("rect", {
          x,
          y,
          width,
          height,
          rx: "14",
          class: "architecture-boundary",
          "data-tone": tone,
        }),
      );
      diagram.append(
        svg(
          "text",
          { x: x + 15, y: y + 26, class: "architecture-boundary-label" },
          label,
        ),
      );
    }
    const positions = new Map(
      view.nodes.map(([id, x, y, width, options = {}]) => [
        id,
        { x, y, width, height: options.height || nodeHeight },
      ]),
    );
    for (const [
      from,
      to,
      label,
      kind,
      waypoints,
      labelPosition,
    ] of view.edges) {
      const start = positions.get(from),
        end = positions.get(to);
      const center = (node) => [
        node.x + node.width / 2,
        node.y + node.height / 2,
      ];
      const startCenter = center(start),
        endCenter = center(end);
      function border(node, target) {
        const point = center(node);
        const dx = target[0] - point[0],
          dy = target[1] - point[1];
        const scale =
          1 /
          Math.max(
            Math.abs(dx) / (node.width / 2),
            Math.abs(dy) / (node.height / 2),
          );
        return [point[0] + dx * scale, point[1] + dy * scale];
      }
      const points = [
        border(start, waypoints?.[0] || endCenter),
        ...(waypoints || []),
        border(end, waypoints?.at(-1) || startCenter),
      ];
      const line = svg("polyline", {
        points: points.map((point) => point.join(",")).join(" "),
        class: `architecture-edge architecture-edge-${kind}`,
        "marker-end": `url(#architecture-arrow-${kind})`,
      });
      line.append(
        svg(
          "title",
          {},
          `${components[from].name} → ${components[to].name}: ${label}`,
        ),
      );
      diagram.append(line);
      if (!label) continue;
      const middle = Math.floor((points.length - 1) / 2);
      const labelHalfWidth = label.length * 3.1 + 12;
      const x = Math.max(
        labelHalfWidth,
        Math.min(
          view.width - labelHalfWidth,
          labelPosition?.[0] ?? (points[middle][0] + points[middle + 1][0]) / 2,
        ),
      );
      const y = Math.max(
        26,
        labelPosition?.[1] ?? (points[middle][1] + points[middle + 1][1]) / 2,
      );
      diagram.append(
        svg(
          "text",
          {
            x,
            y: y - 9,
            class: "architecture-edge-label",
            "text-anchor": "middle",
          },
          label,
        ),
      );
    }
    let drag = null;
    let suppressClick = false;
    let hoverPausePoint = null;
    let pointerPosition = null;
    let tooltipTarget = null;
    let tooltipTimer = null;
    const tooltip = element("div", null, {
      id: "architecture-tooltip",
      class: "architecture-tooltip",
      role: "tooltip",
      hidden: "",
    });
    function hideTooltip() {
      clearTimeout(tooltipTimer);
      tooltip.hidden = true;
      tooltipTarget?.removeAttribute("aria-describedby");
      tooltipTarget = null;
    }
    function deferHideTooltip() {
      clearTimeout(tooltipTimer);
      tooltipTimer = setTimeout(() => {
        if (document.activeElement !== tooltipTarget) hideTooltip();
      }, 150);
    }
    function showTooltip(id, group, event) {
      if (event) pointerPosition = { x: event.clientX, y: event.clientY };
      if (hoverPausePoint && event) {
        if (
          Math.hypot(
            event.clientX - hoverPausePoint.x,
            event.clientY - hoverPausePoint.y,
          ) < 2
        )
          return;
        hoverPausePoint = null;
      }
      if (
        (event && suppressClick) ||
        drag?.moved ||
        event?.buttons ||
        id === selected ||
        id === returnFocus
      )
        return;
      clearTimeout(tooltipTimer);
      tooltipTarget?.removeAttribute("aria-describedby");
      tooltipTarget = group;
      const item = targets.get(id);
      tooltip.replaceChildren(
        element("strong", item.name),
        element("span", item.kind, { class: "architecture-tooltip-kind" }),
        element("p", item.summary),
        element("span", "Select for responsibilities, connections and links.", {
          class: "architecture-tooltip-hint",
        }),
      );
      tooltip.hidden = false;
      group.setAttribute("aria-describedby", tooltip.id);
      const target = group.getBoundingClientRect();
      const x = event?.clientX ?? target.left + target.width / 2;
      const y = event?.clientY ?? target.bottom;
      const bounds = tooltip.getBoundingClientRect();
      tooltip.style.left = `${Math.max(8, Math.min(x + 16, window.innerWidth - bounds.width - 8))}px`;
      tooltip.style.top = `${Math.max(8, y + bounds.height + 16 < window.innerHeight ? y + 16 : y - bounds.height - 16)}px`;
    }
    tooltip.addEventListener("pointerenter", (event) => {
      pointerPosition = { x: event.clientX, y: event.clientY };
      clearTimeout(tooltipTimer);
    });
    tooltip.addEventListener("pointermove", (event) => {
      pointerPosition = { x: event.clientX, y: event.clientY };
    });
    tooltip.addEventListener("pointerleave", deferHideTooltip);
    function bindTarget(group, id) {
      for (const [name, value] of Object.entries({
        tabindex: "0",
        role: "button",
        "aria-label": targets.get(id).name,
        "aria-pressed": "false",
        "aria-controls": "architecture-detail",
        "data-architecture-node": id,
      }))
        group.setAttribute(name, value);
      group.addEventListener("pointerenter", (event) =>
        showTooltip(id, group, event),
      );
      group.addEventListener("pointermove", (event) => {
        if (!event.buttons && !drag) suppressClick = false;
        showTooltip(id, group, event);
      });
      group.addEventListener("pointerleave", deferHideTooltip);
      group.addEventListener("focus", () => {
        revealNode(group);
        showTooltip(id, group);
      });
      group.addEventListener("blur", hideTooltip);
      group.addEventListener("click", () => {
        hideTooltip();
        location.hash = `architecture/${currentView}/${id}`;
      });
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          hideTooltip();
          location.hash = `architecture/${currentView}/${id}`;
        }
      });
    }
    for (const [x, y, lines, tone] of view.annotations || []) {
      const annotation = svg("g", {
        class: "architecture-annotation",
        "data-tone": tone,
      });
      lines.forEach((line, index) =>
        annotation.append(svg("text", { x, y: y + index * 21 }, line)),
      );
      diagram.append(annotation);
    }
    for (const [id, x, y, width, options = {}] of view.nodes) {
      const item = components[id];
      const height = options.height || nodeHeight;
      const [tone, logo] = appearance[id];
      const name = options.name || item.name;
      const group = svg("g", {
        class: `architecture-node${item.optional ? " architecture-optional" : ""}${options.variant ? ` architecture-${options.variant}` : ""}`,
        "data-tone": tone,
        transform: `translate(${x} ${y})`,
      });
      const parts = [];
      function part(
        definition,
        left,
        top,
        partWidth,
        partHeight,
        className,
        lines,
      ) {
        const targetId = `${id}-${definition.id}`;
        targets.set(targetId, {
          ...components[definition.component],
          name: `${definition.label} / ${options.pod || item.name}`,
          parent: id,
        });
        const target = svg("g", {
          class: "architecture-part",
          "data-parent": id,
          transform: `translate(${x + left} ${y + top})`,
        });
        target.append(
          svg("rect", {
            width: partWidth,
            height: partHeight,
            rx: 7,
            class: className,
          }),
        );
        const lineHeight = 14;
        const firstLine =
          (partHeight - (lines.length - 1) * lineHeight) / 2 + 4;
        lines.forEach((text, index) =>
          target.append(
            svg(
              "text",
              {
                x: partWidth / 2,
                y: firstLine + index * lineHeight,
                "text-anchor": "middle",
                class:
                  className === "architecture-sentry-box"
                    ? "architecture-sentry-label"
                    : "architecture-container-label",
              },
              text,
            ),
          ),
        );
        bindTarget(target, targetId);
        parts.push(target);
      }
      group.append(
        svg("rect", { width, height, rx: "12", class: "architecture-card" }),
      );
      if (logo)
        group.append(
          svg("image", {
            href: `/static/logos/${logo}`,
            x: 13,
            y: 13,
            width: 25,
            height: 25,
            "aria-hidden": "true",
          }),
        );
      const nameX = logo ? 48 : 14;
      const nameLength = Math.floor((width - nameX - 12) / 7.5);
      textLines(group, name, nameX, 30, nameLength, "architecture-node-name");
      if (options.variant === "sandbox") {
        group.append(
          svg("rect", {
            x: 16,
            y: 52,
            width: width - 32,
            height: 115,
            rx: 12,
            class: "architecture-pod-box",
          }),
          svg(
            "text",
            { x: 30, y: 76, class: "architecture-node-name" },
            options.pod,
          ),
        );
        options.containers.forEach((container, index) => {
          const containerWidth = (width - 70) / 2;
          const left = 30 + index * (containerWidth + 10);
          part(
            container,
            left,
            91,
            containerWidth,
            57,
            "architecture-container-box",
            [container.label],
          );
        });
        part(
          { id: "sentry", label: "Sentry", component: "sentry" },
          16,
          178,
          width - 32,
          34,
          "architecture-sentry-box",
          [
            "Sentry / one guest kernel per Pod",
            "SecCheck + native diagnostic logs",
          ],
        );
        part(
          { id: "gofer", label: "Gofer(s)", component: "gofer" },
          width - 140,
          height + 10,
          140,
          42,
          "architecture-gofer-box",
          ["Gofer(s)", "Host filesystem helper"],
        );
        group.append(
          svg("path", {
            d: `M ${width - 70} 212 V ${height + 10}`,
            class: "architecture-edge architecture-edge-control",
            "marker-end": "url(#architecture-arrow-control)",
            "aria-label": "Sentry and host-side Gofer filesystem interface",
          }),
        );
      } else if (options.body) {
        const bodyY =
          options.variant === "heading"
            ? 50
            : 37 + wrap(name, nameLength).length * 17;
        const body = options.body.flatMap((line) =>
          wrap(line, Math.floor((width - 28) / 6.4)),
        );
        body.forEach((line, index) =>
          group.append(
            svg(
              "text",
              { x: 14, y: bodyY + index * 18, class: "architecture-node-body" },
              line,
            ),
          ),
        );
        if (options.containers) {
          const chipWidth =
            (width - 28 - (options.containers.length - 1) * 6) /
            options.containers.length;
          options.containers.forEach((container, index) => {
            const left = 14 + index * (chipWidth + 6);
            part(
              container,
              left,
              height - 35,
              chipWidth,
              24,
              "architecture-container-box",
              [container.label],
            );
          });
        }
      } else {
        textLines(
          group,
          item.optional ? `${item.kind} / opt-in` : item.kind,
          14,
          66,
          Math.floor((width - 28) / 5.4),
          "architecture-node-kind",
        );
      }
      if (item.optional && options.body)
        group.append(
          svg(
            "text",
            {
              x: width - 10,
              y: height - 8,
              "text-anchor": "end",
              class: "architecture-optional-label",
            },
            "OPT-IN",
          ),
        );
      bindTarget(group, id);
      diagram.append(group, ...parts);
    }
    canvas.append(diagram);
    const diagramPanel = element("div", null, {
      class: "architecture-diagram-panel",
    });
    const toolbar = element("div", null, {
      class: "architecture-toolbar",
      "aria-label": "Diagram controls",
    });
    const scaleLabel = element("span", "", { role: "status" });
    diagram.style.width = `${view.width}px`;
    diagram.style.height = `${view.height}px`;
    function paintCamera() {
      diagram.style.transform = `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`;
      scaleLabel.textContent = `${Math.round(zoom * 100)}%`;
    }
    function fitDiagram() {
      zoom = Math.min(
        (canvas.clientWidth - 24) / view.width,
        (canvas.clientHeight - 24) / view.height,
      );
      pan = {
        x: (canvas.clientWidth - view.width * zoom) / 2,
        y: (canvas.clientHeight - view.height * zoom) / 2,
      };
      fitted = true;
      hideTooltip();
      paintCamera();
    }
    function zoomAt(
      scale,
      x = canvas.clientWidth / 2,
      y = canvas.clientHeight / 2,
    ) {
      const next = Math.max(0.08, Math.min(3, scale));
      pan = {
        x: x - ((x - pan.x) * next) / zoom,
        y: y - ((y - pan.y) * next) / zoom,
      };
      zoom = next;
      fitted = false;
      hideTooltip();
      paintCamera();
    }
    function revealNode(group) {
      const bounds = group.getBoundingClientRect();
      const frame = canvas.getBoundingClientRect();
      const dx =
        bounds.left < frame.left + 12
          ? frame.left + 12 - bounds.left
          : bounds.right > frame.right - 12
            ? frame.right - 12 - bounds.right
            : 0;
      const dy =
        bounds.top < frame.top + 12
          ? frame.top + 12 - bounds.top
          : bounds.bottom > frame.bottom - 12
            ? frame.bottom - 12 - bounds.bottom
            : 0;
      if (dx || dy) {
        pan.x += dx;
        pan.y += dy;
        fitted = false;
        paintCamera();
      }
    }
    const fit = element("button", "Fit diagram", {
      type: "button",
      class: "secondary",
    });
    fit.addEventListener("click", fitDiagram);
    toolbar.append(
      fit,
      scaleLabel,
      element(
        "span",
        "Wheel to zoom. Drag to pan. Keyboard: + / - zoom, arrows pan, Home fits.",
        { id: "architecture-canvas-help" },
      ),
    );
    canvas.addEventListener(
      "wheel",
      (event) => {
        event.preventDefault();
        const units =
          event.deltaMode === 1
            ? 16
            : event.deltaMode === 2
              ? canvas.clientHeight
              : 1;
        const bounds = canvas.getBoundingClientRect();
        zoomAt(
          zoom *
            Math.exp(
              Math.max(-0.7, Math.min(0.7, -event.deltaY * units * 0.0015)),
            ),
          event.clientX - bounds.left - canvas.clientLeft,
          event.clientY - bounds.top - canvas.clientTop,
        );
      },
      { passive: false },
    );
    canvas.addEventListener("pointerdown", (event) => {
      if (![0, 1].includes(event.button) || drag) return;
      suppressClick = false;
      drag = {
        id: event.pointerId,
        x: event.clientX,
        y: event.clientY,
        origin: { ...pan },
        moved: false,
      };
      if (event.button === 1) event.preventDefault();
    });
    canvas.addEventListener("pointermove", (event) => {
      if (!drag || drag.id !== event.pointerId) return;
      const dx = event.clientX - drag.x,
        dy = event.clientY - drag.y;
      if (!drag.moved && Math.hypot(dx, dy) < 5) return;
      if (!drag.moved) {
        drag.moved = true;
        canvas.setPointerCapture(event.pointerId);
        canvas.classList.add("is-panning");
        canvas.focus({ preventScroll: true });
        hideTooltip();
      }
      pan = { x: drag.origin.x + dx, y: drag.origin.y + dy };
      fitted = false;
      paintCamera();
    });
    function endDrag(event) {
      if (!drag || drag.id !== event.pointerId) return;
      suppressClick = drag.moved;
      if (drag.moved) {
        hoverPausePoint = { x: event.clientX, y: event.clientY };
        hideTooltip();
      }
      drag = null;
      canvas.classList.remove("is-panning");
      if (canvas.hasPointerCapture(event.pointerId))
        canvas.releasePointerCapture(event.pointerId);
    }
    for (const event of ["pointerup", "pointercancel", "lostpointercapture"])
      canvas.addEventListener(event, endDrag);
    canvas.addEventListener("pointerleave", (event) => {
      if (drag && !drag.moved) endDrag(event);
    });
    canvas.addEventListener(
      "click",
      (event) => {
        if (!suppressClick || !event.detail) return;
        event.preventDefault();
        event.stopPropagation();
        suppressClick = false;
      },
      true,
    );
    canvas.addEventListener("keydown", (event) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const step = event.shiftKey ? 120 : 40;
      const directions = {
        ArrowLeft: [step, 0],
        ArrowRight: [-step, 0],
        ArrowUp: [0, step],
        ArrowDown: [0, -step],
      };
      if (["+", "="].includes(event.key)) zoomAt(zoom * 1.25);
      else if (event.key === "-") zoomAt(zoom / 1.25);
      else if (event.key === "Home") fitDiagram();
      else if (directions[event.key]) {
        pan.x += directions[event.key][0];
        pan.y += directions[event.key][1];
        fitted = false;
        hideTooltip();
        paintCamera();
      } else if (event.key === "Escape") {
        hoverPausePoint = pointerPosition;
        hideTooltip();
        if (selected) closeDetails();
      } else return;
      event.preventDefault();
    });
    workspace.append(canvas);
    diagramPanel.append(toolbar, workspace);
    const palette = element("div", null, {
      class: "architecture-palette",
      "aria-label": "Architecture colour key",
    });
    for (const [tone, label] of [
      ["workload", "Workload nodes"],
      ["system", "System / admission"],
      ["group", "Agent groups"],
      ["agent", "Agents / Pods"],
      ["runtime", "gVisor sandbox"],
      ["kernel", "Host eBPF"],
      ["trust", "PKI / trust"],
      ["future", "Optional / reference"],
    ])
      palette.append(element("span", label, { "data-tone": tone }));
    diagramPanel.append(palette);
    const legend = element("p", null, { class: "architecture-legend" });
    for (const [kind, label] of [
      ["control", "Control / trust"],
      ["data", "Data / network / syscalls"],
      ["observe", "Observation"],
    ])
      legend.append(
        element("span", label, { class: `architecture-legend-${kind}` }),
      );
    legend.append(element("span", "Dashed components: opt-in / planned"));
    diagramPanel.append(legend);
    detailHost = element("section", null, {
      id: "architecture-detail",
      class: "architecture-detail",
      role: "dialog",
      "aria-modal": "false",
      "aria-labelledby": "architecture-detail-heading",
      tabindex: "-1",
      hidden: "",
    });
    detailHost.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeDetails();
      }
    });
    workspace.append(detailHost);
    layout.append(diagramPanel);
    host.append(layout);
    host.append(tooltip);
    if (targets.has(requestedNode)) {
      details(requestedNode);
      detailHost.hidden = false;
      workspace.classList.add("has-detail");
    }
    function resizeViewport() {
      const width = canvas.clientWidth,
        height = canvas.clientHeight;
      if (!width || !height) return;
      if (fitted || zoom === null) fitDiagram();
      else {
        pan.x += (width - viewportSize.width) / 2;
        pan.y += (height - viewportSize.height) / 2;
        paintCamera();
      }
      viewportSize = { width, height };
    }
    resizeViewport();
    const observer = new ResizeObserver(resizeViewport);
    observer.observe(canvas);
    const dismissTooltip = (event) => {
      if (
        event.key === "Escape" &&
        !tooltip.hidden &&
        host.offsetParent !== null
      ) {
        hoverPausePoint = pointerPosition;
        hideTooltip();
        event.preventDefault();
      }
    };
    document.addEventListener("keydown", dismissTooltip);
    disposeViewport = () => {
      observer.disconnect();
      document.removeEventListener("keydown", dismissTooltip);
      hideTooltip();
      if (drag && canvas.hasPointerCapture(drag.id))
        canvas.releasePointerCapture(drag.id);
    };
    if (selected) detailHost.focus({ preventScroll: true });
    else if (returnFocus) {
      host
        .querySelector(`[data-architecture-node="${returnFocus}"]`)
        ?.focus({ preventScroll: true });
      returnFocus = null;
    }
  }
  return { render, invalidateResources, connectionChanged };
}
