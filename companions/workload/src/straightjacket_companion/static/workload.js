export const workloadGroups = {
  "workload-networking": [
    {
      id: "dns",
      title: "DNS allowlisting",
      technology: "cilium",
      description: "Baseline domain lists and profile additions",
    },
    {
      id: "tls",
      title: "TLS inspection",
      technology: "envoy",
      description: "Inspection intent and public PKI metadata",
    },
    {
      id: "network-policies",
      configuration: "cilium",
      title: "Network policies",
      technology: "cilium",
      description: "Native Cilium ports, peers and egress rules",
    },
    {
      id: "credential-gateway",
      title: "Credential injection",
      technology: "envoy",
      description: "Generic external HTTP authentication outside sandboxes",
    },
  ],
  "workload-management": [
    {
      id: "workload-resources",
      title: "Resource requests & limits",
      description: "CPU and memory settings in Pod templates",
    },
    {
      id: "gvisor-pause",
      configuration: "gvisor",
      title: "Pause / resume",
      technology: "gvisor",
      description: "Whole-sandbox lifecycle control",
    },
    {
      id: "gvisor-snapshot",
      configuration: "gvisor",
      title: "Snapshot",
      technology: "gvisor",
      description: "Leave-running checkpoint to private Blob storage",
    },
  ],
  "workload-telemetry": [
    {
      id: "gvisor-telemetry",
      title: "Workload syscalls",
      technology: "gvisor",
      source: "gvisor",
      description: "Application file, process and network system calls",
    },
    {
      id: "workload-logs",
      title: "Application logs",
      source: "logs",
      description: "Container stdout/stderr, not runtime diagnostics",
    },
    {
      id: "dns-events",
      configuration: "dns",
      title: "DNS telemetry",
      technology: "cilium",
      source: "dns",
      description: "Cilium DNS queries, responses and rejections",
    },
    {
      id: "hubble",
      title: "Network flows",
      technology: "hubble",
      source: "network",
      description: "Hubble flow metadata, not packet payloads",
    },
    {
      id: "tls-traffic",
      configuration: "tls",
      title: "TLS-decrypted HTTP traffic",
      technology: "envoy",
      source: "http",
      description: "Independent decrypted HTTP controller and content viewer",
    },
    {
      id: "pcapng",
      title: "Network packets",
      source: "packets",
      description: "Independent raw packet controller and retained PCAP export",
    },
  ],
  "system-telemetry": [
    {
      id: "gvisor-diagnostics",
      configuration: "gvisor",
      title: "gVisor diagnostics",
      technology: "gvisor",
      source: "gvisor-runtime",
      description: "Troubleshoot gVisor itself, not workload activity",
    },
    {
      id: "tetragon-events",
      configuration: "tetragon",
      title: "Node/host events",
      technology: "tetragon",
      source: "tetragon",
      description: "Tetragon host-kernel tracing, not guest syscalls",
    },
    {
      id: "kubernetes-events",
      configuration: "aks",
      title: "Kubernetes Events",
      source: "events",
      description: "Scheduling and lifecycle events, not a durable audit log",
    },
    {
      id: "workload-metrics",
      title: "Node metrics",
      source: "metrics",
      description: "Current CPU/memory samples, no stored history",
    },
    {
      id: "sentinel",
      title: "Cloud monitoring",
      technology: "sentinel",
      description: "Azure collection routes and Sentinel configuration",
    },
  ],
  "workload-security": [
    {
      id: "gvisor",
      title: "Workload runtime",
      technology: "gvisor",
      description: "Sandbox and workload-node placement",
    },
    {
      id: "kyverno",
      title: "Workload admission",
      technology: "kyverno",
      description: "Restricted workloads and admission guards",
    },
    {
      id: "forensics",
      title: "Forensics",
      description: "SBOM and memory analysis are not available",
    },
  ],
  "system-security": [
    {
      id: "host-policies",
      configuration: "tetragon",
      title: "Host policies",
      technology: "tetragon",
      description: "Review Tetragon node/host policies",
    },
  ],
};

export function workloadDefinition(id) {
  for (const [group, definitions] of Object.entries(workloadGroups)) {
    const definition = definitions.find((item) => item.id === id);
    if (definition) return { ...definition, group };
  }
  return null;
}

export function workloadState(id, values) {
  if (id === "network-policies") return { label: "Cilium", tone: "neutral" };
  if (id === "credential-gateway")
    return values.enabled === true
      ? { label: "Enabled", tone: "on" }
      : { label: "Optional", tone: "neutral" };
  if (id === "host-policies") return { label: "Tetragon", tone: "neutral" };
  if (["gvisor-pause", "gvisor-snapshot"].includes(id))
    return { label: "", tone: "neutral" };
  if (id === "sentinel")
    return { label: "Connect to inspect", tone: "neutral" };
  const flag = id === "tls" ? values.enabled : values.monitoring_enabled;
  if (id === "tls" || id === "sentinel")
    return typeof flag === "boolean"
      ? { label: flag ? "On" : "Off", tone: flag ? "on" : "off" }
      : { label: "Not configured", tone: "neutral" };
  if (id === "pcapng")
    return { label: "Independent controller", tone: "neutral" };
  if (id === "forensics") return { label: "Not implemented", tone: "planned" };
  if (id === "workload-resources")
    return { label: "Pod templates", tone: "neutral" };
  if (workloadDefinition(id)?.source)
    return { label: "Live viewer", tone: "neutral" };
  if (id === "dns")
    return {
      label: values.enabled ? "On" : "Off",
      tone: values.enabled ? "on" : "off",
    };
  return { label: "Local settings", tone: "neutral" };
}

export function renderWorkload({
  detail,
  configurations,
  monitoring,
  certificatesConnected,
  onCertificates,
  onCredentialGatewayStatus,
  onCredentialGatewayApply,
  node,
  button,
  external,
  onSave,
  onCommands,
  onAdvanced,
  onPolicies,
  onLive,
  notify,
}) {
  const id = detail.product.id;
  const values = detail.configuration_values;
  const root = node("div", undefined, "space-y-5");
  if (id === "tls") {
    root.append(
      button("Open scoped cluster policy workbench", () => onLive("policies")),
    );
  }
  const panel = node("section", undefined, "panel space-y-4");
  const form = node("form", undefined, "space-y-5");
  const fields = {};
  const getters = {};
  const error = node("div", "", "error");
  error.setAttribute("role", "alert");
  error.id = "capability-form-error";
  let hasForm = false;
  let credentialReview = null;

  function note(text, className = "section-note") {
    return node("p", text, className);
  }
  function heading(text, description) {
    panel.append(node("h2", text));
    if (description) panel.append(note(description));
  }
  function field(key, label, type = "text", choices = []) {
    hasForm = true;
    const wrapper = node("label", label);
    const input = node(
      type === "textarea" ? "textarea" : type === "select" ? "select" : "input",
    );
    input.id = `setting-${key}`;
    if (type === "select") {
      input.append(new Option("Not configured", ""));
      for (const [value, title] of choices)
        input.append(new Option(title, value));
    } else if (type !== "textarea") input.type = type;
    if (type === "checkbox") {
      wrapper.className = "checkbox-field";
      input.checked = values[key] === true;
    } else {
      const current = values[key];
      input.value =
        current == null
          ? ""
          : Array.isArray(current)
            ? current.join(", ")
            : String(current);
      if (type === "textarea") input.rows = 5;
    }
    if (type === "number") {
      input.min = "1";
      input.step = "1";
      input.required = true;
    }
    fields[key] = input;
    getters[key] = () => {
      if (type === "checkbox") return input.checked;
      if (type === "number") {
        const number = Number(input.value);
        if (!Number.isSafeInteger(number) || number < 1)
          throw new Error(`${label} must be a positive whole number.`);
        return number;
      }
      return input.value;
    };
    wrapper.append(input);
    form.append(wrapper);
    return input;
  }
  function unavailable(...actions) {
    const row = node("div", undefined, "flex flex-wrap gap-2");
    for (const title of actions) {
      const action = button(title, () => {}, "secondary");
      action.disabled = true;
      row.append(action);
    }
    panel.append(row);
  }
  function metadata(entries) {
    const list = node("dl", undefined, "metadata-list");
    const targets = new Map();
    for (const [label, value] of entries) {
      const row = node("div");
      const target = node(
        "dd",
        value == null ? "Not configured in this snapshot" : String(value),
      );
      row.append(node("dt", label), target);
      list.append(row);
      targets.set(label, target);
    }
    panel.append(list);
    return targets;
  }
  function commands(title, product) {
    panel.append(button(title, () => onCommands(product), "secondary"));
  }

  switch (id) {
    case "tls": {
      heading(
        "TLS inspection",
        "Inspection intent is a local snapshot, not a live check or a bypass control.",
      );
      field("enabled", "Inspection intent", "select", [
        ["true", "On"],
        ["false", "Off"],
      ]).required = true;
      getters.enabled = () => fields.enabled.value === "true";
      const references = [
        ["Public lab CA", values.public_ca_secret],
        ["Proxy certificate reference", values.terminating_secret],
        ["Public upstream trust", values.originating_trust],
      ];
      const targets = metadata([
        ...references,
        ["Workload trust mount", values.workload_ca_mount],
        [
          "Template leaf lifetime",
          configurations.cfssl?.values.leaf_lifetime_days == null
            ? null
            : `${configurations.cfssl.values.leaf_lifetime_days} days`,
        ],
      ]);
      const linkStatus = note(
        "Locate the selected cluster's Azure certificate resources without reading secret values.",
      );
      linkStatus.id = "tls-certificate-status";
      linkStatus.setAttribute("role", "status");
      const locate = button(
        "Find Azure certificate resources",
        async () => {
          locate.disabled = true;
          linkStatus.className = "section-note";
          linkStatus.textContent = "Locating Azure Key Vault...";
          for (const [label, reference] of references)
            targets.get(label).textContent =
              reference || "Not configured in this snapshot";
          try {
            const result = await onCertificates();
            if (!root.isConnected) return;
            let linked = 0;
            for (const [label, reference] of references) {
              const resource = result.resources.find(
                (item) => item.reference === reference,
              );
              if (resource) {
                const link = external(reference, resource.url);
                link.title = `Open Azure Key Vault ${resource.vault}`;
                targets.get(label).replaceChildren(link);
                linked++;
              } else if (reference === result.local_reference) {
                targets.get(label).append(note(result.local_reason));
              }
            }
            linkStatus.textContent = linked
              ? "Certificate links open their verified Azure Key Vault. No secret values were read."
              : "These references are not synchronized by the selected cluster's proxy CSI class.";
          } catch (failure) {
            if (root.isConnected) {
              linkStatus.className = "error";
              linkStatus.textContent = failure.message;
            }
          } finally {
            locate.disabled = false;
          }
        },
        "secondary",
      );
      panel.append(linkStatus, locate);
      if (certificatesConnected) locate.click();
      panel.append(
        button("Open TLS inspection stream", () => onLive("inspection")),
        button(
          "Capture complete HTTP to files",
          () => onLive("capture"),
          "secondary",
        ),
        note(
          "Live HTTP events come from Envoy through Hubble. The viewer shows method, host, status and latency without full URLs, headers or bodies; it is not a certificate or TLS-handshake audit.",
        ),
        note(
          "References only: no certificates, private keys or Key Vault values are read. Certificate subject, issuer, fingerprint and actual expiry are not inspected here. Root signing keys remain local; proxy private material is never copied as trust.",
          "notice",
        ),
      );
      break;
    }
    case "credential-gateway": {
      heading(
        "External HTTP credentials",
        "Generic native Envoy header injection outside the workload. Transparent mode preserves the normal upstream URL; the legacy gateway uses an explicit internal URL.",
      );
      metadata([
        ["Gateway namespace", values.namespace],
        ["Internal endpoint", values.gateway + ":" + values.service_port],
        ["Provider key exposure", "Platform Envoy only; no value in this app"],
        ["Dynamic resolver", "Disabled"],
      ]);
      const status = note(
        "Not inspected. Transparent mode requires the built core CLI, inspected TLS and verified safe Hubble redaction. Legacy mode requires the optional gateway.",
      );
      status.id = "credential-gateway-status";
      const mode = field("injection_mode", "Injection mode", "select", [
        ["transparent", "Transparent HTTPS — preserve original URLs"],
        ["gateway", "Legacy explicit gateway URL"],
      ]);
      mode.value = values.injection_mode || "gateway";
      mode.required = true;
      field("caller_namespace", "Caller workload namespace");
      field("caller_labels", "Caller Pod labels (comma-separated key=value)");
      field("upstream_host", "Exact upstream hostname");
      field("path_prefix", "Allowed upstream path prefix");
      field("methods", "Allowed HTTP methods (comma-separated)");
      field("secret_name", "Platform credential Secret name");
      field("header", "Credential header to overwrite");
      const tlsSecret = field(
        "tls_secret",
        "Inspection TLS Secret (transparent mode)",
      );
      tlsSecret.value = values.tls_secret || "lab-proxy-tls";
      const updateMode = () => {
        tlsSecret.disabled = mode.value !== "transparent";
        tlsSecret.required = mode.value === "transparent";
        status.className = "section-note";
        status.textContent =
          "Not inspected for this mode. Review prerequisites before applying.";
      };
      mode.addEventListener("change", updateMode);
      updateMode();
      panel.append(
        button(
          "Inspect credential injection readiness",
          async () => {
            status.className = "section-note";
            status.textContent =
              "Inspecting credential injection prerequisites...";
            try {
              const transparent = mode.value === "transparent";
              const result = await onCredentialGatewayStatus(transparent);
              if (transparent) {
                status.textContent = result.ready
                  ? "Cilium/Envoy SDS and safe Hubble redaction rollout ready. No Secret values were requested. Certificate coverage and provider authorization still require verification."
                  : "Transparent credential prerequisites are not ready.";
                status.className = result.ready ? "notice" : "error";
                return;
              }
              status.textContent =
                `Controller ${result.controller_ready ? "ready" : "not ready"} · ` +
                `Gateway ${result.gateway_programmed ? "programmed" : "not programmed"} · ` +
                `internal Service ${result.alias_service ? "present" : "missing"}. ` +
                "No Secret values were requested.";
              status.className =
                result.controller_ready &&
                result.gateway_programmed &&
                result.alias_service
                  ? "notice"
                  : "error";
            } catch (failure) {
              status.className = "error";
              status.textContent = failure.message;
            }
          },
          "secondary",
        ),
        status,
        note(
          "Create the Secret separately in straightjacket-system with key credential. Store the full header value, for example 'Bearer <token>' for Authorization. The companion never accepts, previews, reads or writes Secret values. Rotate outside this view.",
          "notice",
        ),
        note(
          "Transparent mode uses one scoped Cilium policy and native Secret-backed header replacement, verified upstream TLS, and the original HTTPS destination. It rejects conflicting allows, unsafe redaction and active full-body capture. The TLS certificate must cover the upstream. Build its independent core with mise run sj-build. Legacy mode retains the five-resource internal gateway route.",
        ),
      );
      fields.caller_namespace.required = true;
      fields.caller_labels.required = true;
      fields.upstream_host.required = true;
      fields.path_prefix.required = true;
      fields.methods.required = true;
      fields.secret_name.required = true;
      fields.header.required = true;
      getters.methods = () =>
        fields.methods.value
          .split(",")
          .map((item) => item.trim().toUpperCase())
          .filter(Boolean);
      credentialReview = node(
        "button",
        "Review & apply credential route",
        "secondary",
      );
      credentialReview.type = "button";
      credentialReview.addEventListener("click", async () => {
        error.textContent = "";
        credentialReview.disabled = true;
        try {
          const value = {};
          for (const [key, get] of Object.entries(getters))
            if (
              [
                "caller_namespace",
                "caller_labels",
                "upstream_host",
                "path_prefix",
                "methods",
                "secret_name",
                "header",
                "injection_mode",
                "tls_secret",
              ].includes(key)
            )
              value[key] = get();
          const result = await onCredentialGatewayApply(value);
          if (result)
            notify(
              `Applied ${result.applied.length} reviewed credential route resources. Enforcement is not proven by configuration.`,
            );
        } catch (failure) {
          error.textContent = failure.message;
        } finally {
          credentialReview.disabled = false;
        }
      });
      break;
    }
    case "pcapng":
      heading(
        "Packet capture",
        "Consume the independent continuous packet controller; the companion does not own collection.",
      );
      panel.append(
        button("Open raw packet stream", () => onLive("packets")),
        note(
          "Start the standalone network-telemetry controllers with their documented acknowledgements. Packets have bounded durable replay and PCAP export; neither lossless delivery nor coverage before every enforcement hook is claimed. Closing this viewer does not stop other consumers or collection.",
        ),
      );
      break;
    case "gvisor":
      heading(
        "Workload runtime",
        "Mandatory sandboxing is reviewed here, not weakened through a local toggle.",
      );
      metadata([
        ["Runtime class", values.mandatory_runtime_class],
        ["Runtime platform", values.platform],
        ["Pinned release", values.release],
        ["Workload node pool", values.node_pool],
        ["Scope", values.applies_to],
        [
          "runc fallback",
          values.runc_fallback === false
            ? "Forbidden in this snapshot"
            : "Review the local configuration",
        ],
      ]);
      commands("Runtime checks & application logs", "gvisor");
      break;
    case "workload-resources":
      heading(
        "Resource requests & limits",
        "Set resources.requests and resources.limits in a Pod template in Library.",
      );
      {
        const library = node("a", "Open workload Library", "button");
        library.href = "#library";
        panel.append(library);
      }
      panel.append(
        note(
          "Library deployment reviews the Pod and uses server-side dry-run. This does not resize AKS nodes, change existing Pods or create namespace quotas. Previously saved sizing notes remain local; they are not applied automatically.",
        ),
      );
      break;
    case "hubble":
      heading(
        "Network tracing & flows",
        "Hubble provides network-flow metadata, not raw packet capture or distributed application traces.",
      );
      panel.append(
        note(
          "The live viewer uses an explicit connection and bounded Hubble metadata. An external Hubble URL is not profile-aware; verify its tunnel separately.",
          "notice",
        ),
      );
      panel.append(button("Open live network flows", () => onLive("flows")));
      panel.append(
        button("Open independent network controller", () => onLive("network")),
        button("Open DNS telemetry", () => onLive("dns")),
      );
      panel.append(
        button(
          "Open TLS inspection stream",
          () => onLive("inspection"),
          "secondary",
        ),
      );
      if (typeof values.local_ui === "string" && values.local_ui)
        panel.append(external("Open external Hubble UI", values.local_ui));
      commands("Context-qualified Hubble tunnel & flow commands", "hubble");
      break;
    case "workload-logs":
      heading(
        "Application logs",
        "Container stdout/stderr, separate from gVisor runtime diagnostics, guest syscalls and Tetragon host events.",
      );
      commands("Application stdout recipes", "gvisor");
      panel.append(
        note(
          "Select a connected cluster and container on Dashboard. Host Tetragon events and installer health logs do not substitute for guest gVisor syscalls.",
          "notice",
        ),
      );
      panel.append(button("Open live application logs", () => onLive("logs")));
      break;
    case "tetragon-events":
      heading(
        "Node/host events",
        "Tetragon traces host-kernel activity, including runtime processes. These events do not expose application syscalls inside gVisor.",
      );
      commands("Node/host event recipes", "tetragon");
      panel.append(
        button("Open live node/host events", () => onLive("tetragon")),
        note(
          "Namespace and Pod filters scope host-event attribution, not visibility inside a sandbox. Host enforcement against runtime processes can affect whole sandboxes.",
        ),
      );
      break;
    case "kubernetes-events":
      heading(
        "Kubernetes Events",
        "Scheduling, image pulls, readiness failures and other Kubernetes lifecycle observations.",
      );
      panel.append(
        button("Open Kubernetes Events", () => onLive("events")),
        note(
          "Events may be aggregated and expire. They are not application logs, host-kernel traces or a durable API audit log.",
        ),
      );
      break;
    case "workload-metrics":
      heading(
        "Node metrics",
        "View current node CPU/memory usage, with terminal recipes for additional metrics.",
      );
      panel.append(
        note(
          "The live viewer samples current node metrics without storing history. Measurements require an explicit connection and the cluster's metrics API.",
        ),
      );
      commands("Open metrics recipes", "aks");
      panel.append(button("Open live node metrics", () => onLive("metrics")));
      break;
    case "sentinel":
      heading(
        "Cloud monitoring",
        "Observed AKS, resource diagnostics, runtime log collection and Sentinel destinations.",
      );
      metadata([
        [
          "AKS/platform monitoring",
          monitoring?.level === "checking"
            ? "Inspecting..."
            : monitoring?.level === "unknown"
              ? "Unknown"
              : monitoring
                ? monitoring.platform_enabled
                  ? "Configured"
                  : "Not configured"
                : "Not inspected",
        ],
        [
          "Runtime log pipeline",
          monitoring?.level === "checking"
            ? "Inspecting..."
            : monitoring?.level === "unknown"
              ? "Unknown"
              : monitoring
                ? monitoring.runtime_pipeline_configured
                  ? "Configured"
                  : "Not configured"
                : "Not inspected",
        ],
        [
          "Ingestion verified",
          "No - configuration is not proof of log arrival",
        ],
        ["Overall discovery", monitoring?.level || "Connect to inspect"],
      ]);
      if (monitoring?.note) panel.append(note(monitoring.note, "section-note"));
      panel.append(
        button("Inspect monitoring & Sentinel destinations", () =>
          onLive("monitoring"),
        ),
      );
      panel.append(
        note(
          "Red means no configured collection/export, amber means platform/resource monitoring, and green means a configured runtime log pipeline with a ready collector. Unknown is distinct from disabled. Enabling diagnostic defaults needs a reviewed Pulumi change and cost approval.",
          "notice",
        ),
      );
      break;
    case "dns-events":
      heading(
        "DNS telemetry",
        "Cilium DNS proxy observations, not Envoy. Queries, answers and proxy rejections are separate from network-policy configuration.",
      );
      panel.append(
        button("Open DNS controller", () => onLive("dns")),
        note(
          "Subscribe to the independent continuous controller. Earlier packet drops and encrypted DNS may lack decoded DNS records; collection never opens a denied destination.",
        ),
      );
      break;
    case "tls-traffic":
      heading(
        "TLS-decrypted HTTP traffic",
        "HTTP observed at the inspected Envoy path, including decrypted HTTPS. This is not arbitrary TLS-protocol decryption or distributed application tracing.",
      );
      panel.append(
        note(
          "Select a Pod in the controls below and Start stream. Decrypted headers and body previews open in the global Operations console, not a second records panel. The independent HTTP collector must already be running; opening this page does not start collection.",
        ),
        button("View inspection metadata (no bodies)", () =>
          onLive("inspection"),
        ),
        button(
          "Capture complete HTTP to files",
          () => onLive("capture"),
          "secondary",
        ),
        note(
          "Inspection metadata is a separate Hubble view of method, host, status and latency, without headers or bodies. Capture to files is a separately reviewed, Pod-scoped recording operation. Both also show output in Operations. These are not raw packet capture; matching plaintext HTTP events may appear.",
        ),
      );
      break;
    case "kyverno":
      heading(
        "Workload admission",
        "Review the fail-closed admission and namespace restrictions behind workload isolation.",
      );
      metadata([
        ["Workload scope", values.workload_scope],
        ["Namespace Pod Security", values.namespace_pod_security],
        ["Policy API", values.policy_api],
        [
          "Native admission backstop",
          values.native_fail_closed_backstop === true
            ? "Required in this snapshot"
            : "Review the local configuration",
        ],
      ]);
      panel.append(
        button(
          "Review shared admission policies",
          () => onPolicies("kyverno"),
          "secondary",
        ),
      );
      commands("Admission inspection recipes", "kyverno");
      panel.append(
        button("View live Kyverno policies", () => onLive("kyverno")),
        button("Stream admission logs", () => onLive("admission"), "secondary"),
      );
      break;
    case "forensics":
      heading(
        "Workload forensics",
        "SBOM collection, filesystem exports, memory analysis and restore are not implemented.",
      );
      unavailable("Collect SBOM", "Take filesystem snapshot", "Dump memory");
      {
        const snapshots = node(
          "a",
          "Open supported sandbox snapshots",
          "button",
        );
        snapshots.href = "#capability/gvisor-snapshot";
        panel.append(snapshots);
      }
      panel.append(
        note(
          "The separate Snapshot action supports reviewed leave-running gVisor checkpoints. That is not an SBOM, a filesystem export or a memory-analysis workflow. Snapshot data can contain secrets.",
          "notice",
        ),
      );
      break;
  }
  if (hasForm) {
    const save = node("button", "Save local draft");
    save.type = "submit";
    save.id = "save-capability";
    form.append(error, ...(credentialReview ? [credentialReview] : []), save);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      error.textContent = "";
      save.disabled = true;
      try {
        const updated = { ...values };
        for (const [key, get] of Object.entries(getters)) {
          if (key === "telemetry_level" && !fields[key].value) continue;
          const value = get();
          if (value !== undefined) updated[key] = value;
        }
        await onSave(updated);
      } catch (failure) {
        if (form.isConnected && !form.closest("[hidden]"))
          error.textContent = failure.message;
        else notify(failure.message);
      } finally {
        save.disabled = false;
      }
    });
    panel.append(form);
  }
  root.append(panel);
  if (
    [
      "gvisor-pause",
      "gvisor-snapshot",
      "tls-traffic",
      "tetragon-events",
      "kubernetes-events",
    ].includes(id)
  )
    return root;
  const footer = node(
    "div",
    undefined,
    "flex flex-wrap items-center justify-between gap-3",
  );
  footer.append(
    note(
      `${detail.cluster.name} / ${detail.configuration_origin}. Local settings only; shared policies are separate.`,
    ),
    button("Advanced local YAML", () => onAdvanced(id), "secondary"),
  );
  root.append(footer);
  return root;
}
