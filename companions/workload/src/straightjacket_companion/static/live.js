import { createResources } from "./resources.js";
import { createSnapshots } from "./snapshots.js";
import { clusterRequest } from "./requests.js";
import { createPolicyWorkbench } from "./policies.js";
import { createWorkloads } from "./workloads.js";
import { createOperationConsole } from "./operations.js";
import { profileVersion } from "./profile-ui.js";

const $ = (id) => document.getElementById(id);
const MAX_ROWS = 1000;
const MAX_BYTES = 4 * 1024 * 1024;
const encoder = new TextEncoder();
const controllerSources = ["network", "dns", "http", "packets"];
const operationStreams = {
  gvisor: "Workload syscalls",
  http: "Decrypted HTTP contents",
  inspection: "HTTP inspection metadata",
  capture: "HTTP capture to files",
};
const notes = {
  network:
    "Independent continuous Cilium controller: allowed and denied network events across ports. Start the standalone network-telemetry service first. Stop releases only this viewer; other consumers and collection continue.",
  dns: "Cilium DNS proxy observations, not Envoy: query names, answers and rejections where observed. Earlier datapath drops, encrypted DNS and resolver cache hits may not produce DNS events. The independent controller retains bounded durable replay.",
  http: "Separate continuous Envoy HTTP collector. Start stream subscribes to an already-running collector and opens headers/body previews in Operations. sj collect runs collection but does not print traffic. The broker retains full observation chunks, subject to explicit retention and source loss. Hubble redaction does not apply. This viewer does not activate routing or stop collection.",
  packets:
    "Raw packet observations from the workload network namespace, not Hubble metadata or decrypted HTTP. Preview is shortened; PCAP downloads contain retained packet bytes (up to 16 MiB per browser download). Earlier drops and gVisor-internal loopback are not guaranteed covered. Stop releases only this consumer.",
  nodes:
    "Live Kubernetes node state. Azure autoscaler limits are separate from node counts and local sizing drafts.",
  logs: "Ordinary container stdout/stderr can contain application secrets. It stays in bounded memory, not catalog notes or disk.",
  flows:
    "Hubble metadata, not packets. URLs/headers are omitted from this viewer. Its temporary Relay tunnel is loopback-only and relies on the same trusted-localhost boundary as this app.",
  inspection:
    "Envoy HTTP request/response observations via Hubble, including inspected HTTPS and any matching plain HTTP. Shows method, host, source-reported scheme, status and latency; no full URLs, headers or bodies are retained. This is not a TLS certificate/handshake audit. Run wget/curl while streaming. Pod filters follow names, not Pod UIDs.",
  capture:
    "Explicit full HTTP capture to private local files: headers, query strings, body bytes and trailers. Browser previews are bounded; saved payloads have no per-body cut-off. Recording failures are reported. This temporarily switches the selected Pod's baseline HTTPS listener and may interrupt connections; no Pod/node restart. Reviewed baseline only, one capture per Pod, up to 15 minutes. Different Pods can share a node. Any existing reviewed HTTP/80 allowance is preserved without mirroring. Files remain after Stop.",
  tetragon:
    "Node/host-kernel events across Tetragon agents, including runtime processes, not application syscalls inside gVisor. Namespace and Pod filters scope host-event attribution only. Process arguments are omitted.",
  kyverno:
    "Watches modern Kyverno CEL policies and native fail-closed guards. This does not enable the reports controller or apply policies.",
  admission:
    "Kyverno admission-controller logs, not a complete audit trail of every rejected request.",
  events:
    "Kubernetes Events are transient and may be aggregated. They are not a durable audit log.",
  metrics:
    "Current node CPU/memory quantities, sampled every five seconds. No monitoring database or historical retention.",
  gvisor:
    "Observe the application system calls enabled by the installed capture policy. All containers in the selected Pod are included. Numeric arguments are not file contents. This viewer cannot change collection rules; events are not saved to disk.",
  "gvisor-runtime":
    "Troubleshooting messages from gVisor itself, not workload activity or application logs. The log level changes what gVisor emits for every consumer. This viewer shows all received levels. Logs use private, rotated temporary node files; debug metadata can be sensitive. Pods created before diagnostic logging was enabled require explicit redeployment.",
};

function node(tag, text, className = "") {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  element.className = className;
  return element;
}

export function createLive({
  getProfile,
  onDiscovered,
  onDiscovery,
  onImported,
  onMonitoring,
  onConnection,
  notify,
}) {
  const tab = crypto.randomUUID();
  const operationConsole = createOperationConsole(notify);
  let connection = null,
    fresh = false,
    observedAt = "",
    azure = null,
    azureError = "",
    azureCheckedAt = 0,
    azureObservedAt = "",
    profileEpoch = 0,
    targetEpoch = 0,
    targetReadyEpoch = -1,
    streamEpoch = 0,
    stream = null,
    readerAbort = null,
    records = [],
    recordBytes = 0,
    browserEvicted = 0,
    replaySkipped = 0,
    paused = false,
    paintTimer = null,
    refreshTimer = null,
    pods = [],
    command = "",
    activeJob = null,
    monitoringRun = null,
    monitoringObservedFor = null,
    tools = [],
    refreshing = false,
    connecting = null,
    connectingAttempt = null,
    automaticProfile = null;
  let viewEpoch = 0,
    allNamespaces = [],
    selectedPool = "workloads",
    telemetryOnly = false,
    capturePolicy = null,
    pendingTelemetryPod = null;
  const sourceOptions = [...$("live-source").options].map((option) =>
    option.cloneNode(true),
  );
  const viewerDescription = $("live-viewer-description").textContent;
  const viewerControlsNote = $("live-viewer-controls-note").textContent;
  const resources = createResources({
    request,
    getConnection: () => connection,
    onFollow: (pod, name) => followPod(pod, "logs", name),
    onGuest: async (pod) => {
      pendingTelemetryPod = { pod, connectionId: connection?.id };
      location.hash = "gvisor-telemetry/activity";
    },
    notify,
  });
  const snapshots = createSnapshots({
    request,
    getConnection: () => connection,
  });
  const policyWorkbench = createPolicyWorkbench({
    request,
    getConnection: () => connection,
    confirm,
    runJob,
    notify,
  });
  const workloads = createWorkloads({
    request,
    getConnection: () => connection,
    confirm,
    runJob,
    onCreated: (pod) => resources.openPod(pod),
    notify,
  });
  const library = createWorkloads({
    prefix: "library-ubuntu",
    podspec: "library",
    request,
    getConnection: () => connection,
    confirm,
    runJob,
    onCreated: () => resources.refresh(),
    onNamespaceCreated: async (name) => {
      allNamespaces = [...new Set([...allNamespaces, name])].sort();
      resources.namespaces(allNamespaces);
      workloads.namespaces(allNamespaces);
      namespaceOptions();
      await library.namespaces(allNamespaces, name);
    },
    notify,
    connect: async () => {
      const profile = getProfile()?.id;
      await inspect();
      return Boolean(connection && fresh && connection.profile === profile);
    },
    discover,
  });

  async function followPod(pod, source, name) {
    const id = connection?.id;
    $("live-source").value = source;
    $("live-namespace").value = pod.namespace;
    await targetsChanged(true);
    if (connection?.id !== id) return;
    if (!pods.some((item) => item.uid === pod.uid))
      throw new Error(
        "This Pod is no longer an eligible target. Refresh its details.",
      );
    $("live-pod").value = telemetryOnly ? pod.uid : pod.name;
    containerOptions();
    if (source === "logs") $("live-container").value = name;
    await targetsChanged();
    $("live-viewer").scrollIntoView({ behavior: "smooth" });
    await start();
  }

  function positionStreamOutput(source) {
    const enabled = Object.hasOwn(operationStreams, source);
    if (enabled) operationConsole.attachStream();
    else operationConsole.detachStream();
    $("live-open-console").hidden = !enabled;
    $("live-open-console").textContent =
      source === "gvisor"
        ? "Open workload stream in Operations"
        : "Open HTTP stream in Operations";
  }

  function telemetryView(source = "") {
    const enabled = Boolean(source);
    const diagnostics = source === "gvisor-runtime";
    const title = diagnostics ? "gVisor diagnostics" : "Workload syscalls";
    telemetryOnly = enabled;
    positionStreamOutput(source);
    $("guest-raw-note").hidden = source !== "gvisor";
    clearRecords();
    if (enabled) {
      $("live-namespace").value = "";
      $("live-pod").replaceChildren(new Option("Select a gVisor Pod", ""));
    }
    $("live-source").replaceChildren(
      ...(enabled
        ? [new Option(title, source)]
        : sourceOptions.map((option) => option.cloneNode(true))),
    );
    $("live-source-field").hidden = enabled;
    $("live-viewer-title").textContent = enabled ? title : "Quick insight";
    $("live-viewer-description").textContent = enabled
      ? diagnostics
        ? "Troubleshoot the runtime supporting a selected workload. These logs describe gVisor itself."
        : "See what a running workload is doing. Monitoring covers all containers in the selected Pod."
      : viewerDescription;
    $("live-viewer-controls-note").textContent = enabled
      ? diagnostics
        ? "Record detail changes presentation only. Runtime log level changes logging for all consumers. Stop closes this viewer without stopping other consumers or resetting the log level."
        : "Record detail changes presentation only. The installed policy controls collection. Stop closes this viewer without stopping other consumers. Monitoring observes activity; it does not block syscalls or automatically pause workloads."
      : viewerControlsNote;
    $("gvisor-telemetry-intro").hidden = !enabled;
    $("gvisor-empty").hidden = true;
    $("gvisor-target").textContent = "";
    $("guest-status").textContent =
      "This viewer subscribes to the installed policy. It cannot change capture rules or automatically pause workloads.";
  }

  function selectedPod() {
    return pods.find((pod) =>
      telemetryOnly
        ? pod.uid === $("live-pod").value
        : pod.name === $("live-pod").value,
    );
  }

  function error(message) {
    $("live-error").textContent = message;
  }
  async function request(path, method = "GET", data, signal) {
    return clusterRequest(path, {
      tab,
      method,
      data,
      signal,
      timeout: path.endsWith("/profiles/plan")
        ? 125000
        : path === "/tools" || path.endsWith("/azure")
          ? 75000
          : 30000,
    });
  }
  function paintAccess() {
    const profile = getProfile();
    const blocked = profile?.connection_blocked;
    $("live-inspect").disabled =
      Boolean(connecting) || !profile?.discovered || Boolean(blocked);
    $("live-inspect").title = blocked || "Connect selected cluster";
    $("cluster-readiness").hidden = !blocked || Boolean(connection);
    $("cluster-readiness").textContent = blocked || "";
    $("live-inspect").hidden =
      Boolean(connecting) || Boolean(connection && fresh);
    $("live-inspect-label").textContent = connecting
      ? "Connecting..."
      : connection
        ? "Retry"
        : "Connect";
    $("live-cancel-connect").hidden = !connecting;
    $("live-disconnect").hidden = !connection || Boolean(connecting);
    $("live-start").disabled =
      Boolean(connecting) ||
      targetReadyEpoch !== targetEpoch ||
      !connection ||
      ($("live-source").value === "gvisor" && !capturePolicy) ||
      (["gvisor", "gvisor-runtime", "capture"].includes(
        $("live-source").value,
      ) &&
        !selectedPod()?.guest_eligible);
  }
  function setCommand(value) {
    command = value;
    $("live-command").textContent =
      value ||
      (["gvisor", "gvisor-runtime", "capture"].includes($("live-source").value)
        ? "Capture uses a managed session; its status appears after attachment."
        : "Connect and select a valid target.");
    $("live-copy").disabled = !value;
  }
  function setState(state, message) {
    $("live-source-state").textContent = state;
    $("live-source-state").className =
      "badge " +
      (state === "streaming" ? "baseline" : state === "error" ? "blocked" : "");
    operationConsole.stream.message.textContent = message;
    if (Object.hasOwn(operationStreams, $("live-source").value))
      operationConsole.stream.state.textContent = state;
  }
  function connectionPath(suffix = "") {
    if (!connection) throw new Error("Connect the selected cluster first.");
    return "/connections/" + encodeURIComponent(connection.id) + suffix;
  }
  $("packet-export").addEventListener("click", async () => {
    try {
      if (
        !(await confirm("Download sensitive retained packets?", [
          "Exports the broker's retained window for this cluster, not a complete or lossless recording. It is not limited by this viewer's Pod filter. The file may contain private plaintext traffic; TLS remains encrypted.",
        ]))
      )
        return;
      const selected = connection?.id;
      const response = await fetch(
        "/api/live" + connectionPath("/network/packets.pcap"),
        {
          headers: { "X-Companion-Tab": tab },
          cache: "no-store",
          signal: AbortSignal.timeout(30000),
        },
      );
      if (!response.ok) {
        const result = await response.json();
        throw new Error(result.detail || "Packet export failed.");
      }
      const data = await response.blob();
      if (connection?.id !== selected)
        throw new Error("Cluster changed during packet export.");
      const url = URL.createObjectURL(data);
      const link = node("a");
      link.href = url;
      link.download = "workload-packets.pcap";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (failure) {
      notify(failure.message);
    }
  });
  function sameConnection(value, epoch) {
    return (
      profileEpoch === epoch &&
      connection?.id === value.id &&
      getProfile()?.id === value.profile
    );
  }
  function paintOverview() {
    paintAccess();
    const selected = Boolean(
      connection && connection.profile === getProfile()?.id,
    );
    onConnection(
      selected
        ? {
            id: connection.id,
            profile: connection.profile,
            fresh,
            context: connection.context,
          }
        : null,
    );
    $("running-node-count").textContent = selected
      ? fresh
        ? String(connection.nodes.length)
        : "Unavailable"
      : "Unknown";
    for (const pool of ["system", "workloads"]) {
      const nodes = selected
        ? connection.nodes.filter((item) => item.pool === pool)
        : [];
      $(
        pool === "system" ? "system-pool-observed" : "workload-pool-observed",
      ).textContent = selected
        ? fresh
          ? `${nodes.filter((item) => item.ready === "True").length}/${nodes.length} nodes Ready`
          : "Connection check failed"
        : "Not connected · view nodes";
    }
    $("pool-title").textContent =
      selectedPool === "system" ? "System pool nodes" : "Workload pool nodes";
    $("pool-status").textContent = selected
      ? fresh
        ? "Connected · " + observedAt
        : "Stale · check failed"
      : "Not connected";
    const azurePool = azure?.pools.find((pool) => pool.name === selectedPool);
    $("pool-azure").textContent = azurePool
      ? `Azure checked ${azureObservedAt}: ${azurePool.count} configured · ` +
        (azurePool.autoscaling
          ? `autoscaler ${azurePool.min}–${azurePool.max}`
          : "fixed capacity") +
        ` · ${azurePool.state}`
      : azureError ||
        "Connect to inspect nodes. Azure capacity is shown when this cluster has imported AKS metadata.";
    const nodes = selected
      ? connection.nodes.filter((item) => item.pool === selectedPool)
      : [];
    $("pool-nodes").replaceChildren(
      ...nodes.map((item) => {
        const card = node("article", undefined, "live-node");
        const heading = node("div", undefined, "flex items-start gap-2");
        heading.append(
          node("strong", item.name, "min-w-0 flex-1 break-all text-[11px]"),
          node(
            "span",
            fresh ? (item.ready === "True" ? "Ready" : "Not ready") : "Stale",
            "badge " +
              (fresh && item.ready === "True" ? "baseline" : "blocked"),
          ),
        );
        card.append(
          heading,
          node("p", `${item.pool} · ${item.vm_size}`, "section-note mt-2"),
          node(
            "p",
            `Allocatable: CPU ${item.cpu} · memory ${item.memory}`,
            "section-note mt-1",
          ),
          node(
            "p",
            item.gvisor_ready
              ? "Protected gVisor readiness label: ready"
              : "Protected gVisor readiness label: not present",
            "section-note mt-1",
          ),
        );
        return card;
      }),
    );
    if (selected && !nodes.length)
      $("pool-nodes").append(
        node("p", "No nodes observed in this pool.", "section-note"),
      );
  }
  function clearRecords() {
    records = [];
    recordBytes = browserEvicted = replaySkipped = 0;
    operationConsole.stream.records.replaceChildren(
      node("p", "No records received yet.", "section-note p-5"),
    );
    paintRecords();
  }
  function counters() {
    const values = stream?.counters || {};
    operationConsole.stream.counters.replaceChildren(
      ...[
        `Server received: ${values.received || 0}`,
        `Server history evicted: ${values.evicted || 0}`,
        `Invalid: ${values.invalid || 0}`,
        `Oversized: ${values.oversized || 0}`,
        `Viewer truncated: ${values.truncated || 0}`,
        `Below severity threshold: ${values.filtered || 0}`,
        `Unclassified logs retained: ${values.unclassified || 0}`,
        `Replay skipped: ${replaySkipped}`,
        `Browser retained: ${records.length}`,
        `Browser history evicted: ${browserEvicted}`,
      ].map((text) => node("span", text)),
    );
  }
  function paintRecords() {
    if (paused) {
      counters();
      return;
    }
    const target = operationConsole.stream.records;
    const atBottom =
      target.scrollHeight - target.scrollTop - target.clientHeight < 80;
    target.replaceChildren(
      ...records.slice(-200).map(({ event }) => {
        const row = node("details", undefined, "live-record");
        const summary = node(
          "summary",
          `${event.time || ""} [${event.kind}] ${event.summary}`,
        );
        row.append(
          summary,
          node("pre", JSON.stringify(event.details, null, 2)),
        );
        return row;
      }),
    );
    if (!records.length)
      target.append(node("p", "No records received yet.", "section-note p-5"));
    if (atBottom) target.scrollTop = target.scrollHeight;
    counters();
  }
  function schedulePaint() {
    if (paintTimer === null)
      paintTimer = setTimeout(() => {
        paintTimer = null;
        paintRecords();
      }, 200);
  }
  function retain(event, size) {
    if (size > 65536) {
      replaySkipped++;
      return;
    }
    records.push({ event, size });
    recordBytes += size;
    while (records.length > MAX_ROWS || recordBytes > MAX_BYTES) {
      recordBytes -= records.shift().size;
      browserEvicted++;
    }
    schedulePaint();
  }
  async function confirm(
    title,
    paragraphs,
    { rollout = false, details, blocked = false } = {},
  ) {
    const dialog = $("live-confirm-dialog");
    if (dialog.open)
      throw new Error("Finish the current operation review first.");
    $("live-confirm-title").textContent = title;
    $("live-confirm-details").replaceChildren(
      ...paragraphs.map((text) =>
        node("p", text, rollout ? "notice" : "section-note"),
      ),
    );
    if (details)
      $("live-confirm-details").append(
        node(
          "pre",
          details,
          "command max-h-64 overflow-auto whitespace-pre-wrap",
        ),
      );
    const acknowledgement = $("live-confirm-ack");
    acknowledgement.checked = false;
    acknowledgement.required = rollout;
    $("live-confirm-ack-field").hidden = !rollout;
    $("live-confirm-apply").disabled = rollout || blocked;
    $("live-confirm-apply").textContent = blocked
      ? "Blocked"
      : rollout
        ? "Apply and roll Cilium agents"
        : "Confirm";
    dialog.returnValue = "cancel";
    const result = new Promise((resolve) =>
      dialog.addEventListener(
        "close",
        () =>
          resolve(
            dialog.returnValue === "confirm" &&
              !blocked &&
              (!rollout || acknowledgement.checked),
          ),
        { once: true },
      ),
    );
    dialog.showModal();
    return result;
  }
  $("live-confirm-ack").addEventListener("change", () => {
    $("live-confirm-apply").disabled = !$("live-confirm-ack").checked;
  });
  async function runJob(path, data) {
    if (activeJob)
      throw new Error("Finish or cancel the current operation first.");
    activeJob = "starting";
    $("operations-toggle").dataset.state = "running";
    operationConsole.state.textContent = "Starting operation...";
    operationConsole.output.textContent = "";
    operationConsole.result.textContent = "";
    operationConsole.cancel.hidden = false;
    operationConsole.cancel.disabled = true;
    operationConsole.showJobs();
    try {
      const job = await request(path, "POST", data);
      activeJob = job.id;
      operationConsole.cancel.disabled = false;
      let value = job;
      while (true) {
        operationConsole.state.textContent = `${value.kind} · ${value.state}: ${value.message}`;
        $("operations-toggle").dataset.state = value.state;
        operationConsole.output.textContent = value.progress
          .slice(-20)
          .join("\n");
        if (value.state !== "running") {
          operationConsole.cancel.hidden = true;
          if (value.result?.config_saved)
            operationConsole.result.textContent = `Configuration saved: yes. Agent rollout started: ${value.result.rollout_started ? "yes" : "no"}.`;
          if (value.result?.applied)
            operationConsole.result.textContent = `Policy resources written: ${value.result.applied.join(", ") || "none"}.`;
          if (value.result?.written)
            operationConsole.result.textContent =
              `Context: ${value.result.context}. Written: ${value.result.written.join(", ") || "none"}. ` +
              `Deleted: ${value.result.deleted.join(", ") || "none"}. ` +
              (value.state === "succeeded"
                ? "API writes completed; enforcement is not runtime-verified."
                : "Incomplete load. Completed writes remain; no rollback was attempted.");
          if (value.result?.namespace_created)
            operationConsole.result.textContent =
              `Namespace ${value.result.namespace} was created and retained. ` +
              (value.result.pod_created === true
                ? "Pod created; readiness is checked separately."
                : value.result.pod_created === false
                  ? "No Pod was created."
                  : "Pod creation status is unknown; check before retrying.");
          if (value.state === "error" || value.state === "cancelled")
            throw Object.assign(new Error(value.message), {
              result: value.result,
            });
          if (value.result?.warnings?.length)
            operationConsole.result.textContent =
              value.result.warnings.join("\n");
          return value.result;
        }
        await new Promise((resolve) => setTimeout(resolve, 750));
        value = await request("/jobs/" + encodeURIComponent(job.id));
      }
    } catch (failure) {
      if (
        !["error", "cancelled"].includes($("operations-toggle").dataset.state)
      ) {
        $("operations-toggle").dataset.state = "error";
        operationConsole.state.textContent =
          "Operation failed: " + failure.message;
      }
      throw failure;
    } finally {
      operationConsole.cancel.hidden = true;
      activeJob = null;
    }
  }
  async function refreshTools() {
    tools = await request("/tools");
    $("live-tools").replaceChildren(
      ...tools.map((tool) => {
        const label = node(
          "label",
          undefined,
          "checkbox-field rounded-lg border border-slate-200 p-3",
        );
        const checkbox = node("input");
        checkbox.type = "checkbox";
        checkbox.value = tool.id;
        checkbox.checked = !tool.installed;
        checkbox.dataset.liveTool = tool.id;
        label.append(
          checkbox,
          node(
            "span",
            `${tool.binary} ${tool.version} · ${tool.installed ? "Installed" : "Missing"}`,
          ),
        );
        if (tool.error) label.title = tool.error;
        return label;
      }),
    );
  }
  async function openTools() {
    $("cli-tools-error").textContent = "";
    if (!$("cli-tools-dialog").open) $("cli-tools-dialog").showModal();
    try {
      await refreshTools();
    } catch (failure) {
      $("cli-tools-error").textContent = failure.message;
    }
  }
  async function discover() {
    error("");
    $("get-clusters").disabled = true;
    try {
      const result = await runJob("/azure/discover");
      onDiscovered(result.clusters, result.warnings, result);
      notify(
        `${result.clusters.length} AKS cluster(s) found across ${result.subscriptions} enabled subscription(s).` +
          (result.warnings.length
            ? " Discovery was incomplete; review the warnings."
            : ""),
      );
    } catch (failure) {
      error(failure.message);
    } finally {
      $("get-clusters").disabled = false;
    }
  }
  async function importAzure(cluster) {
    if (cluster.connection_blocked) {
      error(cluster.connection_blocked);
      return;
    }
    const selectionEpoch = profileEpoch;
    if (
      !(await confirm("Fetch AKS user credentials?", [
        `${cluster.name} · ${cluster.resource_group} · ${cluster.location}`,
        `Subscription: ${cluster.subscription_name} (${cluster.subscription_id})`,
        "Azure CLI will write/refresh this cluster's private companion kubeconfig and add the cluster to the companion. This uses user credentials, not --admin. Your default kubeconfig and current context are not changed.",
      ]))
    )
      return;
    if (selectionEpoch !== profileEpoch)
      throw new Error(
        "Cluster selection changed. Review credentials for the selected cluster again.",
      );
    await disconnect();
    $("live-connection-state").textContent =
      `Importing credentials for ${cluster.name}...`;
    const epoch = profileEpoch;
    const result = await runJob("/azure/import", {
      cluster: cluster.key,
      confirmed: true,
    });
    onDiscovery(await request("/azure/discovered"));
    const select = epoch === profileEpoch;
    await onImported(result.profile, select);
    if (select) await inspect(false);
    notify(
      "Cluster credentials imported into the companion's private kubeconfig.",
    );
  }
  async function stop(clearCommand = false) {
    const current = connection,
      currentStream = stream;
    const stoppingEpoch = ++streamEpoch;
    readerAbort?.abort();
    readerAbort = null;
    stream = null;
    paused = false;
    $("live-pause").textContent = "Pause view";
    $("live-pause").disabled = true;
    $("live-stop").disabled = true;
    operationConsole.stream.pause.textContent = "Pause view";
    operationConsole.stream.pause.setAttribute(
      "aria-label",
      "Pause stream view",
    );
    operationConsole.stream.pause.disabled = true;
    operationConsole.stream.stop.disabled = true;
    if (clearCommand) setCommand("");
    setState(
      currentStream ? "stopping" : "stopped",
      "Waiting for source cleanup.",
    );
    try {
      if (current && currentStream)
        await request(
          `/connections/${encodeURIComponent(current.id)}/streams/${encodeURIComponent(currentStream.id)}`,
          "DELETE",
        );
      if (
        current &&
        currentStream?.source === "capture" &&
        connection?.id === current.id
      ) {
        const status = await request(
          `/connections/${encodeURIComponent(current.id)}`,
        );
        if (stoppingEpoch === streamEpoch) paintCapture(status.stream?.capture);
      }
      if (stoppingEpoch === streamEpoch)
        setState("stopped", "Source stopped; cleanup confirmed.");
    } catch (failure) {
      if (stoppingEpoch === streamEpoch) setState("error", failure.message);
      throw failure;
    }
  }
  async function disconnect(cancelPending = true) {
    const pendingController = cancelPending ? connecting : null;
    const pending = cancelPending ? connectingAttempt : null;
    if (cancelPending) connecting?.abort();
    const value = connection;
    connection = null;
    const previousMonitoring = monitoringRun;
    monitoringRun = null;
    monitoringObservedFor = null;
    void cancelMonitoring(previousMonitoring);
    snapshots.reset();
    fresh = false;
    azure = null;
    azureError = "";
    azureCheckedAt = 0;
    azureObservedAt = "";
    profileEpoch++;
    allNamespaces = [];
    pods = [];
    $("live-pod").replaceChildren(new Option("Select a Pod", ""));
    $("gvisor-target").textContent = "";
    $("gvisor-empty").hidden = true;
    targetEpoch++;
    clearInterval(refreshTimer);
    refreshTimer = null;
    await stop(true);
    resources.reset();
    policyWorkbench.reset();
    workloads.reset();
    library.reset();
    onMonitoring(null);
    $("cloud-observed-state").textContent = "Not inspected";
    $("cloud-observed-details").replaceChildren();
    clearRecords();
    $("live-disconnect").hidden = true;
    $("live-redaction-review").disabled = true;
    $("live-redaction-refresh").disabled = true;
    $("live-redaction-state").textContent = "Not inspected";
    $("live-connection-state").textContent = value
      ? "Disconnecting; waiting for source cleanup..."
      : "Not connected.";
    paintOverview();
    paintAccess();
    if (pending)
      await request(
        "/connections/pending/" + encodeURIComponent(pending),
        "DELETE",
      );
    if (pendingController && connecting === pendingController) {
      connecting = null;
      connectingAttempt = null;
      paintAccess();
    }
    if (value)
      await request("/connections/" + encodeURIComponent(value.id), "DELETE");
    if (!connection) $("live-connection-state").textContent = "Not connected.";
  }
  async function refreshAzure(value, epoch) {
    azureCheckedAt = Date.now();
    azure = null;
    azureError = "";
    if (!value.context.startsWith("sj-aks-")) return;
    try {
      const result = await request(
        `/connections/${encodeURIComponent(value.id)}/azure`,
      );
      if (sameConnection(value, epoch)) {
        azure = result;
        azureObservedAt = new Date().toLocaleTimeString();
      }
    } catch (failure) {
      if (sameConnection(value, epoch))
        azureError = "Azure sizing unavailable: " + failure.message;
    }
    paintOverview();
  }
  async function refreshConnection() {
    if (!connection || refreshing) return;
    refreshing = true;
    const value = connection,
      epoch = profileEpoch;
    try {
      const result = await request(
        "/connections/" + encodeURIComponent(value.id),
      );
      if (!sameConnection(value, epoch)) return;
      connection = result;
      fresh = true;
      observedAt = new Date().toLocaleTimeString();
      $("live-connection-state").textContent =
        `Connected · ${result.nodes.filter((item) => item.ready === "True").length}/${result.nodes.length} nodes Ready · read-only sources`;
      if (
        result.context.startsWith("sj-aks-") &&
        Date.now() - azureCheckedAt >= 60_000
      )
        refreshAzure(result, epoch);
    } catch (failure) {
      if (!sameConnection(value, epoch)) return;
      fresh = false;
      $("live-connection-state").textContent =
        "Connection check failed: " + failure.message;
    } finally {
      refreshing = false;
    }
    if (connection?.id === value.id && !$("live-view").hidden)
      await resources.refresh();
    paintOverview();
  }
  async function inspect(offerCredentialRefresh = true) {
    if (connecting || (connection?.profile === getProfile()?.id && fresh))
      return;
    if (!getProfile()?.discovered) {
      error(
        "Use Get clusters in the navbar and select a discovered cluster first.",
      );
      return;
    }
    if (getProfile()?.connection_blocked) {
      paintAccess();
      return;
    }
    error("");
    const controller = new AbortController();
    const attempt = crypto.randomUUID();
    connecting = controller;
    connectingAttempt = attempt;
    paintAccess();
    const profile = getProfile();
    let current = profileEpoch + 1;
    let credentialRefresh = null;
    try {
      await disconnect(false);
      current = profileEpoch;
      $("live-connection-state").textContent =
        "Checking the saved Azure cluster and selected context...";
      if (controller.signal.aborted) return;
      const target = await request(
        "/inspect",
        "POST",
        { profile: profile.id },
        controller.signal,
      );
      if (current !== profileEpoch) return;
      const discovery = await request(
        "/azure/discovered",
        "GET",
        undefined,
        controller.signal,
      );
      if (current !== profileEpoch) return;
      onDiscovery(discovery);
      $("live-connection-state").textContent =
        "Connecting to Kubernetes (20s limit)...";
      const value = await request(
        "/connections",
        "POST",
        {
          profile: profile.id,
          ...target,
          attempt,
        },
        controller.signal,
      );
      if (
        current !== profileEpoch ||
        profile.id !== getProfile()?.id ||
        controller.signal.aborted
      ) {
        await request("/connections/" + encodeURIComponent(value.id), "DELETE");
        return;
      }
      connection = value;
      fresh = true;
      observedAt = new Date().toLocaleTimeString();
      $("live-connection-state").textContent =
        `Connected · ${value.nodes.length} nodes · loading resources`;
      $("live-disconnect").hidden = false;
      $("live-redaction-refresh").disabled = false;
      paintOverview();
      void inspectMonitoring();
      refreshTimer = setInterval(refreshConnection, 15_000);
      refreshAzure(value, current);
      resources.refresh();
      refreshRedaction().catch((failure) => {
        if (sameConnection(value, current))
          $("live-redaction-description").textContent =
            "Redaction status unavailable: " + failure.message;
      });
      const namespaces = await request(
        connectionPath("/namespaces"),
        "GET",
        undefined,
        controller.signal,
      );
      if (!sameConnection(value, current)) return;
      resources.namespaces(namespaces);
      workloads.namespaces(namespaces);
      library.namespaces(namespaces);
      allNamespaces = namespaces;
      namespaceOptions();
      await targetsChanged(true);
      $("live-connection-state").textContent =
        `Connected · ${value.nodes.filter((item) => item.ready === "True").length}/${value.nodes.length} nodes Ready`;
    } catch (failure) {
      if (current !== profileEpoch) return;
      if (controller.signal.aborted) {
        $("live-connection-state").textContent = "Connection cancelled.";
      } else {
        if (
          !connection &&
          offerCredentialRefresh &&
          profile.context === "sj-aks-" + failure.refreshCredentials
        )
          credentialRefresh = failure.refreshCredentials;
        $("live-connection-state").textContent = connection
          ? "Connected; some resource reads failed."
          : "Connection failed.";
        error(
          failure.message +
            (/no such host|lookup .*:53/i.test(failure.message)
              ? " The API hostname is not resolving. If AKS is starting, wait and use Get clusters to refresh its status; DNS can lag behind Azure reporting Running / Succeeded. If the cluster was recreated, refresh its credentials; otherwise check local/private DNS access."
              : ""),
        );
      }
    } finally {
      if (!connection || controller.signal.aborted) {
        try {
          await request(
            "/connections/pending/" + encodeURIComponent(attempt),
            "DELETE",
          );
        } catch (failure) {
          error(
            "Connection cleanup could not be confirmed: " + failure.message,
          );
        }
      }
      if (connecting === controller) {
        connecting = null;
        connectingAttempt = null;
      }
      paintAccess();
    }
    if (
      credentialRefresh &&
      current === profileEpoch &&
      profile.id === getProfile()?.id &&
      !controller.signal.aborted
    ) {
      try {
        const discovery = await request("/azure/discovered");
        if (current !== profileEpoch || profile.id !== getProfile()?.id) return;
        const cluster = discovery.clusters.find(
          (item) => item.key === credentialRefresh,
        );
        if (!cluster)
          throw new Error(
            "The selected Azure cluster is no longer in discovery. Use Get clusters again.",
          );
        onDiscovery(discovery);
        await importAzure(cluster);
      } catch (failure) {
        error(failure.message);
      }
    }
  }
  function selection() {
    const source = $("live-source").value;
    const value = { source, detail: $("live-record-detail").value };
    if (controllerSources.includes(source)) {
      value.namespace = $("live-namespace").value;
      value.pod = $("live-pod").value;
      if (value.pod) {
        const pod = selectedPod();
        if (!pod?.uid)
          throw new Error("Refresh and select the current Pod instance.");
        value.pod_uid = pod.uid;
      }
      return value;
    }
    if (["logs", "admission"].includes(source))
      value.minimum_severity = $("live-severity").value;
    if (source === "gvisor-runtime") value.minimum_severity = "trace";
    if (
      [
        "logs",
        "flows",
        "inspection",
        "capture",
        "tetragon",
        "events",
        "gvisor",
        "gvisor-runtime",
      ].includes(source)
    )
      value.namespace = $("live-namespace").value;
    if (
      [
        "logs",
        "flows",
        "inspection",
        "capture",
        "tetragon",
        "gvisor",
        "gvisor-runtime",
      ].includes(source)
    ) {
      const pod = telemetryOnly ? selectedPod() : null;
      value.pod = telemetryOnly ? pod?.name || "" : $("live-pod").value;
      if (pod) value.namespace = pod.namespace;
      if (value.pod && !value.namespace)
        throw new Error("Choose a namespace for Pod filtering.");
    }
    if (source === "logs") {
      const pod = pods.find((item) => item.name === value.pod);
      value.container = $("live-container").value;
      value.pod_uid = pod?.uid || "";
      if (!value.namespace || !value.pod || !value.container || !value.pod_uid)
        throw new Error("Select a namespace, Pod instance and container.");
    }
    if (["flows", "inspection"].includes(source))
      value.verdict = $("live-verdict").value;
    if (["gvisor", "gvisor-runtime", "capture"].includes(source)) {
      const pod = selectedPod();
      value.pod_uid = pod?.guest_eligible ? pod.uid : "";
      if (source === "gvisor")
        value.capture_policy_revision = capturePolicy?.revision || "";
      if (!value.pod_uid)
        throw new Error(
          "Select a running gVisor workload Pod. Refresh after your workload starts; examples are available in Library.",
        );
    }
    return value;
  }
  function containerOptions() {
    const pod = selectedPod();
    $("live-container").replaceChildren(
      ...(pod?.containers || [""]).map(
        (name) => new Option(name || "Select a Pod", name),
      ),
    );
    $("gvisor-target").textContent =
      telemetryOnly && pod
        ? `${pod.namespace}/${pod.name} · All containers: ${pod.containers.join(", ")}`
        : "";
  }
  function namespaceOptions() {
    const previous = $("live-namespace").value;
    const scoped = ["logs", "gvisor", "gvisor-runtime", "capture"].includes(
      $("live-source").value,
    );
    const names = telemetryOnly
      ? [...new Set(pods.map((pod) => pod.namespace))].sort()
      : allNamespaces.filter(
          (name) => !scoped || !connection?.system_namespaces.includes(name),
        );
    $("live-namespace").replaceChildren(
      ...(!scoped || telemetryOnly ? [new Option("All namespaces", "")] : []),
      ...names.map((name) => new Option(name, name)),
    );
    $("live-namespace").value = names.includes(previous)
      ? previous
      : telemetryOnly
        ? ""
        : names.includes("workloads")
          ? "workloads"
          : scoped
            ? names[0] || ""
            : "";
  }
  async function preview() {
    setCommand("");
    if (!connection) return;
    let value;
    try {
      value = selection();
    } catch (failure) {
      operationConsole.stream.message.textContent = failure.message;
      return;
    }
    const epoch = targetEpoch,
      id = connection.id;
    const result = await request(connectionPath("/recipe"), "POST", value);
    if (epoch === targetEpoch && connection?.id === id)
      setCommand(result.command);
  }
  async function targetsChanged(reloadPods = false) {
    const epoch = ++targetEpoch;
    capturePolicy = null;
    $("guest-policy-profile").textContent = "Not inspected";
    $("guest-policy-name").textContent = "Not inspected";
    $("guest-policy-state").textContent =
      "Select a workload to inspect its installed policy.";
    $("guest-policy-config").textContent = "";
    const previousPod = telemetryOnly ? $("live-pod").value : "";
    setCommand("");
    paintAccess();
    await stop(true);
    const source = $("live-source").value;
    positionStreamOutput(source);
    if (!telemetryOnly) namespaceOptions();
    $("live-source-note").textContent = notes[source];
    $("live-namespace-field").hidden = ![
      ...controllerSources,
      "logs",
      "flows",
      "inspection",
      "capture",
      "tetragon",
      "events",
      "gvisor",
      "gvisor-runtime",
    ].includes(source);
    $("live-pod-field").hidden = ![
      ...controllerSources,
      "logs",
      "flows",
      "inspection",
      "capture",
      "tetragon",
      "gvisor",
      "gvisor-runtime",
    ].includes(source);
    $("live-container-field").hidden = source !== "logs";
    $("guest-controls").hidden = source !== "gvisor";
    $("runtime-controls").hidden = source !== "gvisor-runtime";
    $("runtime-update").disabled = true;
    $("runtime-status").textContent =
      "Changes gVisor's own logging for the whole sandbox and every consumer. All received levels are shown. The selected value is a request, not the current level.";
    $("capture-controls").hidden = source !== "capture";
    $("packet-export").hidden = source !== "packets";
    $("capture-download").hidden = true;
    $("capture-status").textContent =
      "Local files are created only after the capture review is confirmed.";
    $("guest-deploy").hidden = telemetryOnly || source !== "capture";
    $("live-verdict-field").hidden = !["flows", "inspection"].includes(source);
    $("live-severity-field").hidden = !["logs", "admission"].includes(source);
    $("live-targets-refresh").hidden = ![
      ...controllerSources,
      "logs",
      "flows",
      "inspection",
      "capture",
      "tetragon",
      "gvisor",
      "gvisor-runtime",
    ].includes(source);
    if (reloadPods) {
      $("live-pod").replaceChildren(
        new Option(source === "logs" ? "Select one Pod" : "All Pods", ""),
      );
      containerOptions();
      if (telemetryOnly) {
        $("gvisor-empty").hidden = true;
        if (connection) {
          const result = await request(connectionPath("/pods?guest_only=true"));
          if (epoch !== targetEpoch) return;
          pods = result.filter((pod) => pod.guest_eligible);
        } else pods = [];
        namespaceOptions();
        const visible = pods.filter(
          (pod) =>
            !$("live-namespace").value ||
            pod.namespace === $("live-namespace").value,
        );
        $("live-pod").replaceChildren(
          new Option(
            visible.length
              ? "Select a gVisor Pod"
              : "No running gVisor workloads",
            "",
          ),
          ...visible.map(
            (pod) => new Option(`${pod.namespace}/${pod.name}`, pod.uid),
          ),
        );
        $("live-pod").value = previousPod
          ? visible.find((pod) => pod.uid === previousPod)?.uid || ""
          : visible[0]?.uid || "";
        $("gvisor-empty").hidden = !connection || pods.length > 0;
        containerOptions();
      } else if (
        connection &&
        $("live-namespace").value &&
        [
          ...controllerSources,
          "logs",
          "flows",
          "inspection",
          "capture",
          "tetragon",
          "gvisor",
          "gvisor-runtime",
        ].includes(source)
      ) {
        const result = await request(
          connectionPath(
            "/pods?namespace=" +
              encodeURIComponent($("live-namespace").value) +
              (source === "logs" ? "&workload_only=true" : ""),
          ),
        );
        if (epoch !== targetEpoch) return;
        pods = ["gvisor", "gvisor-runtime", "capture"].includes(source)
          ? result.filter((pod) => pod.guest_eligible)
          : result;
        if (source === "logs")
          $("live-pod").replaceChildren(
            new Option(
              pods.length
                ? "Select one workload Pod"
                : "No running Pods on workload nodes",
              "",
            ),
          );
        if (["gvisor", "gvisor-runtime", "capture"].includes(source))
          $("live-pod").replaceChildren(
            new Option(
              pods.length
                ? "Select a gVisor Pod"
                : "No running gVisor workloads",
              "",
            ),
          );
        $("live-pod").append(
          ...pods.map(
            (item) => new Option(`${item.name} · ${item.phase}`, item.name),
          ),
        );
        if (
          ["logs", "gvisor", "gvisor-runtime", "capture"].includes(source) &&
          pods.length
        )
          $("live-pod").value =
            (["gvisor", "gvisor-runtime", "capture"].includes(source)
              ? pods.find((pod) => pod.runtime === "gvisor")
              : pods[0]
            )?.name || "";
        containerOptions();
      } else pods = [];
    }
    if (epoch === targetEpoch) {
      if (source === "gvisor" && connection && selectedPod()?.guest_eligible) {
        $("guest-policy-state").textContent =
          "Reading installed capture policy...";
        try {
          const policy = await request(
            connectionPath("/telemetry/policy"),
            "POST",
            selection(),
          );
          if (epoch !== targetEpoch) return;
          capturePolicy = policy.installed;
          $("guest-policy-profile").textContent = capturePolicy.profile;
          $("guest-policy-name").textContent =
            `${capturePolicy.name} · ${capturePolicy.revision.slice(0, 12)}`;
          $("guest-policy-config").textContent = JSON.stringify(
            policy.trace_session,
            null,
            2,
          );
          $("guest-policy-state").textContent =
            `${capturePolicy.points} native trace points configured. ` +
            (policy.active?.phase === "active"
              ? `Shared capture active · ${policy.active.members} subscribers.`
              : "Capture starts with the first subscriber and stops after the last leaves.");
          if (
            policy.active?.phase === "active" &&
            policy.active.policy?.revision !== capturePolicy.revision
          ) {
            $("guest-policy-state").textContent =
              "The installed policy changed. The previous capture is closing; refresh the workload before subscribing.";
            capturePolicy = null;
          }
        } catch (failure) {
          if (epoch !== targetEpoch) return;
          $("guest-policy-state").textContent = failure.message;
          throw failure;
        }
      }
      await preview();
      if (epoch === targetEpoch) {
        targetReadyEpoch = epoch;
        paintAccess();
      }
    }
  }
  function frame(value, epoch) {
    if (epoch !== streamEpoch) return;
    let type = "message",
      data = "";
    for (const line of value.split("\n")) {
      if (line.startsWith("event:")) type = line.slice(6).trim();
      if (line.startsWith("data:")) data += line.slice(5).trimStart();
    }
    if (!data) return;
    const parsed = JSON.parse(data);
    if (type === "state") {
      stream = parsed;
      if (parsed.command !== command) setCommand(parsed.command);
      setState(parsed.state, parsed.message);
      $("runtime-update").disabled =
        parsed.source !== "gvisor-runtime" || parsed.state !== "streaming";
      counters();
      if (parsed.guest && Object.keys(parsed.guest).length)
        $("guest-status").textContent =
          `Active profile: ${parsed.guest.profile || "attaching"} · consumers ${parsed.guest.members ?? 1} · node received ${parsed.guest.received || 0} · gVisor dropped ${parsed.guest.upstream_dropped || 0} · node queue drops ${parsed.guest.collector_dropped || 0} · malformed ${parsed.guest.invalid || 0} · oversized ${parsed.guest.oversized || 0}. Installed policy; this viewer cannot change capture rules.`;
      if (parsed.runtime && Object.keys(parsed.runtime).length)
        $("runtime-status").textContent =
          `gVisor diagnostics · consumers ${parsed.runtime.members ?? 1} · revision ${parsed.runtime.revision ?? 0} · node received ${parsed.runtime.received || 0} · queue drops ${parsed.runtime.collector_dropped || 0} · malformed ${parsed.runtime.invalid || 0} · oversized ${parsed.runtime.oversized || 0}. ` +
          (parsed.runtime.last_requested_level
            ? `Last requested native level: ${parsed.runtime.last_requested_level}. `
            : "Current native level is not reported. ") +
          "Shared sandbox controls; no Pod restart. Node files are volatile and periodically rotated.";
      paintCapture(parsed.capture);
    } else if (type === "gap") {
      replaySkipped += parsed.skipped || 0;
      counters();
    } else {
      if (parsed.source === "gvisor" && parsed.kind === "control-error") {
        capturePolicy = null;
        $("guest-policy-profile").textContent = "Needs refresh";
        $("guest-policy-name").textContent = "Needs refresh";
        $("guest-policy-config").textContent = "";
        $("guest-policy-state").textContent =
          "Capture policy changed or became unavailable. Refresh the workload to inspect its current configuration.";
        paintAccess();
      }
      retain(parsed, encoder.encode(data).length);
      return parsed.sequence;
    }
  }
  function paintCapture(value) {
    if (!value?.id) return;
    $("capture-status").textContent =
      `${value.state}: ${value.records} records · ${value.bytes} bytes · ${value.path}` +
      (value.incomplete_traces
        ? ` · ${value.incomplete_traces} incomplete exchanges`
        : "") +
      (value.error ? ` · ${value.error}` : "");
    $("capture-download").href =
      `/api/live/captures/${encodeURIComponent(value.id)}/file`;
    $("capture-download").hidden = value.state === "recording";
  }
  async function receive(value, epoch) {
    let after = 0,
      failures = 0;
    while (epoch === streamEpoch) {
      readerAbort = new AbortController();
      try {
        const response = await fetch(
          `/api/live${connectionPath(`/streams/${encodeURIComponent(value.id)}?after=${after}`)}`,
          {
            headers: { "X-Companion-Tab": tab },
            signal: readerAbort.signal,
            cache: "no-store",
          },
        );
        if (!response.ok)
          throw new Error(
            (await response.json()).detail || "Stream request failed.",
          );
        const reader = response.body.getReader(),
          decoder = new TextDecoder();
        let pending = "";
        try {
          while (epoch === streamEpoch) {
            const chunk = await reader.read();
            if (chunk.done) break;
            pending += decoder.decode(chunk.value, { stream: true });
            let end;
            while ((end = pending.indexOf("\n\n")) !== -1) {
              const next = frame(pending.slice(0, end), epoch);
              if (next !== undefined) after = next;
              pending = pending.slice(end + 2);
            }
            if (pending.length > 131_072)
              throw new Error(
                "A live event exceeded the browser framing limit.",
              );
            failures = 0;
          }
        } finally {
          await reader.cancel();
          reader.releaseLock();
        }
        if (
          epoch !== streamEpoch ||
          ["stopped", "error"].includes(stream?.state)
        )
          return;
        throw new Error("The browser event connection closed.");
      } catch (failure) {
        if (epoch !== streamEpoch || failure.name === "AbortError") return;
        if (++failures > 4) {
          setState("error", failure.message + " Reconnect attempts exhausted.");
          return;
        }
        setState(
          "reconnecting",
          failure.message + " Replaying retained history only.",
        );
        await new Promise((resolve) =>
          setTimeout(resolve, Math.min(500 * 2 ** failures, 8000)),
        );
      }
    }
  }
  async function start() {
    error("");
    if (!connection) throw new Error("Connect the selected cluster first.");
    if (connecting || targetReadyEpoch !== targetEpoch)
      throw new Error(
        "Wait for cluster and target loading to finish before starting a stream.",
      );
    const value = selection();
    const connectionId = connection.id,
      target = targetEpoch;
    if (["http", "packets"].includes(value.source)) {
      if (
        !(await confirm("View sensitive network payloads?", [
          "Packet and decrypted HTTP data can contain credentials, cookies and private content. This trusted-localhost viewer is not an OS-user isolation boundary.",
          "This subscribes to an already-running independent controller. Stop closes only this viewer; collection, retained data and other consumers continue.",
        ]))
      )
        return;
      value.acknowledge_network_payloads = true;
    }
    if (value.source === "capture") {
      const plan = await runJob(connectionPath("/capture/plan"), value);
      if (connection?.id !== connectionId || targetEpoch !== target)
        throw new Error("Capture target changed during review.");
      if (
        !(await confirm(
          "Record complete HTTP traffic to local files?",
          [
            `Target: ${plan.context} · ${plan.pod}. HTTPS domains: ${plan.domains.join(", ")}`,
            plan.warning,
            `Private local capture directory: ${plan.directory}`,
          ],
          { details: plan.yaml },
        ))
      )
        return;
      value.capture_plan = plan.id;
      value.acknowledge_full_capture = true;
    }
    if (value.source === "gvisor") {
      if (!capturePolicy)
        throw new Error(
          "Inspect the installed capture policy before subscribing.",
        );
      if (
        !(await confirm("Start workload monitoring?", [
          `Target: ${connection.context} · ${value.namespace}/${value.pod}`,
          "Monitoring observes system calls from all containers in the selected Pod. Capture can increase CPU usage; paths, identifiers and arguments may be sensitive.",
          `Installed profile: ${capturePolicy.profile}. Policy: ${capturePolicy.name} (${capturePolicy.revision.slice(0, 12)}). This viewer does not change it.`,
          "No workload or node restart is required. Subscribers share the installed policy's capture; unrelated monitoring sessions are never replaced. Stop closes this viewer; collection ends after the final consumer disconnects or expires. Recent events are held in bounded memory, not saved to files.",
        ]))
      )
        return;
      value.acknowledge_guest_capture = true;
    }
    if (["flows", "inspection"].includes(value.source)) {
      if (
        !(await confirm("Open a temporary Hubble Relay tunnel?", [
          "The pinned Hubble CLI opens a random loopback port for this stream and closes it on Stop.",
          "Other users/processes on this OS may access that raw Relay port, just as they can access this trusted-localhost app. Do not expose either on an untrusted shared host.",
          "Cluster-side redaction controls what other Relay consumers can receive; the viewer's own field minimization is not a substitute.",
          "HTTP inspection metadata omits full URLs/headers/bodies. The raw Relay feed and copied terminal command may expose them, depending on cluster-side redaction.",
        ]))
      )
        return;
      value.acknowledge_loopback = true;
    }
    if (connection?.id !== connectionId || targetEpoch !== target)
      throw new Error(
        "Cluster or stream target changed. Review the current selection again.",
      );
    await stop(true);
    clearRecords();
    if (Object.hasOwn(operationStreams, value.source)) {
      const target = value.pod
        ? `${value.namespace}/${value.pod}`
        : value.namespace || "All workload namespaces";
      operationConsole.stream.target.textContent = `${target} · ${operationStreams[value.source]}`;
      operationConsole.showStream();
    }
    const epoch = ++streamEpoch,
      id = connection.id;
    $("live-start").disabled = true;
    setState("starting", "Attaching to the selected source.");
    try {
      const result = await request(connectionPath("/streams"), "POST", value);
      if (epoch !== streamEpoch || connection?.id !== id) {
        await request(
          `/connections/${encodeURIComponent(id)}/streams/${encodeURIComponent(result.id)}`,
          "DELETE",
        );
        return;
      }
      stream = result;
      setCommand(result.command);
      $("live-stop").disabled = false;
      $("live-pause").disabled = false;
      operationConsole.stream.stop.disabled = false;
      operationConsole.stream.pause.disabled = false;
      receive(result, epoch).catch((failure) => error(failure.message));
    } catch (failure) {
      if (epoch === streamEpoch) setState("error", failure.message);
      throw failure;
    } finally {
      paintAccess();
    }
  }
  async function refreshRedaction() {
    if (!connection) return;
    const value = connection,
      epoch = profileEpoch;
    const result = await request(connectionPath("/redaction"));
    if (!sameConnection(value, epoch)) return;
    $("live-redaction-state").textContent = result.enabled
      ? result.safe_profile_configured
        ? "Configured On"
        : "Configured On · custom settings"
      : "Configured Off";
    $("live-redaction-state").className =
      "badge " + (result.enabled ? "baseline" : "blocked");
    $("live-redaction-choice").value = String(result.enabled);
    $("live-redaction-review").disabled = false;
    $("live-redaction-description").textContent =
      `${result.agents_ready}/${result.agents_desired} Cilium agents Ready. ` +
      (result.rollout_verified
        ? "The companion's last redaction rollout is verified. "
        : "Effective redaction on every running agent has not been verified. ") +
      result.persistence +
      " Viewer payload minimization is always active independently.";
  }
  async function reviewRedaction() {
    const value = connection,
      epoch = profileEpoch;
    const plan = await request(connectionPath("/redaction/plan"), "POST", {
      enabled: $("live-redaction-choice").value === "true",
    });
    if (!sameConnection(value, epoch)) return;
    if (
      !(await confirm(
        "Warning: roll Cilium agents?",
        [
          `Target: ${plan.context} · ${plan.server}`,
          plan.affected,
          plan.configuration_already_matches
            ? "The saved fields already match. This retries only the Cilium-agent rollout to apply/verify that configuration."
            : "The reviewed ConfigMap fields will be changed before rolling agents.",
          plan.warning,
          plan.redaction_scope,
          plan.persistence,
          plan.enabled
            ? "Other Hubble consumers will receive the configured redacted HTTP fields after rollout."
            : "Disabling redaction can expose sensitive HTTP fields to other Hubble consumers and exporters.",
        ],
        {
          rollout: true,
          details: JSON.stringify(
            { previous: plan.previous, changes: plan.changes },
            null,
            2,
          ),
        },
      ))
    )
      return;
    if (!sameConnection(value, epoch))
      throw new Error("The cluster selection changed. Review again.");
    await runJob(connectionPath("/redaction/apply"), {
      plan: plan.id,
      acknowledge_rollout: true,
    });
    if (!sameConnection(value, epoch)) {
      notify(
        `Redaction rollout finished on ${plan.context}; the selected cluster was not changed.`,
      );
      return;
    }
    await refreshRedaction();
    await refreshConnection();
    notify(
      `Cilium redaction configuration and agent rollout verified on ${plan.context}.`,
    );
  }
  async function cancelMonitoring(run) {
    if (!run?.job || run.finished || run.cancelling) return;
    run.cancelling = true;
    try {
      await request("/jobs/" + encodeURIComponent(run.job), "DELETE");
      run.finished = true;
    } catch (failure) {
      console.warn(
        "Cloud inspection cleanup could not be confirmed:",
        failure.message,
      );
    }
  }
  function inspectMonitoring() {
    if (!connection) return Promise.resolve();
    if (monitoringRun?.value === connection) return monitoringRun.promise;
    const run = {
      value: connection,
      version: profileEpoch,
      job: null,
      finished: false,
    };
    monitoringRun = run;
    run.promise = performMonitoring(run).finally(() => {
      if (monitoringRun === run) monitoringRun = null;
    });
    return run.promise;
  }
  async function performMonitoring(run) {
    const { value, version } = run;
    $("cloud-observed-state").textContent = "Inspecting Azure...";
    onMonitoring({
      level: "checking",
      note: "Inspecting Azure monitoring configuration.",
    });
    try {
      let job = await request(
        `/connections/${encodeURIComponent(value.id)}/monitoring`,
        "POST",
      );
      run.job = job.id;
      while (job.state === "running") {
        if (!sameConnection(value, version)) return;
        await new Promise((resolve) => setTimeout(resolve, 750));
        if (!sameConnection(value, version)) return;
        job = await request("/jobs/" + encodeURIComponent(job.id));
      }
      run.finished = true;
      if (!sameConnection(value, version)) return;
      if (!["succeeded", "partial"].includes(job.state))
        throw new Error(job.message);
      const result = job.result;
      monitoringObservedFor = value.id;
      onMonitoring(result);
      const names = {
        off: "Off",
        platform: "Platform monitoring",
        runtime: "Runtime pipeline configured",
        unknown: "Unknown / incomplete",
      };
      $("cloud-observed-state").textContent = names[result.level];
      $("cloud-observed-state").className =
        "badge " +
        {
          off: "blocked",
          platform: "draft",
          runtime: "baseline",
          unknown: "",
        }[result.level];
      const details = $("cloud-observed-details");
      details.replaceChildren(
        node(
          "p",
          `Observed ${new Date(result.observed_at).toLocaleString()}. ${result.note}`,
          "section-note",
        ),
        node(
          "p",
          `AKS Container Insights: ${result.container_insights ? "enabled" : "disabled"} · managed metrics: ${result.managed_metrics ? "enabled" : "disabled"} · runtime collector: ${result.collector_ready ? "Ready" : "not Ready/present"}`,
          "section-note",
        ),
        ...result.diagnostics.map((item) =>
          node(
            "p",
            `${item.name} (${item.type}) · ${item.resource.split("/").slice(-2).join("/")} · ` +
              (item.error
                ? "Unknown: " + item.error
                : item.enabled
                  ? `logs: ${item.logs.join(", ") || "none"}; metrics: ${item.metrics.join(", ") || "none"}`
                  : "No diagnostic export configured"),
            "section-note break-words",
          ),
        ),
        ...result.warnings.map((warning) => node("p", warning, "error")),
      );
      for (const workspace of result.workspaces) {
        const row = node("div", undefined, "flex flex-wrap gap-3");
        for (const [label, url] of [
          [`Log Analytics: ${workspace.name}`, workspace.workspace_url],
          [`Open Sentinel: ${workspace.name}`, workspace.sentinel_url],
        ]) {
          if (!url) continue;
          const link = node("a", label, "text-xs font-semibold");
          link.href = url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          row.append(link);
        }
        details.append(row);
      }
      if (!result.workspaces.some((workspace) => workspace.sentinel_url))
        details.append(
          node(
            "p",
            "No enabled Sentinel destination was discovered. No placeholder portal link is shown.",
            "section-note",
          ),
        );
      if (result.runtime_routes.length)
        details.append(
          node(
            "pre",
            JSON.stringify(result.runtime_routes, null, 2),
            "command max-h-60 overflow-auto whitespace-pre-wrap break-words",
          ),
        );
    } catch (failure) {
      if (sameConnection(value, version)) {
        monitoringObservedFor = value.id;
        onMonitoring({ level: "unknown", note: failure.message });
        $("cloud-observed-state").textContent = "Unknown / discovery failed";
        $("cloud-observed-state").className = "badge";
        $("cloud-observed-details").replaceChildren(
          node("p", failure.message, "error"),
        );
      }
    } finally {
      await cancelMonitoring(run);
    }
  }
  function action(element, callback, event = "click") {
    const target = typeof element === "string" ? $(element) : element;
    target.addEventListener(event, async (value) => {
      value.preventDefault();
      error("");
      try {
        await callback();
      } catch (failure) {
        if ($("cli-tools-dialog").open)
          $("cli-tools-error").textContent = failure.message;
        else error(failure.message);
      }
    });
  }
  action("get-clusters", discover);
  action("live-inspect", inspect);
  action("live-cancel-connect", async () => {
    await disconnect();
    $("live-connection-state").textContent = "Connection cancelled.";
  });
  action("live-disconnect", disconnect);
  action("live-stream-form", start, "submit");
  action("live-stop", () => stop());
  action("live-clear", clearRecords);
  action("live-open-console", () => operationConsole.showStream());
  action(operationConsole.stream.stop, () => stop());
  action(operationConsole.stream.clear, clearRecords);
  action("live-targets-refresh", () => targetsChanged(true));
  action("guest-deploy", () => {
    $("toolbox-panel").open = true;
    $("toolbox-panel").scrollIntoView({ behavior: "smooth" });
  });
  function pauseView() {
    paused = !paused;
    $("live-pause").textContent = paused ? "Resume view" : "Pause view";
    operationConsole.stream.pause.textContent = paused
      ? "Resume view"
      : "Pause view";
    operationConsole.stream.pause.setAttribute(
      "aria-label",
      paused ? "Resume stream view" : "Pause stream view",
    );
    if (!paused) paintRecords();
  }
  action("live-pause", pauseView);
  action(operationConsole.stream.pause, pauseView);
  action("live-copy", async () => {
    if (command) {
      await navigator.clipboard.writeText(command);
      notify(
        "Copied the explicit-context terminal recipe. Copying did not execute it.",
      );
    }
  });
  action(
    "live-source",
    () => {
      const source = $("live-source").value;
      if (!telemetryOnly && ["gvisor", "gvisor-runtime"].includes(source)) {
        location.hash =
          source === "gvisor"
            ? "gvisor-telemetry"
            : "capability/gvisor-diagnostics";
        return;
      }
      return targetsChanged(true);
    },
    "change",
  );
  action("live-namespace", () => targetsChanged(true), "change");
  action(
    "live-pod",
    () => {
      containerOptions();
      return targetsChanged();
    },
    "change",
  );
  action("live-container", () => targetsChanged(), "change");
  action("live-verdict", () => targetsChanged(), "change");
  action("live-record-detail", () => targetsChanged(), "change");
  action("live-severity", () => targetsChanged(), "change");
  action("runtime-update", async () => {
    if (!stream || stream.source !== "gvisor-runtime")
      throw new Error("Start a runtime diagnostic stream first.");
    const result = await request(
      connectionPath(`/streams/${encodeURIComponent(stream.id)}/runtime-level`),
      "PUT",
      { level: $("runtime-level").value },
    );
    $("runtime-status").textContent =
      `Native verbosity changed to ${result.requested_level} for the whole sandbox. No Pod restart.`;
  });
  action("live-tools-refresh", refreshTools);
  action("live-tools-install", async () => {
    $("cli-tools-dialog").close();
    const selected = [
      ...document.querySelectorAll("[data-live-tool]:checked"),
    ].map((item) => item.value);
    if (!selected.length) throw new Error("Choose at least one pinned tool.");
    if (
      !(await confirm("Install pinned local tools?", [
        tools
          .filter((tool) => selected.includes(tool.id))
          .map((tool) => `${tool.binary} ${tool.version}`)
          .join(", "),
        "mise will download and install these repository-pinned tools for this OS user, not system-wide. Existing Azure login and kubeconfig are retained. No cluster changes are performed.",
      ]))
    )
      return;
    await runJob("/tools/install", { tools: selected, confirmed: true });
    await refreshTools();
  });
  action("live-azure-login", async () => {
    await navigator.clipboard.writeText(
      "mise -C companions/workload -E live exec -- az login",
    );
    notify(
      "Copied Azure login. Run it in your terminal after installing the managed Azure CLI.",
    );
  });
  action("live-job-cancel", async () => {
    if (activeJob && activeJob !== "starting") {
      try {
        await request("/jobs/" + encodeURIComponent(activeJob), "DELETE");
      } catch (failure) {
        operationConsole.result.textContent =
          "Cancellation failed: " + failure.message;
        throw failure;
      }
    }
  });
  action("live-redaction-refresh", refreshRedaction);
  action("live-redaction-review", reviewRedaction);
  action("cloud-inspect", inspectMonitoring);
  window.addEventListener("pagehide", () => {
    connecting?.abort();
    readerAbort?.abort();
    clearInterval(refreshTimer);
    fetch("/api/live/release", {
      method: "POST",
      headers: {
        "X-Companion-Tab": tab,
        "Content-Type": "application/json",
      },
      body: "{}",
      keepalive: true,
    }).catch(() =>
      console.warn(
        "Cleanup delivery failed; server leases will reclaim inactive resources.",
      ),
    );
  });
  paintAccess();
  paintRecords();
  function closeSandbox() {
    if (resources.restore()) {
      resources.reset();
      resources.namespaces(allNamespaces);
    }
  }
  return {
    async openTelemetry(host, source) {
      const version = viewEpoch;
      const pending = pendingTelemetryPod;
      pendingTelemetryPod = null;
      telemetryView(source);
      host.replaceChildren($("live-viewer"));
      $("live-source").value = source;
      await targetsChanged(true);
      if (version !== viewEpoch) return;
      if (
        !connection &&
        getProfile()?.discovered &&
        !getProfile()?.connection_blocked
      )
        await inspect();
      if (version !== viewEpoch) return;
      if (pending) {
        if (connection?.id !== pending.connectionId)
          throw new Error("Cluster selection changed. Select the Pod again.");
        await followPod(pending.pod, source);
      }
    },
    async openSnapshots(host) {
      const version = viewEpoch;
      if (
        !connection &&
        getProfile()?.discovered &&
        !getProfile()?.connection_blocked
      )
        await inspect();
      if (version === viewEpoch) await snapshots.mount(host);
    },
    async openSandbox(host, control) {
      resources.reset();
      resources.namespaces(allNamespaces);
      await resources.mountLifecycle(host, control);
      if (
        !connection &&
        getProfile()?.discovered &&
        !getProfile()?.connection_blocked
      )
        await inspect();
    },
    deployLibrary: (entry) => library.open(entry),
    invalidateLibrary: (id) => library.invalidate(id),
    discover,
    importAzure,
    paintOverview,
    async activeProfile() {
      if (!connection || !fresh)
        throw new Error("Connect the selected cluster using the navbar first.");
      const value = connection,
        version = profileEpoch;
      const result = await request(connectionPath("/profiles/active"));
      if (!sameConnection(value, version))
        throw new Error(
          "Cluster selection changed. Profile status was discarded.",
        );
      return result;
    },
    async certificateResources() {
      await inspect();
      const value = connection,
        version = profileEpoch;
      const result = await request(connectionPath("/certificates"));
      if (!sameConnection(value, version))
        throw new Error(
          "Cluster selection changed. Certificate resource links were discarded.",
        );
      return result;
    },
    async credentialGatewayStatus(transparent = false) {
      await inspect();
      const value = connection,
        version = profileEpoch;
      const result = await request(
        connectionPath(`/credential-gateway?transparent=${transparent}`),
      );
      if (!sameConnection(value, version))
        throw new Error(
          "Cluster selection changed. Gateway status was discarded.",
        );
      return result;
    },
    async applyCredentialGateway(value) {
      await inspect();
      const connected = connection,
        version = profileEpoch;
      const transparent = value.injection_mode === "transparent";
      const status = await request(
        connectionPath(`/credential-gateway?transparent=${transparent}`),
      );
      if (transparent && !status.ready)
        throw new Error("Transparent credential prerequisites are not ready.");
      if (
        !transparent &&
        (!status.controller_ready ||
          !status.gateway_accepted ||
          !status.gateway_programmed ||
          !status.alias_service)
      )
        throw new Error(
          "Envoy Gateway is not fully ready. Enable the optional Pulumi component and finish its reviewed deployment first.",
        );
      const plan = await runJob(
        connectionPath("/credential-gateway/plan"),
        value,
      );
      if (!sameConnection(connected, version))
        throw new Error(
          "Cluster selection changed. Review the credential route again.",
        );
      if (
        !(await confirm(
          transparent
            ? "Apply transparent credential injection?"
            : "Apply external credential-injection route?",
          [
            `${plan.context} · ${value.caller_namespace}`,
            `${value.methods.join(", ")} ${value.path_prefix} -> https://${value.upstream_host}`,
            `Envoy will overwrite ${value.header} from straightjacket-system/${value.secret_name}; Secret values stay outside the browser and agent Pods.`,
            transparent
              ? "Applications keep their original HTTPS URL. Native Cilium/Envoy performs injection outside the sandbox."
              : "Applications must explicitly use the internal gateway URL.",
            plan.warning,
            `This review expires in ${plan.expires_seconds} seconds.`,
          ],
          { details: plan.yaml },
        ))
      )
        return null;
      if (!sameConnection(connected, version))
        throw new Error(
          "Cluster selection changed. Review the credential route again.",
        );
      return await runJob(connectionPath("/credential-gateway/apply"), {
        plan: plan.id,
        acknowledge_credential_route: true,
      });
    },
    openPool(pool) {
      if (!["system", "workloads"].includes(pool))
        throw new Error("Unknown node pool.");
      selectedPool = pool;
      paintOverview();
    },
    async leaveInsight() {
      viewEpoch++;
      snapshots.reset();
      closeSandbox();
      if (stream) await stop(true);
      $("live-view").insertBefore(
        $("live-viewer"),
        $("resource-browser").nextSibling,
      );
      if (telemetryOnly) telemetryView();
      $("capability-insight").hidden = true;
    },
    async mountInsight(host, source) {
      host.replaceChildren($("live-viewer"));
      host.hidden = false;
      $("live-source").value = source;
      await targetsChanged(true);
    },
    async profileStatus(identifier) {
      await inspect();
      const value = connection,
        version = profileEpoch;
      const result = await request(
        connectionPath(`/profiles/${encodeURIComponent(identifier)}/status`),
      );
      if (!sameConnection(value, version))
        throw new Error(
          "Cluster selection changed. Refresh implementation status again.",
        );
      return result;
    },
    async loadProfile(profile) {
      await inspect();
      const value = connection,
        version = profileEpoch;
      const plan = await request(connectionPath("/profiles/plan"), "POST", {
        profile: profile.id,
        revision: profile.revision,
      });
      if (!sameConnection(value, version))
        throw new Error("Cluster selection changed. Review again.");
      const details =
        plan.actions
          .map((item) => `${item.action.toUpperCase()} ${item.key}`)
          .join("\n") +
        "\n\nCURRENT OWNED POLICIES\n" +
        plan.previous_yaml +
        "\nDESIRED POLICIES\n" +
        plan.yaml;
      if (!plan.ready) {
        await confirm(
          "Profile apply blocked",
          [
            plan.context,
            ...plan.blockers,
            "No cluster writes are available for this review.",
          ],
          { details, blocked: true },
        );
        return false;
      }
      if (
        !(await confirm(
          "Apply profile bundle to this cluster?",
          [
            `${plan.profile} · ${profileVersion(plan.revision)} · context ${plan.context}`,
            plan.warning,
            `This review expires in ${plan.expires_seconds} seconds.`,
          ],
          { details },
        ))
      )
        return false;
      if (!sameConnection(value, version))
        throw new Error("Cluster selection changed. Review again.");
      await runJob(connectionPath("/profiles/apply"), {
        plan: plan.id,
        confirmed: true,
      });
      return true;
    },
    async changeProfile() {
      await disconnect();
    },
    openTools,
    async open(source) {
      if (source === "tools") return openTools();
      const version = viewEpoch;
      if (source && notes[source] && $("live-source").value !== source) {
        $("live-source").value = source;
        await targetsChanged(true);
      }
      if (version !== viewEpoch) return;
      await request("/status");
      if (version !== viewEpoch) return;
      paintAccess();
      if (
        source !== "tools" &&
        getProfile()?.discovered &&
        !getProfile()?.connection_blocked &&
        !connection &&
        !connecting &&
        automaticProfile !== getProfile()?.id
      ) {
        automaticProfile = getProfile()?.id;
        await inspect();
      }
      if (version !== viewEpoch) return;
      if (source === "monitoring") {
        $("cloud-observed").scrollIntoView({ behavior: "smooth" });
        if (connection && monitoringObservedFor !== connection.id)
          void inspectMonitoring();
      } else if (source === "policies") {
        $("network-workbench").scrollIntoView({ behavior: "smooth" });
      } else if (source === "workloads") {
        $("toolbox-panel").open = true;
        $("toolbox-panel").scrollIntoView({ behavior: "smooth" });
      }
    },
  };
}
