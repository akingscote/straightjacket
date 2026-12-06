import {
  renderWorkload,
  workloadDefinition,
  workloadGroups,
  workloadState,
} from "./workload.js";
import { createLive } from "./live.js";
import { createProfiles, profileVersion } from "./profile-ui.js";
import { createDomains } from "./domains.js";
import { createLibrary } from "./library.js";
import { createArchitecture } from "./architecture.js";

const $ = (id) => document.getElementById(id);
let policies = [],
  technologies = [],
  clusters = [],
  azureClusters = [],
  azureMissingContexts = new Set(),
  azureObservedAt = "",
  connectionPresence = new Map(),
  monitoringSnapshot = null,
  contextDiscovery = {
    status: "unavailable",
    contexts: [],
    error: "Context names have not been loaded.",
  },
  editingPolicy = null,
  editingTechnology = null,
  editingProduct = null,
  dashboardSnapshot = null,
  selectedCluster = localStorage.getItem("straightjacket-cluster") || "dev",
  commandRequest = 0,
  productRequest = 0,
  dashboardRequest = 0,
  capabilityRequest = 0,
  clusterSelectionRequest = 0,
  routeRequest = 0,
  productTab = "policies";
const productCache = new Map(),
  overviewCache = new Map();

function node(tag, text, className) {
  const result = document.createElement(tag);
  if (text !== undefined) result.textContent = text;
  if (className) result.className = className;
  return result;
}
function badge(stage) {
  return node(
    "span",
    stage === "baseline" ? "Repository baseline" : stage,
    "badge " + stage,
  );
}
function button(text, action, className = "secondary") {
  const result = node("button", text, className);
  result.type = "button";
  result.addEventListener("click", action);
  return result;
}
function external(text, url) {
  const parsed = new URL(url);
  if (!["http:", "https:"].includes(parsed.protocol))
    throw new Error("Unsupported link protocol");
  const result = node("a", text);
  result.href = parsed.href;
  result.target = "_blank";
  result.rel = "noopener noreferrer";
  return result;
}
async function api(path, method = "GET", data) {
  const response = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  if (!response.ok) {
    const body = await response.json();
    const detail = Array.isArray(body.detail)
      ? body.detail.map((e) => e.msg).join("\n")
      : body.detail;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  return response.status === 204 ? null : response.json();
}
function notify(text) {
  $("message").textContent = text;
  $("message").hidden = false;
  setTimeout(() => {
    $("message").hidden = true;
  }, 5500);
}
async function refresh() {
  const [values, products, workspaces, discovery] = await Promise.all([
    api("/api/policies"),
    api("/api/technologies"),
    api("/api/clusters"),
    api("/api/live/azure/discovered"),
  ]);
  [policies, technologies, clusters] = [values, products, workspaces];
  setDiscovery(discovery);
  productCache.clear();
  overviewCache.clear();
  if (!clusters.some((cluster) => cluster.id === selectedCluster))
    selectedCluster = clusters[0].id;
  renderClusterChoices();
  liveUI.paintOverview();
  for (const [id, values] of [
    ["kind-filter", [...new Set(policies.map((p) => p.kind))]],
    [
      "namespace-filter",
      [...new Set(policies.map((p) => p.namespace).filter(Boolean))],
    ],
  ]) {
    const select = $(id),
      selected = select.value;
    while (select.options.length > 1) select.remove(1);
    values.sort().forEach((value) => select.add(new Option(value, value)));
    select.value = selected;
  }
  await profileUI.refresh();
  await route();
}
function renderPolicies() {
  profileUI.render();
}
function openPolicy(policy = null) {
  editingPolicy = policy;
  $("editor-title").textContent = policy ? policy.name : "New policy";
  $("policy-yaml").value = policy
    ? policy.yaml
    : "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: new-policy\n  namespace: workloads\nspec:\n  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  ingress: []\n  egress: []\n";
  $("policy-stage").value = policy ? policy.stage : "draft";
  $("policy-notes").value = policy ? policy.notes : "";
  $("policy-bump").value = "patch";
  $("policy-version-detail").textContent = policy?.policy_version
    ? `Template snapshot: ${policy.policy_version}. Latest policy release: ${policy.policy_latest}. Existing profile bindings stay pinned.`
    : policy?.policy_error || "New native policies start at 0.0.1.";
  $("policy-error").textContent = "";
  $("delete-policy").hidden = !policy;
  $("export-policy").hidden = !policy;
  if (policy) $("export-policy").href = `/api/policies/${policy.id}/manifest`;
  $("policy-dialog").showModal();
}
function openTechnology(technology) {
  editingTechnology = technology;
  $("technology-title").textContent = technology.name;
  $("technology-stage").value = technology.stage;
  $("technology-notes").value = technology.notes;
  $("technology-error").textContent = "";
  $("technology-dialog").showModal();
}
function profileContext(profile) {
  const candidate = profile.context || profile.name;
  return contextDiscovery.contexts.includes(candidate) ? candidate : null;
}
function discoveredCluster() {
  const profile = clusters.find((item) => item.id === selectedCluster);
  return azureClusters.find(
    (cluster) => profile?.context === "sj-aks-" + cluster.key,
  );
}
function azureState(cluster) {
  if (cluster.stale) return "Saved cluster · status checked on connect";
  return `${cluster.power_state || "Unknown"} / ${cluster.provisioning_state || "Unknown"}`;
}
function azureTooltip(cluster) {
  return [
    `Resource group: ${cluster.resource_group}`,
    `Subscription: ${cluster.subscription_name}`,
    `Subscription ID: ${cluster.subscription_id}`,
    `Azure status: ${azureState(cluster)}`,
    cluster.stale
      ? "Cached identity only. Connect checks this exact Azure resource before Kubernetes access."
      : cluster.connection_blocked ||
        "Azure status is not a Kubernetes connectivity check.",
  ].join("\n");
}
function presence(profile) {
  const observed = connectionPresence.get(profile.id);
  if (observed)
    return observed.fresh ? "Connected now" : "Connection check failed";
  const context = profile.context || profile.name;
  if (azureMissingContexts.has(context))
    return "Not found in Azure · " + azureObservedAt;
  if (contextDiscovery.status !== "available")
    return "Context names unavailable";
  if (!profileContext(profile)) return "Credentials unavailable";
  const azure = azureClusters.find((item) => context === "sj-aks-" + item.key);
  return azure
    ? `Azure ${azureState(azure)} · ${azureObservedAt}`
    : "Local context · not checked";
}
function renderClusterChoices() {
  architectureUI.invalidateResources();
  const search = $("cluster-search").value.trim().toLowerCase();
  const discovered = discoveredCluster();
  const groups = [];
  function group(label, choices) {
    if (!choices.length) return;
    const wrapper = node("div");
    wrapper.setAttribute("role", "group");
    wrapper.setAttribute("aria-label", label);
    wrapper.append(node("p", label, "eyebrow px-3 py-2 !text-[9px]"));
    for (const choice of choices) {
      const option = button(
        "",
        () => selectCluster(choice.value),
        "cluster-option",
      );
      option.setAttribute("role", "option");
      option.setAttribute("aria-label", choice.name);
      option.setAttribute(
        "aria-selected",
        String(choice.value === "azure:" + discovered?.key),
      );
      option.tabIndex = -1;
      option.dataset.clusterValue = choice.value;
      option.title = choice.tooltip;
      const title = node("span", choice.name, "min-w-0 break-all");
      option.append(
        title,
        node(
          "small",
          choice.description,
          "min-w-0 break-all text-[10px] text-slate-400",
        ),
      );
      wrapper.append(option);
    }
    groups.push(wrapper);
  }
  group(
    "Azure AKS (discovered)",
    azureClusters
      .filter((cluster) =>
        `${cluster.name} ${cluster.subscription_name} ${cluster.location}`
          .toLowerCase()
          .includes(search),
      )
      .map((cluster) => ({
        name: cluster.name,
        value: "azure:" + cluster.key,
        description: `${azureState(cluster)} · ${azureObservedAt}`,
        tooltip: azureTooltip(cluster),
      })),
  );
  $("cluster-options").replaceChildren(...groups);
  $("cluster-no-results").hidden = groups.length !== 0;
  const profile = clusters.find((item) => item.id === selectedCluster);
  $("refresh-cluster-credentials").hidden = !discovered;
  $("refresh-cluster-credentials").disabled = Boolean(
    discovered?.connection_blocked,
  );
  $("refresh-cluster-credentials").title = discovered?.connection_blocked || "";
  if (!discovered)
    clearCommands("Use Get clusters and select a discovered cluster first.");
  $("selected-cluster-name").textContent =
    discovered?.name || "Select a cluster";
  $("selected-cluster-status").textContent = discovered
    ? presence(profile)
    : "Discover available clusters";
  $("cluster-picker-trigger").dataset.state = connectionPresence.get(
    profile?.id,
  )?.fresh
    ? "connected"
    : profile &&
        (azureMissingContexts.has(profile.context) ||
          discovered?.connection_blocked ||
          (contextDiscovery.status === "available" &&
            !profileContext(profile)) ||
          connectionPresence.has(profile.id))
      ? "unavailable"
      : "unverified";
  $("cluster-picker-trigger").dataset.clusterId = selectedCluster;
  $("cluster-picker-trigger").title = discovered
    ? azureTooltip(discovered)
    : "Select cluster";
  $("context-discovery-error").hidden = contextDiscovery.status === "available";
  $("context-discovery-error").textContent = contextDiscovery.error || "";
}
let discoveryTimer = null;
function setDiscovery(result) {
  clearTimeout(discoveryTimer);
  azureClusters = result.clusters;
  azureMissingContexts = new Set(result.missing_contexts);
  azureObservedAt = result.checked_at
    ? new Date(result.checked_at).toLocaleTimeString()
    : "";
  if (result.expires_in > 0)
    discoveryTimer = setTimeout(() => {
      azureClusters = azureClusters.map((cluster) => ({
        ...cluster,
        stale: true,
        connection_blocked: null,
      }));
      renderClusterChoices();
      liveUI.paintOverview();
    }, result.expires_in * 1000);
}
function closeNavigation(restoreFocus = false) {
  $("primary-navigation").classList.remove("is-open");
  $("navigation-toggle").setAttribute("aria-expanded", "false");
  if (restoreFocus) $("navigation-toggle").focus();
}
function closeClusterPicker(restoreFocus = false) {
  $("cluster-picker").hidden = true;
  $("cluster-picker-trigger").setAttribute("aria-expanded", "false");
  if (restoreFocus) $("cluster-picker-trigger").focus();
}
function closeCompanionMenu(restoreFocus = false) {
  $("companion-menu").hidden = true;
  $("companion-menu-trigger").setAttribute("aria-expanded", "false");
  if (restoreFocus) $("companion-menu-trigger").focus();
}
function openCompanionMenu() {
  closeNavigation();
  closeClusterPicker();
  $("companion-menu").hidden = false;
  $("companion-menu-trigger").setAttribute("aria-expanded", "true");
  $("companion-menu").querySelector('[role="menuitem"]').focus();
}
async function selectCluster(choice) {
  const discovered = azureClusters.find(
    (cluster) => choice === "azure:" + cluster.key,
  );
  if (!discovered) {
    notify("Choose a cluster from the current Azure discovery results.");
    return;
  }
  const existing = clusters.find(
    (profile) => profile.context === "sj-aks-" + discovered.key,
  );
  if (!existing || !profileContext(existing)) {
    closeClusterPicker();
    try {
      await liveUI.importAzure(discovered);
    } catch (error) {
      notify(error.message);
    }
    return;
  }
  choice = existing.id;
  await liveUI.changeProfile();
  const request = ++clusterSelectionRequest;
  closeClusterPicker(true);
  productRequest++;
  dashboardRequest++;
  capabilityRequest++;
  editingProduct = null;
  dashboardSnapshot = null;
  clearCommands("Select a linked profile to generate recipes.");
  try {
    selectedCluster = choice;
    localStorage.setItem("straightjacket-cluster", selectedCluster);
    renderClusterChoices();
    await profileUI.refresh();
    await route();
  } catch (error) {
    if (request === clusterSelectionRequest) notify(error.message);
  }
}
function displayValue(value) {
  if (typeof value === "boolean") return value ? "Enabled" : "Disabled";
  if (typeof value === "string" || typeof value === "number")
    return String(value);
  if (Array.isArray(value) && value.every((item) => typeof item === "string"))
    return value.length ? value.join(", ") : "None configured";
  return value == null ? "Not configured" : "Review configuration";
}
function renderSettings(configurations) {
  const missing = [];
  for (const [group, definitions] of Object.entries(workloadGroups)) {
    const items = definitions.map((definition) => {
      const { id, title, description } = definition;
      const lifecycleControl = ["gvisor-pause", "gvisor-snapshot"].includes(id);
      const configuration = configurations[definition.configuration || id];
      if (!configuration) missing.push(title);
      const state = configuration
        ? workloadState(
            id,
            id === "dns" ? profileUI.selected.dns : configuration.values,
          )
        : { label: "Restart required", tone: "off" };
      if (id === "sentinel" && configuration && monitoringSnapshot) {
        Object.assign(
          state,
          {
            checking: { label: "Inspecting...", tone: "neutral" },
            off: { label: "Off", tone: "off" },
            platform: { label: "Platform monitoring", tone: "planned" },
            runtime: { label: "Runtime log pipeline", tone: "on" },
            unknown: { label: "Unknown / incomplete", tone: "neutral" },
          }[monitoringSnapshot.level],
        );
      }
      const item = button(
        "",
        () => {
          if (["network-policies", "host-policies"].includes(id))
            profileUI.showTechnology(
              id === "host-policies" ? "tetragon" : "cilium",
            );
          else location.hash = "capability/" + encodeURIComponent(id);
        },
        "configuration-item state-" + state.tone,
      );
      item.dataset.capabilityId = id;
      item.disabled = !configuration;
      const heading = node(
        "span",
        undefined,
        "flex min-w-0 items-center gap-2 text-xs font-semibold text-slate-900",
      );
      heading.append(node("span", title));
      const technology = technologies.find(
        (entry) => entry.id === definition.technology,
      );
      if (technology) {
        const mark = node(
          "img",
          undefined,
          (technology.id === "tetragon" ? "h-4 w-10" : "size-4") +
            " shrink-0 object-contain opacity-60",
        );
        mark.src = technology.logo;
        mark.alt = "";
        mark.setAttribute("aria-hidden", "true");
        mark.title = "Related technology: " + technology.name;
        mark.width = technology.id === "tetragon" ? 40 : 16;
        mark.height = 16;
        heading.append(mark);
      }
      item.append(heading);
      if (!lifecycleControl && state.label)
        item.append(
          node("span", state.label, "capability-status " + state.tone),
        );
      const value = node(
        "span",
        !configuration
          ? "Restart the companion to load this control."
          : id === "dns"
            ? `${profileUI.selected.dns.baselines.length} baseline ${profileUI.selected.dns.baselines.length === 1 ? "list" : "lists"} · ${profileUI.selected.dns.additional_domains.length} profile additions`
            : description,
        "setting-value",
      );
      if (id === "dns") value.id = "allowed-domain-summary";
      item.append(
        value,
        node(
          "span",
          configuration
            ? id === "sentinel"
              ? "Observed Azure configuration"
              : lifecycleControl
                ? "Live controller interface"
                : definition.source
                  ? "Live source · explicit connection"
                  : ["dns", "network-policies", "host-policies"].includes(id)
                    ? `${profileUI.selected.name} · ${profileVersion(profileUI.selected.revision)}${profileUI.selected.baseline ? " · baseline" : ""}`
                    : configuration.origin + " · local only"
            : "Catalog update required",
          "setting-origin",
        ),
      );
      return item;
    });
    $(`${group}-settings`).replaceChildren(...items);
  }
  return missing;
}
function validNodeCount(value) {
  return Number.isInteger(value) && value >= 1;
}
function renderNodes(snapshot) {
  const settings = snapshot.configurations.aks;
  const values = settings.values;
  const scaling = values.workload_autoscaling;
  const counts = {
    "system-node-count": values.system_nodes,
    "workload-node-count": values.workload_nodes,
    "workload-min-count": scaling?.min,
    "workload-max-count": scaling?.max,
  };
  for (const [id, value] of Object.entries(counts))
    $(id).textContent = validNodeCount(value) ? value : "Not configured";
  $("node-config-origin").textContent = settings.origin;
  $("system-vm-size").textContent = displayValue(values.vm_size);
  $("workload-vm-size").textContent = displayValue(values.vm_size);
  $("workload-scaling-mode").textContent =
    values.workload_autoscaling_enabled === true
      ? "Autoscaling enabled in this snapshot"
      : values.workload_autoscaling_enabled === false
        ? "Fixed workload size · saved min/max inactive"
        : "Autoscaling mode not configured";
  liveUI.paintOverview();
}
async function openDashboard() {
  const request = ++dashboardRequest;
  const clusterId = selectedCluster;
  dashboardSnapshot = null;
  $("dashboard-content").hidden = true;
  $("dashboard-loading").hidden = false;
  $("dashboard-error").textContent = "";
  $("node-sizing-form").hidden = true;
  try {
    const result =
      overviewCache.get(clusterId) ||
      (await api(`/api/clusters/${encodeURIComponent(clusterId)}/overview`));
    if (request !== dashboardRequest || clusterId !== selectedCluster) return;
    overviewCache.set(clusterId, result);
    dashboardSnapshot = result;
    renderNodes(result);
    const missing = renderSettings(result.configurations);
    if (missing.length)
      $("dashboard-error").textContent =
        `The running companion has an older catalog. Restart the companion with ` +
        `mise run companion to load: ${missing.join(", ")}. Saved profiles and notes are retained.`;
    $("dashboard-content").hidden = false;
  } catch (error) {
    if (request === dashboardRequest)
      $("dashboard-error").textContent = error.message;
  } finally {
    if (request === dashboardRequest) $("dashboard-loading").hidden = true;
  }
}
async function openCapability(id, fromLibrary = false, fromProfiles = false) {
  const request = ++capabilityRequest;
  const clusterId = selectedCluster;
  const origin = location.hash;
  showView(
    "capability",
    null,
    id === "saved-snapshots" ? "gvisor-snapshot" : id,
    fromLibrary,
    fromProfiles,
  );
  if (id === "saved-snapshots") {
    $("page-title").textContent = "Saved snapshots";
    document.title = "Straightjacket | Saved snapshots";
    $("capability-back").href = "#capability/gvisor-snapshot";
    $("capability-back").textContent = "\u2190 Back to Snapshot";
  }
  $("capability-content").replaceChildren();
  $("capability-load-error").textContent = "";
  $("capability-loading").textContent =
    id === "saved-snapshots"
      ? "Loading saved snapshots..."
      : ["gvisor-pause", "gvisor-snapshot"].includes(id)
        ? "Loading running workload Pods..."
        : "Loading local configuration...";
  $("capability-loading").hidden = false;
  try {
    if (id === "saved-snapshots") {
      await liveUI.openSnapshots($("capability-content"));
      return;
    }
    const definition = workloadDefinition(id);
    if (!definition) throw new Error("Unknown workload control.");
    if (["gvisor-telemetry", "gvisor-diagnostics"].includes(id)) {
      await liveUI.openTelemetry($("capability-content"), definition.source);
      return;
    }
    if (["gvisor-pause", "gvisor-snapshot"].includes(id)) {
      await liveUI.openSandbox($("capability-content"), id);
      if (
        id === "gvisor-snapshot" &&
        request === capabilityRequest &&
        clusterId === selectedCluster
      ) {
        const saved = node("a", "View saved snapshots", "secondary");
        saved.href = "#snapshots";
        $("capability-content").prepend(saved);
      }
      return;
    }
    const configurationId = workloadDefinition(id).configuration || id;
    const [configuration, overview] = await Promise.all([
      productCache.get(`${clusterId}/${configurationId}`) ||
        api(
          `/api/clusters/${encodeURIComponent(clusterId)}/products/${encodeURIComponent(configurationId)}`,
        ),
      overviewCache.get(clusterId) ||
        api(`/api/clusters/${encodeURIComponent(clusterId)}/overview`),
    ]);
    if (
      request !== capabilityRequest ||
      clusterId !== selectedCluster ||
      location.hash !== origin
    )
      return;
    productCache.set(`${clusterId}/${configurationId}`, configuration);
    const detail = {
      ...configuration,
      product: { ...configuration.product, id },
    };
    overviewCache.set(clusterId, overview);
    if (id === "dns") {
      const editor = await domainUI.editor({
        source: profileUI.selected,
        legacy: configuration,
        title: fromLibrary ? "Domain lists" : "DNS allowlisting",
        onSave: async (settings, source) => {
          if (
            request !== capabilityRequest ||
            clusterId !== selectedCluster ||
            location.hash !== origin
          )
            throw new Error(
              "The selected cluster changed. Reopen DNS allowlisting before saving.",
            );
          const saved = await profileUI.saveDns(settings, source);
          if (
            saved &&
            clusterId === selectedCluster &&
            request === capabilityRequest
          )
            await openCapability(id, fromLibrary);
          return saved;
        },
      });
      if (request === capabilityRequest && clusterId === selectedCluster)
        $("capability-content").replaceChildren(editor);
      return;
    }
    const openTechnologyTab = (product, tab) => {
      productTab = tab;
      location.hash = "product/" + encodeURIComponent(product);
    };
    $("capability-content").replaceChildren(
      renderWorkload({
        detail,
        configurations: overview.configurations,
        monitoring: monitoringSnapshot,
        certificatesConnected: Boolean(
          connectionPresence.get(clusterId)?.fresh,
        ),
        onCertificates: () => liveUI.certificateResources(),
        onCredentialGatewayStatus: (transparent) =>
          liveUI.credentialGatewayStatus(transparent),
        onCredentialGatewayApply: (value) =>
          liveUI.applyCredentialGateway(value),
        node,
        button,
        external,
        notify,
        onCommands: (product) => openTechnologyTab(product, "commands"),
        onAdvanced: (product) => openTechnologyTab(product, "configuration"),
        onPolicies: (product) => profileUI.showTechnology(product),
        onLive: (source) => {
          location.hash = "insight/" + source;
        },
        onSave: async (values) => {
          await api(
            `/api/clusters/${encodeURIComponent(clusterId)}/products/${encodeURIComponent(id)}`,
            "PUT",
            {
              yaml: JSON.stringify(values, null, 2),
              notes: detail.configuration.notes,
              revision: detail.configuration.revision,
            },
          );
          productCache.delete(`${clusterId}/${id}`);
          overviewCache.delete(clusterId);
          if (
            selectedCluster === clusterId &&
            location.hash === `#capability/${encodeURIComponent(id)}`
          )
            await openCapability(id);
          notify(
            `Draft saved to ${detail.cluster.name} locally. Nothing was applied or started.`,
          );
        },
      }),
    );
    if (!["dns", "forensics", "gvisor-pause", "gvisor-snapshot"].includes(id))
      await liveUI.mountInsight(
        $("capability-insight"),
        workloadDefinition(id).source || "logs",
      );
    if (id === "tls-traffic") await liveUI.open("http");
  } catch (error) {
    if (request === capabilityRequest)
      $("capability-load-error").textContent = error.message;
  } finally {
    if (request === capabilityRequest) $("capability-loading").hidden = true;
  }
}
function showView(
  view,
  productId = null,
  capabilityId = null,
  fromLibrary = false,
  fromProfiles = false,
) {
  document.querySelectorAll(".topnav a").forEach((item) => {
    const active =
      item.dataset.view ===
      (fromProfiles
        ? "profiles"
        : productId || fromLibrary
          ? "policies"
          : ["capability", "live", "pool"].includes(view)
            ? "technologies"
            : view);
    item.classList.toggle("active", active);
    if (active) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
  for (const name of [
    "policies",
    "library",
    "technologies",
    "product",
    "profiles",
    "architecture",
    "capability",
    "live",
    "pool",
  ])
    $(`${name}-view`).hidden = name !== view;
  const product = technologies.find((item) => item.id === productId);
  const capability = workloadDefinition(capabilityId);
  const title = {
    policies: "Policies",
    library: "Library",
    technologies: "Dashboard",
    profiles: "Profiles",
    architecture: "Architecture",
    live: "Cluster insight",
    pool: "Node pool",
    capability: fromLibrary
      ? "Domain lists"
      : capability?.title || "Workload control",
    product: product?.dashboard_name || product?.name || "Product",
  }[view];
  $("page-title").textContent = title;
  if (view === "profiles")
    $("profile-policy-workspace").append($("policy-workspace"));
  else if (view === "policies")
    $("policies-view").append($("policy-workspace"));
  if (view === "capability") {
    $("capability-back").href = fromProfiles
      ? "#profiles"
      : fromLibrary
        ? "#policies"
        : "#dashboard";
    $("capability-back").textContent = fromProfiles
      ? "\u2190 Back to Profiles"
      : fromLibrary
        ? "\u2190 Back to Policies"
        : "\u2190 Back to Dashboard";
  }
  $("dashboard-policy-profile").hidden = view !== "technologies";
  $("page-description").hidden = view !== "profiles";
  $("page-description").textContent =
    view === "profiles"
      ? "A profile is a bundle of specific policies across Straightjacket."
      : "";
  document.title = `Straightjacket | ${title}`;
}
function clearCommands(message = "Loading copy-only recipes…") {
  commandRequest++;
  $("product-commands").replaceChildren();
  $("command-error").textContent = "";
  $("command-context").textContent = message;
}
async function openProduct(id) {
  const request = ++productRequest;
  editingProduct = null;
  clearCommands();
  const clusterId = selectedCluster;
  showView("product", id);
  $("product-content").hidden = true;
  $("product-loading").hidden = false;
  $("product-load-error").textContent = "";
  let result;
  try {
    result =
      productCache.get(`${clusterId}/${id}`) ||
      (await api(
        `/api/clusters/${encodeURIComponent(clusterId)}/products/${encodeURIComponent(id)}`,
      ));
  } catch (error) {
    if (request === productRequest) {
      $("product-load-error").textContent = error.message;
      $("product-loading").hidden = true;
    }
    return;
  }
  if (
    request !== productRequest ||
    clusterId !== selectedCluster ||
    location.hash !== "#product/" + encodeURIComponent(id)
  )
    return;
  productCache.set(`${clusterId}/${id}`, result);
  editingProduct = result;
  const product = result.product;
  $("product-logo").src = product.logo;
  $("product-logo").alt = product.name + " logo";
  $("product-title").textContent = product.name;
  $("product-category").textContent = product.category;
  $("product-stage").replaceChildren(badge(product.stage));
  $("product-summary").textContent = product.summary;
  $("product-live-link").href =
    "#insight/" +
    ({
      cilium: "flows",
      hubble: "flows",
      tetragon: "tetragon",
      kyverno: "kyverno",
      gvisor: "gvisor",
      aks: "nodes",
    }[id] || "nodes");
  $("product-requirements").textContent = product.requirements;
  $("product-config-origin").textContent =
    `${result.cluster.name} · ${result.configuration_origin} · not live state`;
  $("product-yaml").value = result.configuration.yaml;
  $("product-config-notes").value = result.configuration.notes;
  $("product-error").textContent = "";
  $("product-policy-count").textContent = result.shared_policies.length;
  $("product-policies").replaceChildren(
    ...result.shared_policies.map((policy) => {
      const row = node("div", undefined, "related-policy");
      const title = node("div");
      title.append(
        node("strong", policy.name),
        node("small", policy.kind, "subtle"),
      );
      row.append(
        title,
        badge(policy.stage),
        button("Review manifest", () => openPolicy(policy)),
      );
      return row;
    }),
  );
  if (!result.shared_policies.length)
    $("product-policies").append(
      node("p", "No related policy templates in the library.", "section-note"),
    );
  $("product-references").replaceChildren(
    ...product.references.map((url, index) =>
      external(`Official reference ${index + 1} ↗`, url),
    ),
  );
  $("product-loading").hidden = true;
  $("product-content").hidden = false;
  showProductTab(productTab);
}
function showProductTab(name) {
  productTab = name;
  for (const tab of document.querySelectorAll("[data-product-tab]")) {
    const selected = tab.dataset.productTab === name;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    $(`product-${tab.dataset.productTab}-panel`).hidden = !selected;
  }
  if (name === "commands") loadCommands();
  else clearCommands("");
}
async function loadCommands() {
  if (!editingProduct) return;
  clearCommands();
  if (!discoveredCluster()) {
    $("command-context").textContent = "No runnable recipes generated.";
    $("command-error").textContent =
      "Use Get clusters and select a discovered cluster first.";
    return;
  }
  const request = commandRequest;
  const clusterId = selectedCluster,
    productId = editingProduct.product.id;
  $("product-commands").replaceChildren();
  $("command-error").textContent = "";
  const params = new URLSearchParams({
    namespace: $("command-namespace").value,
    pod_name: $("command-pod-name").value,
  });
  try {
    const result = await api(
      `/api/clusters/${encodeURIComponent(clusterId)}/products/${encodeURIComponent(productId)}/commands?${params}`,
    );
    if (request !== commandRequest || selectedCluster !== clusterId) return;
    $("command-context").textContent =
      `Generated for context ${result.context} · namespace ${result.namespace} · pod ${result.pod_name}. ${result.warning}`;
    $("product-commands").replaceChildren(
      ...result.sections.map((section) => {
        const wrapper = node("section", undefined, "command-section");
        wrapper.append(node("h4", section.title));
        for (const recipe of section.commands) {
          const item = node("article", undefined, "command-recipe");
          const heading = node("div", undefined, "command-heading");
          heading.append(
            node("strong", recipe.title),
            node(
              "span",
              recipe.effect,
              "badge " + (recipe.effect === "writes-cluster" ? "draft" : ""),
            ),
          );
          item.append(
            heading,
            node("p", recipe.description),
            node("small", `Requires: ${recipe.requires}`, "subtle"),
          );
          if (recipe.available && recipe.command) {
            item.append(node("pre", recipe.command, "command"));
            item.append(
              button("Copy command", async () => {
                try {
                  await navigator.clipboard.writeText(recipe.command);
                  notify(
                    `Copied: ${recipe.title}. Nothing executed by the app.`,
                  );
                } catch (error) {
                  notify("Clipboard unavailable: " + error.message);
                }
              }),
            );
          } else
            item.append(
              node("p", "Not available — no command to run.", "section-note"),
            );
          wrapper.append(item);
        }
        return wrapper;
      }),
    );
  } catch (error) {
    if (request !== commandRequest) return;
    $("command-context").textContent = "No runnable recipes generated.";
    $("command-error").textContent = error.message;
  }
}
async function route() {
  closeNavigation();
  closeCompanionMenu();
  const request = ++routeRequest;
  dashboardRequest++;
  capabilityRequest++;
  dashboardSnapshot = null;
  const hash = location.hash.slice(1);
  await liveUI.leaveInsight();
  if (request !== routeRequest) return;
  if (
    ["capability/workload-traces", "capability/realtime-processing"].includes(
      hash,
    )
  ) {
    location.replace("#dashboard");
    return;
  }
  if (hash === "capability/gvisor-telemetry") {
    location.replace("#gvisor-telemetry");
    return;
  }
  if (["insight/gvisor-runtime", "gvisor-telemetry/runtime"].includes(hash)) {
    location.replace("#capability/gvisor-diagnostics");
    return;
  }
  if (hash === "insight/gvisor") {
    location.replace("#gvisor-telemetry/activity");
    return;
  }
  if (["gvisor-telemetry", "gvisor-telemetry/activity"].includes(hash))
    return openCapability("gvisor-telemetry");
  if (hash === "live" || hash.startsWith("live/")) {
    location.replace("#insight/" + (hash.slice(5) || "nodes"));
    return;
  }
  if (hash.startsWith("pool/")) {
    showView("pool");
    liveUI.openPool(hash.slice(5));
    return;
  }
  if (hash === "insight/tools") {
    location.replace("#dashboard");
    return liveUI.openTools();
  }
  if (hash === "insight" || hash.startsWith("insight/")) {
    productRequest++;
    editingProduct = null;
    clearCommands("");
    showView("live");
    $("live-view").insertBefore(
      $("live-viewer"),
      $("resource-browser").nextSibling,
    );
    return liveUI.open(hash.slice(8));
  }
  if (hash.startsWith("product/"))
    return openProduct(decodeURIComponent(hash.slice(8)));
  productRequest++;
  editingProduct = null;
  clearCommands("");
  if (hash === "domains") return openCapability("dns", true);
  if (hash === "profiles/domains") return openCapability("dns", true, true);
  if (hash === "snapshots") return openCapability("saved-snapshots");
  if (
    [
      "network-policies",
      "port-filtering",
      "ip-filtering",
      "firewall-rules",
    ].some((id) => hash === "capability/" + id)
  )
    return profileUI.showTechnology("cilium");
  if (hash === "capability/host-policies")
    return profileUI.showTechnology("tetragon");
  if (hash.startsWith("capability/"))
    return openCapability(decodeURIComponent(hash.slice(11)));
  if (hash === "architecture" || hash.startsWith("architecture/")) {
    showView("architecture");
    architectureUI.render(hash.slice(13));
    return;
  }
  if (hash === "links" || hash.startsWith("links/") || hash === "signals") {
    location.replace("#dashboard");
    return;
  }
  const view = ["policies", "library", "profiles", "architecture"].includes(
    hash,
  )
    ? hash
    : "technologies";
  showView(view);
  if (view === "technologies") await openDashboard();
  if (view === "profiles") profileUI.render();
  if (view === "library") await libraryUI.refresh();
  if (view === "policies") {
    profileUI.browsePolicies();
    await domainUI.refreshLibrary();
  }
}
window.addEventListener("hashchange", (event) => {
  if (
    !new URL(event.oldURL).hash.startsWith("#architecture") ||
    !location.hash.startsWith("#architecture")
  )
    window.scrollTo(0, 0);
  route().catch((error) => notify(error.message));
});
$("skip-to-content").addEventListener("click", (event) => {
  event.preventDefault();
  $("main-content").focus();
});
$("navigation-toggle").addEventListener("click", () => {
  const open = $("navigation-toggle").getAttribute("aria-expanded") !== "true";
  closeClusterPicker();
  closeCompanionMenu();
  $("primary-navigation").classList.toggle("is-open", open);
  $("navigation-toggle").setAttribute("aria-expanded", String(open));
  if (open)
    $("primary-navigation").querySelector('[aria-current="page"]')?.focus();
});
$("primary-navigation").addEventListener("click", (event) => {
  if (event.target.closest("a"))
    closeNavigation($("primary-navigation").classList.contains("is-open"));
});
window.matchMedia("(min-width: 1024px)").addEventListener("change", (event) => {
  closeNavigation(
    !event.matches && $("primary-navigation").contains(document.activeElement),
  );
});
document.addEventListener("keydown", (event) => {
  if (
    event.key === "Escape" &&
    $("primary-navigation").classList.contains("is-open")
  ) {
    event.preventDefault();
    closeNavigation(true);
  }
});
$("cluster-picker-trigger").addEventListener("click", () => {
  closeNavigation();
  closeCompanionMenu();
  if (!$("cluster-picker").hidden) return closeClusterPicker();
  $("cluster-search").value = "";
  renderClusterChoices();
  $("cluster-picker").hidden = false;
  $("cluster-picker-trigger").setAttribute("aria-expanded", "true");
  $("cluster-search").focus();
});
$("companion-menu-trigger").addEventListener("click", () => {
  if ($("companion-menu").hidden) openCompanionMenu();
  else closeCompanionMenu();
});
$("companion-switcher").addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("companion-menu").hidden) {
    event.preventDefault();
    closeCompanionMenu(true);
  } else if (["ArrowDown", "ArrowUp"].includes(event.key)) {
    event.preventDefault();
    openCompanionMenu();
  }
});
$("companion-menu").addEventListener("click", (event) => {
  if (event.target.closest("a")) closeCompanionMenu(true);
});
$("cluster-search").addEventListener("input", renderClusterChoices);
$("refresh-cluster-credentials").addEventListener("click", async () => {
  const cluster = discoveredCluster();
  if (!cluster)
    return notify("Use Get clusters and select a discovered cluster first.");
  closeClusterPicker();
  try {
    await liveUI.importAzure(cluster);
  } catch (error) {
    notify(error.message);
  }
});
$("cluster-picker").addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    event.preventDefault();
    closeClusterPicker(true);
    return;
  }
  if (!["ArrowDown", "ArrowUp", "Enter"].includes(event.key)) return;
  const options = [...$("cluster-options").querySelectorAll("[role=option]")];
  const index = options.indexOf(document.activeElement);
  if (event.key === "Enter" && event.target === $("cluster-search")) {
    event.preventDefault();
    options[0]?.click();
  } else if (
    event.key !== "Enter" &&
    (index !== -1 || event.target === $("cluster-search"))
  ) {
    event.preventDefault();
    const next = index + (event.key === "ArrowDown" ? 1 : -1);
    if (next < 0) $("cluster-search").focus();
    else options[Math.min(next, options.length - 1)]?.focus();
  }
});
document.addEventListener("click", (event) => {
  if (!$("companion-switcher").contains(event.target)) closeCompanionMenu();
  if (!$("cluster-switcher").contains(event.target)) closeClusterPicker();
  if (
    !$("primary-navigation").contains(event.target) &&
    !$("navigation-toggle").contains(event.target)
  )
    closeNavigation();
});
document.addEventListener("focusin", (event) => {
  if (!$("companion-switcher").contains(event.target)) closeCompanionMenu();
  if (!$("cluster-switcher").contains(event.target)) closeClusterPicker();
  if (
    !$("primary-navigation").contains(event.target) &&
    !$("navigation-toggle").contains(event.target)
  )
    closeNavigation();
});
for (const tab of document.querySelectorAll("[data-product-tab]")) {
  tab.addEventListener("click", () => showProductTab(tab.dataset.productTab));
  tab.addEventListener("keydown", (event) => {
    const tabs = [...document.querySelectorAll("[data-product-tab]")];
    let index = tabs.indexOf(tab);
    if (event.key === "ArrowRight") index = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft")
      index = (index + tabs.length - 1) % tabs.length;
    else if (event.key === "Home") index = 0;
    else if (event.key === "End") index = tabs.length - 1;
    else return;
    event.preventDefault();
    tabs[index].focus();
    showProductTab(tabs[index].dataset.productTab);
  });
}
$("review-product").addEventListener("click", () => {
  if (editingProduct) openTechnology(editingProduct.product);
});
$("command-target-form").addEventListener("submit", (event) => {
  event.preventDefault();
  loadCommands();
});
for (const id of ["command-namespace", "command-pod-name"])
  $(id).addEventListener("input", () =>
    clearCommands("Click Update commands for the new target."),
  );
async function refreshContextNames() {
  clearCommands("Refreshing local context names...");
  try {
    contextDiscovery = await api("/api/contexts");
    renderClusterChoices();
    if (editingProduct && productTab === "commands") await loadCommands();
  } catch (error) {
    contextDiscovery = {
      status: "unavailable",
      contexts: [],
      error: error.message,
    };
    renderClusterChoices();
    notify(error.message);
  }
}
$("edit-node-sizing").addEventListener("click", () => {
  if (!dashboardSnapshot) return;
  const values = dashboardSnapshot.configurations.aks.values;
  for (const [id, value] of [
    ["node-initial", values.workload_nodes],
    ["node-min", values.workload_autoscaling?.min],
    ["node-max", values.workload_autoscaling?.max],
  ])
    $(id).value = validNodeCount(value) ? value : "";
  $("node-sizing-error").textContent = "";
  $("node-sizing-form").hidden = false;
  $("node-initial").focus();
});
$("cancel-node-sizing").addEventListener("click", () => {
  $("node-sizing-form").hidden = true;
  $("edit-node-sizing").focus();
});
$("node-sizing-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!dashboardSnapshot) return;
  const snapshot = dashboardSnapshot;
  $("save-node-sizing").disabled = true;
  $("node-sizing-error").textContent = "";
  try {
    await api(
      `/api/clusters/${encodeURIComponent(snapshot.cluster.id)}/node-sizing`,
      "PUT",
      {
        initial_nodes: Number($("node-initial").value),
        min_nodes: Number($("node-min").value),
        max_nodes: Number($("node-max").value),
        revision: snapshot.configurations.aks.revision,
      },
    );
    overviewCache.delete(snapshot.cluster.id);
    productCache.delete(`${snapshot.cluster.id}/aks`);
    if (
      selectedCluster === snapshot.cluster.id &&
      !$("technologies-view").hidden
    )
      await openDashboard();
    notify(
      `Sizing saved to ${snapshot.cluster.name} locally. No AKS or Pulumi changes made.`,
    );
  } catch (error) {
    if (
      selectedCluster === snapshot.cluster.id &&
      !$("technologies-view").hidden &&
      !$("node-sizing-form").hidden
    )
      $("node-sizing-error").textContent = error.message;
    else notify(error.message);
  } finally {
    $("save-node-sizing").disabled = false;
  }
});
$("product-config-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!editingProduct) return;
  const detail = editingProduct;
  const submit = event.submitter;
  submit.disabled = true;
  try {
    const saved = await api(
      `/api/clusters/${detail.cluster.id}/products/${detail.product.id}`,
      "PUT",
      {
        yaml: $("product-yaml").value,
        notes: $("product-config-notes").value,
        revision: detail.configuration.revision,
      },
    );
    productCache.delete(`${detail.cluster.id}/${detail.product.id}`);
    overviewCache.delete(detail.cluster.id);
    if (
      selectedCluster === detail.cluster.id &&
      location.hash === `#product/${encodeURIComponent(detail.product.id)}`
    )
      await openProduct(saved.product.id);
    notify(
      "Configuration saved to this local profile. No cluster changes made.",
    );
  } catch (error) {
    if (
      selectedCluster === detail.cluster.id &&
      location.hash === `#product/${encodeURIComponent(detail.product.id)}` &&
      productTab === "configuration"
    )
      $("product-error").textContent = error.message;
    else notify(error.message);
  } finally {
    submit.disabled = false;
  }
});
document
  .querySelectorAll("[data-close]")
  .forEach((item) =>
    item.addEventListener("click", () => $(item.dataset.close).close()),
  );
for (const id of ["search", "kind-filter", "namespace-filter"])
  $(id).addEventListener("input", renderPolicies);
$("new-policy").addEventListener("click", () =>
  $("policy-scope-filter").value === "library"
    ? openPolicy()
    : profileUI.newPolicy(),
);
$("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const value = {
    yaml: $("policy-yaml").value,
    stage: $("policy-stage").value,
    notes: $("policy-notes").value,
    bump: $("policy-bump").value,
  };
  try {
    if (editingPolicy) {
      value.revision = editingPolicy.revision;
      value.policy_revision = editingPolicy.policy_revision;
      await api(`/api/policies/${editingPolicy.id}`, "PUT", value);
    } else await api("/api/policies", "POST", value);
    $("policy-dialog").close();
    await refresh();
    notify("Saved locally. No cluster changes were made.");
  } catch (error) {
    $("policy-error").textContent = error.message;
  }
});
$("delete-policy").addEventListener("click", async () => {
  if (
    !editingPolicy ||
    !confirm(
      "Delete this local template? Published policy releases, profile bindings and cluster policies remain.",
    )
  )
    return;
  try {
    await api(
      `/api/policies/${editingPolicy.id}?revision=${editingPolicy.revision}`,
      "DELETE",
    );
    $("policy-dialog").close();
    await refresh();
    notify("Removed from the local catalog.");
  } catch (error) {
    $("policy-error").textContent = error.message;
  }
});
$("import-button").addEventListener("click", () => {
  $("import-error").textContent = "";
  $("import-yaml").value = "";
  $("import-dialog").showModal();
});
$("import-file").addEventListener("change", async () => {
  if ($("import-file").files[0])
    $("import-yaml").value = await $("import-file").files[0].text();
});
$("import-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await api("/api/import", "POST", {
      yaml: $("import-yaml").value,
      stage: "draft",
    });
    $("import-dialog").close();
    await refresh();
    notify(`Imported ${result.imported} policies as drafts.`);
  } catch (error) {
    $("import-error").textContent = error.message;
  }
});
$("technology-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api(`/api/technologies/${editingTechnology.id}`, "PUT", {
      stage: $("technology-stage").value,
      notes: $("technology-notes").value,
    });
    $("technology-dialog").close();
    await refresh();
    notify("Review notes saved.");
  } catch (error) {
    $("technology-error").textContent = error.message;
  }
});
$("connection-setup").addEventListener("click", () => {
  closeClusterPicker();
  liveUI.openTools();
});
const liveUI = createLive({
  getProfile: () => {
    const profile = clusters.find((item) => item.id === selectedCluster);
    return profile
      ? {
          ...profile,
          discovered: Boolean(discoveredCluster()),
          connection_blocked: discoveredCluster()?.connection_blocked,
        }
      : null;
  },
  notify,
  onConnection: (value) => {
    architectureUI.connectionChanged(value);
    if (value) connectionPresence.set(value.profile, value);
    else connectionPresence.clear();
    if (!value || !value.fresh) profileUI.clearObservation();
    profileUI.connectionChanged(value);
    renderClusterChoices();
  },
  onMonitoring: (value) => {
    monitoringSnapshot = value;
    if (dashboardSnapshot) renderSettings(dashboardSnapshot.configurations);
    if (location.hash === "#capability/sentinel") openCapability("sentinel");
  },
  onDiscovered: (values, warnings, result) => {
    closeNavigation();
    setDiscovery(result);
    $("cluster-search").value = "";
    renderClusterChoices();
    liveUI.paintOverview();
    $("cluster-picker").hidden = false;
    $("cluster-picker-trigger").setAttribute("aria-expanded", "true");
    if (warnings.length)
      notify(
        "Azure discovery was incomplete. Review operation progress below.",
      );
  },
  onDiscovery: (result) => {
    setDiscovery(result);
    renderClusterChoices();
    liveUI.paintOverview();
  },
  onImported: async (profile, select) => {
    clusters = await api("/api/clusters");
    contextDiscovery = await api("/api/contexts");
    if (select) {
      await liveUI.changeProfile();
      selectedCluster = profile.id;
      localStorage.setItem("straightjacket-cluster", selectedCluster);
    }
    renderClusterChoices();
    await profileUI.refresh();
    await route();
  },
});
const profileUI = createProfiles({
  api,
  getCluster: () => clusters.find((item) => item.id === selectedCluster),
  getTechnologies: () => technologies,
  getLibrary: () => policies,
  live: liveUI,
  notify,
  openLibrary: openPolicy,
  openDomains: () => {
    location.hash = "profiles/domains";
  },
});
const domainUI = createDomains({
  api,
  node,
  button,
  notify,
  onPublished: () => profileUI.refresh(),
});
const libraryUI = createLibrary({
  api,
  node,
  button,
  notify,
  deploy: (entry) => liveUI.deployLibrary(entry),
  invalidate: (id) => liveUI.invalidateLibrary(id),
});
const architectureUI = createArchitecture({
  certificateResources: () => liveUI.certificateResources(),
  getContext: () => `${selectedCluster}/${discoveredCluster()?.key || ""}`,
});
refresh().catch((error) =>
  notify("Unable to load application: " + error.message),
);
refreshContextNames();
