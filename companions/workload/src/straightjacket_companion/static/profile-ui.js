const $ = (id) => document.getElementById(id);
const kinds = {
  cilium: [
    "CiliumNetworkPolicy",
    "CiliumClusterwideNetworkPolicy",
    "NetworkPolicy",
  ],
  tetragon: ["TracingPolicy", "TracingPolicyNamespaced"],
  gvisor: ["RuntimeClass"],
};
const brands = {
  cilium: "Cilium",
  tetragon: "Tetragon",
  gvisor: "gVisor",
  kyverno: "Kyverno",
};
const tetragonScope =
  "Node/host policies, not application syscalls inside gVisor. Namespace filters scope host events; host enforcement can affect whole sandboxes.";
export function profileVersion(version) {
  return `0.0.${version}`;
}
const latestVersion = (version) => `latest (${profileVersion(version)})`;

export function createProfiles({
  api,
  getCluster,
  getTechnologies,
  getLibrary,
  live,
  notify,
  openLibrary,
  openDomains,
}) {
  let profiles = [],
    catalog = [],
    selected = null,
    binding = null,
    observation = null,
    activeObservation = null,
    connectionKey = null,
    activeEpoch = 0,
    checkingActive = false,
    activeError = "",
    inspectionEpoch = 0,
    checkingImplementation = false,
    implementationError = "",
    technology = "",
    epoch = 0,
    comparisonEpoch = 0,
    navigationEpoch = 0,
    openingEpoch = 0,
    editing = null,
    editingSource = null,
    editingRelease = null,
    editingCatalog = false,
    editingEpoch = 0,
    releasePending = false,
    releaseFailed = false,
    policyBusy = false,
    naming = null,
    deleting = null,
    deletingBusy = false,
    loadingProfile = false,
    viewedProfile = null,
    simpleView = true,
    summaryKey = "",
    summaryEpoch = 0,
    summaryListId = 0;
  window.addEventListener("hashchange", () => navigationEpoch++);
  const element = (tag, text, className = "") => {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    item.className = className;
    return item;
  };
  const action = (text, callback, className = "secondary") => {
    const item = element("button", text, className);
    item.type = "button";
    item.addEventListener("click", () =>
      Promise.resolve(callback()).catch(fail),
    );
    return item;
  };
  const fail = (error) => {
    $("policy-profile-error").textContent = error.message;
    notify(error.message);
  };
  function renderActiveProfile() {
    const baseline = profiles.find((profile) => profile.baseline),
      defaultName = baseline?.name || "development";
    if (!selected || !binding) {
      for (const prefix of ["dashboard", "profiles"]) {
        $(prefix + "-profile-name").textContent = defaultName;
        $(prefix + "-profile-label").textContent = "Default profile:";
        $(prefix + "-profile-version").textContent = "Loading...";
        $(prefix + "-profile-version").className = "badge";
      }
      $("dashboard-profile-open").dataset.active = "false";
      $("dashboard-profile-update").hidden = true;
      $("dashboard-profile-origin").hidden = false;
      $("dashboard-profile-state").textContent = "Loading...";
      $("dashboard-profile-state").className = "badge";
      $("dashboard-profile-detail").textContent =
        "Loading the selected cluster's policy profile.";
      $("dashboard-profile-open").title =
        "Loading the selected cluster's policy profile.";
      $("dashboard-profile-draft").hidden = true;
      $("dashboard-profile-error").textContent = "";
      renderProfileCards();
      return;
    }
    const active = !checkingActive && activeObservation?.active;
    const deployment = activeObservation?.deployment,
      deployed = deployment?.deployed;
    const name = active?.name || deployed?.name || defaultName;
    const version = deployed
      ? deployment.state === "current"
        ? latestVersion(deployed.version)
        : profileVersion(deployed.version)
      : active
        ? profiles.some(
            (profile) =>
              profile.id === active.id && profile.revision === active.revision,
          )
          ? latestVersion(active.revision)
          : profileVersion(active.revision)
        : baseline
          ? latestVersion(baseline.revision)
          : "Loading...";
    const recorded = profiles.find((profile) => profile.id === binding.applied);
    const loaded =
      activeObservation?.last_loaded ||
      (!connectionKey && binding.last_loaded) ||
      (!connectionKey && recorded
        ? {
            ...recorded,
            revision: binding.applied_revision,
            loaded_at: binding.loaded_at,
          }
        : null);
    for (const prefix of ["dashboard", "profiles"]) {
      $(prefix + "-profile-name").textContent = name;
      $(prefix + "-profile-version").textContent = version;
      $(prefix + "-profile-version").className =
        "badge" + (active ? " profile-active" : "");
      $(prefix + "-profile-label").textContent = active
        ? "Active profile:"
        : deployed
          ? "Recorded profile:"
          : "Default profile:";
    }
    $("dashboard-profile-open").dataset.active = String(Boolean(active));
    $("dashboard-profile-update").hidden = deployment?.state !== "outdated";
    $("dashboard-profile-origin").hidden = Boolean(active || deployed);
    $("dashboard-profile-state").textContent = checkingActive
      ? "Checking..."
      : deployed
        ? deployment.state === "outdated"
          ? `Update available: ${profileVersion(deployment.latest.version)}`
          : deployment.state === "deleted"
            ? "Profile deleted"
            : deployment.state !== "current"
              ? "Version mismatch"
              : activeObservation.state === "different"
                ? "Configuration drift"
                : active
                  ? "Active"
                  : "Configuration unknown"
        : active
          ? "Configuration match (unrecorded)"
          : connectionKey
            ? activeObservation?.state === "different"
              ? "No matching profile"
              : "Unknown"
            : "Not connected";
    $("dashboard-profile-state").className =
      "badge" +
      (deployment?.state === "outdated"
        ? " draft"
        : active
          ? " profile-active"
          : "");
    $("dashboard-profile-detail").textContent = deployed
      ? `Recorded deployment: ${deployed.name} ${profileVersion(deployed.version)}. ${
          deployment.latest
            ? `Local latest: ${profileVersion(deployment.latest.version)}. `
            : ""
        }Configuration ${activeObservation.state === "matched" ? "matches the recorded bundle" : activeObservation.state === "different" ? "differs from the recorded bundle" : "could not be checked"}. Version metadata does not prove runtime enforcement.`
      : active
        ? `${active.deleted ? "The saved profile was deleted; its loaded policies remain on the cluster. " : ""}Configuration checked ${new Date(activeObservation.checked_at).toLocaleString()}. Runtime enforcement is not verified.`
        : loaded
          ? `Last loaded: ${loaded.name} · ${profileVersion(loaded.revision)} · ${new Date(loaded.loaded_at).toLocaleString()}.${loaded.deleted ? " Saved profile deleted; cluster policies unchanged." : ""} ${connectionKey ? "Current configuration is not verified." : "Connect from the navbar to verify."}`
          : connectionKey
            ? checkingActive
              ? "Comparing cluster policies with known profiles."
              : "No active profile could be verified from cluster configuration."
            : "Connect from the navbar to identify the cluster's policy profile.";
    if (!active && !deployed)
      $("dashboard-profile-detail").textContent =
        `Using ${defaultName} as the app default. ` +
        $("dashboard-profile-detail").textContent;
    $("dashboard-profile-draft").hidden =
      (deployed?.id || active?.id) === selected.id &&
      (deployed?.version || active?.revision) === selected.revision;
    $("dashboard-profile-draft").textContent =
      `Editing: ${selected.name} · ${latestVersion(selected.revision)}` +
      (active || deployed ? " · not applied to this cluster" : "");
    $("dashboard-profile-error").textContent = activeError;
    $("dashboard-profile-open").title = [
      $("dashboard-profile-state").textContent,
      $("dashboard-profile-detail").textContent,
      $("dashboard-profile-draft").hidden
        ? ""
        : $("dashboard-profile-draft").textContent,
      activeError,
    ]
      .filter(Boolean)
      .join("\n");
    renderSelectionState();
    renderProfileCards();
  }
  async function refreshActive() {
    if (!connectionKey) return;
    const version = ++activeEpoch,
      key = connectionKey,
      cluster = getCluster().id;
    checkingActive = true;
    activeError = "";
    renderActiveProfile();
    try {
      const result = await live.activeProfile();
      if (
        version !== activeEpoch ||
        key !== connectionKey ||
        cluster !== getCluster().id
      )
        return;
      activeObservation = result;
      activeError = Object.entries(result.errors)
        .map(([kind, message]) => `${kind}: ${message}`)
        .join("\n");
    } catch (error) {
      if (version === activeEpoch && key === connectionKey) {
        activeObservation = null;
        activeError = error.message;
      }
    } finally {
      if (version === activeEpoch) {
        checkingActive = false;
        renderActiveProfile();
      }
    }
  }
  function tech(kind) {
    return (
      Object.entries(kinds).find(([, values]) => values.includes(kind))?.[0] ||
      "kyverno"
    );
  }
  function nameProfile() {
    if ($("profile-name-dialog").open)
      throw new Error("Finish naming the current profile.");
    $("profile-friendly-name").value = "";
    $("profile-name-error").textContent = "";
    $("profile-name-dialog").showModal();
    $("profile-friendly-name").focus();
    return new Promise((resolve) => {
      naming = resolve;
    });
  }
  async function save(
    policies,
    forceCopy = false,
    source = selected,
    settings = {},
  ) {
    const cluster = getCluster().id,
      version = epoch;
    const clone = forceCopy;
    const name = clone ? await nameProfile() : source.name;
    if (!name || version !== epoch || cluster !== getCluster().id) return false;
    const result = await api(
      clone ? "/api/policy-profiles" : `/api/policy-profiles/${source.id}`,
      clone ? "POST" : "PUT",
      {
        name,
        source: source.id,
        revision: source.revision,
        policies,
        policy_revisions: Object.fromEntries(
          source.entries.map((entry) => [
            entry.policy_id,
            entry.policy_revision,
          ]),
        ),
        ...settings,
      },
    );
    await api(`/api/clusters/${cluster}/policy-profile`, "PUT", {
      profile: result.id,
    });
    await refresh();
    notify(
      `Published ${result.name} ${profileVersion(result.version)}. Review & apply to change the selected cluster.`,
    );
    return true;
  }
  function confirmDelete(profile) {
    deleting = profile;
    $("profile-delete-name").textContent = profile.name;
    $("profile-delete-error").textContent = "";
    $("profile-delete-dialog").showModal();
  }
  function clearComparison() {
    comparisonEpoch++;
    $("profile-compare-summary").textContent =
      "Choose two saved profiles to compare.";
    $("profile-compare-error").textContent = "";
    $("profile-compare-results").replaceChildren();
    $("profile-compare").disabled = profiles.length === 0;
  }
  function comparisonChoices() {
    const baseline = profiles.find((profile) => profile.baseline);
    for (const side of ["before", "after"]) {
      const select = $("profile-compare-" + side),
        previous = select.value,
        fallback =
          side === "before"
            ? baseline
            : selected.baseline
              ? profiles.find((profile) => !profile.baseline) || baseline
              : selected;
      select.replaceChildren(
        ...profiles.map(
          (profile) =>
            new Option(
              `${profile.name} · ${profileVersion(profile.revision)}`,
              profile.id,
            ),
        ),
      );
      select.value = profiles.some((profile) => profile.id === previous)
        ? previous
        : fallback.id;
    }
    clearComparison();
  }
  function renderDifference(change, open) {
    const details = element(
        "details",
        undefined,
        "overflow-hidden rounded-lg border border-slate-200",
      ),
      summary = element(
        "summary",
        undefined,
        "flex flex-wrap items-center gap-3 bg-slate-50 px-4 py-3",
      ),
      heading = element("div", undefined, "min-w-0 flex-1"),
      pre = element("pre", undefined, "profile-diff"),
      code = element("code"),
      groups = [];
    details.open = open;
    summary.append(
      element(
        "span",
        change.change,
        "badge " +
          (change.change === "added"
            ? "baseline"
            : change.change === "removed"
              ? "blocked"
              : "draft"),
      ),
    );
    heading.append(
      element("strong", change.name, "break-words text-slate-900"),
      element(
        "small",
        `${change.kind} · ${change.namespace || "Cluster-wide"}`,
        "block text-xs text-slate-500",
      ),
    );
    summary.append(
      heading,
      element("span", "YAML diff", "text-xs font-medium text-indigo-600"),
    );
    pre.tabIndex = 0;
    pre.setAttribute("aria-label", `YAML diff for ${change.name}`);
    for (const line of change.diff.split("\n")) {
      const className =
        line.startsWith("---") || line.startsWith("+++")
          ? "text-slate-400"
          : line.startsWith("+")
            ? "profile-diff-added"
            : line.startsWith("-")
              ? "profile-diff-removed"
              : line.startsWith("@@")
                ? "text-indigo-300"
                : "";
      if (groups.at(-1)?.className !== className)
        groups.push({ className, lines: [] });
      groups.at(-1).lines.push(line);
    }
    code.append(
      ...groups.map((group) =>
        element("span", group.lines.join("\n"), group.className),
      ),
    );
    pre.append(code);
    details.append(summary, pre);
    return details;
  }
  async function compareProfiles(event) {
    event.preventDefault();
    clearComparison();
    const version = comparisonEpoch,
      query = new URLSearchParams({
        before: $("profile-compare-before").value,
        after: $("profile-compare-after").value,
      });
    $("profile-compare").disabled = true;
    $("profile-compare-summary").textContent = "Comparing profiles...";
    try {
      const result = await api("/api/policy-profiles/compare?" + query);
      if (version !== comparisonEpoch) return;
      const counts = result.summary;
      $("profile-compare-summary").textContent =
        `${result.before.name} (${profileVersion(result.before.revision)}) → ${result.after.name} (${profileVersion(result.after.revision)}): ` +
        (result.changes.length
          ? `${counts.added} added · ${counts.removed} removed · ${counts.changed} changed · ${counts.unchanged} unchanged`
          : `No differences. ${counts.unchanged} unchanged policies.`);
      $("profile-compare-results").replaceChildren(
        ...result.changes.map((change) =>
          renderDifference(change, result.changes.length <= 3),
        ),
      );
    } catch (error) {
      if (version !== comparisonEpoch) return;
      $("profile-compare-summary").textContent = "Comparison failed.";
      $("profile-compare-error").textContent = error.message;
      notify(error.message);
    } finally {
      if (version === comparisonEpoch) $("profile-compare").disabled = false;
    }
  }
  function renderSelectionState() {
    const loaded =
      binding.applied === selected.id &&
      binding.applied_revision === selected.revision;
    const active = !checkingActive && activeObservation?.active;
    const current =
      active?.id === selected.id && active.revision === selected.revision;
    if (simpleView) {
      $("policy-profile-state").textContent =
        `${selected.name} · ${profileVersion(selected.revision)} · ` +
        (current
          ? "Matches cluster configuration"
          : loaded
            ? "Last applied version"
            : "Saved profile") +
        (selected.dns_draft ? " · DNS changes not compiled" : "");
      return;
    }
    $("policy-profile-state").textContent =
      `Editing ${selected.name} · ${latestVersion(selected.revision)} · ` +
      (selected.baseline
        ? "development:latest. Saving publishes a new immutable version."
        : "Custom policy bundle.") +
      (current
        ? " Active on the selected cluster."
        : loaded
          ? " Last applied version; refresh to verify current implementation."
          : " Not applied at this version.") +
      (selected.dns_draft
        ? " DNS settings are saved drafts, not compiled policies; loading is unavailable."
        : "") +
      (observation
        ? ` Checked ${new Date(observation.checked_at).toLocaleTimeString()}. Configuration match only; runtime enforcement is not verified.`
        : "");
  }
  function renderProfileCards() {
    const active = !checkingActive && activeObservation?.active;
    const deployed = activeObservation?.deployment?.deployed;
    for (const baseline of [true, false]) {
      const entries = profiles.filter(
        (profile) => profile.baseline === baseline,
      );
      $(
        baseline ? "baseline-policy-profiles" : "custom-policy-profiles",
      ).replaceChildren(
        ...entries.map((profile) => {
          const isActive = active?.id === profile.id;
          const card = element(
            "article",
            undefined,
            "card" + (isActive ? " profile-active" : ""),
          );
          card.dataset.profileId = profile.id;
          const badges = element(
            "div",
            undefined,
            "flex flex-wrap items-center gap-2",
          );
          badges.append(
            element("span", profile.baseline ? "Baseline" : "Custom", "badge"),
          );
          if (isActive)
            badges.append(
              element(
                "span",
                `Active · ${profileVersion(active.revision)}`,
                "badge profile-active",
              ),
            );
          else if (deployed?.id === profile.id)
            badges.append(
              element(
                "span",
                `Recorded · ${profileVersion(deployed.version)}`,
                "badge",
              ),
            );
          if (profile.id === selected?.id)
            badges.append(element("span", "Editing", "badge baseline"));
          if (isActive && active.revision < profile.revision)
            badges.append(element("span", "Update available", "badge draft"));
          card.append(
            badges,
            element("h2", profile.name),
            element(
              "p",
              `${profile.entries.length} policies · ${latestVersion(profile.revision)}`,
            ),
          );
          const actions = element("div", undefined, "card-actions");
          const apply = action("Review & apply", () => applyProfile(profile));
          apply.disabled = loadingProfile;
          actions.append(
            action("View profile", () => openProfile(profile.id)),
            apply,
            action("Save as", () => save([...profile.policies], true, profile)),
          );
          if (!profile.baseline) {
            const download = action("Export", () => exportProfile(profile));
            download.setAttribute(
              "aria-label",
              `Export profile ${profile.name}`,
            );
            actions.append(download);
            const remove = action(
              "Delete",
              () => confirmDelete(profile),
              "danger",
            );
            remove.setAttribute("aria-label", `Delete profile ${profile.name}`);
            actions.append(remove);
          }
          card.append(actions);
          return card;
        }),
      );
    }
    $("custom-profiles-empty").hidden = profiles.some(
      (profile) => !profile.baseline,
    );
  }
  function renderMonitoring() {
    const has = (kind, name) =>
      selected.entries.some(
        (entry) => entry.kind === kind && entry.name === name,
      );
    const cilium = has(
      "CiliumClusterwideNetworkPolicy",
      "non-system-dns-https-allowlist",
    );
    const gvisor = has("RuntimeClass", "gvisor");
    const host = has("TracingPolicy", "sj-profile-node-observation");
    const rows = [
      [
        "Network flows",
        "#capability/hubble",
        cilium
          ? "Cilium workload policies included"
          : "Cilium baseline not in profile",
        "Hubble / independent network controller; allowed and denied flows",
      ],
      [
        "DNS observations",
        "#capability/dns-events",
        cilium && selected.dns.enabled
          ? "DNS rules included"
          : "DNS policy not enabled in profile",
        "Independent DNS controller",
      ],
      [
        "Inspected HTTP",
        "#capability/tls-traffic",
        cilium
          ? "Inspected HTTPS rules included"
          : "Inspection policy not in profile",
        "Independent HTTP collector; not arbitrary TLS decryption",
      ],
      [
        "Raw packets",
        "#capability/pcapng",
        "No extra allow policy required",
        "Independent packet controller; flows are not packets",
      ],
      [
        "Guest syscalls",
        "#gvisor-telemetry",
        gvisor
          ? "gVisor RuntimeClass included"
          : "gVisor RuntimeClass not in profile",
        "Installed native SecCheck policy; a subscriber starts capture",
      ],
      [
        "Sentry diagnostics",
        "#capability/gvisor-diagnostics",
        "Runtime diagnostic routing is separate",
        "Native gVisor diagnostics, not application logs",
      ],
      [
        "Node/host events",
        "#capability/tetragon-events",
        host
          ? "File-open + TCP observation policy included"
          : "No additional node observation policy",
        "Tetragon exporter also supplies process exec/exit events",
      ],
      [
        "Application logs",
        "#capability/workload-logs",
        "No additional policy required",
        "Container stdout/stderr via Kubernetes",
      ],
    ];
    $("profile-monitoring-list").replaceChildren(
      ...rows.map(([name, href, coverage, collection]) => {
        const row = element("tr"),
          source = element("td"),
          link = element("a", name);
        link.href = href;
        source.append(link);
        row.append(source, element("td", coverage), element("td", collection));
        return row;
      }),
    );
  }
  function setProfileView(simple) {
    simpleView = simple;
    $("profile-simple").hidden = !simple;
    $("profile-advanced").hidden = simple;
    $("profile-view-simple").setAttribute("aria-pressed", String(simple));
    $("profile-view-advanced").setAttribute("aria-pressed", String(!simple));
    if (selected && binding) renderSelectionState();
    void loadSummary();
  }
  function summaryCard(id, title, lead, note) {
    const card = element("section", undefined, "profile-summary-card");
    card.dataset.summary = id;
    const heading = element("h3", title);
    heading.id = "profile-summary-" + id;
    card.setAttribute("aria-labelledby", heading.id);
    card.append(heading, element("p", lead, "text-sm font-semibold"));
    if (note) card.append(element("p", note, "section-note"));
    return card;
  }
  function summaryList(card, values, limit = 4, compact = false) {
    const container = element("div", undefined, "profile-summary-list");
    const items = (entries) =>
      entries.map((value) => {
        const row = element("li");
        if (typeof value === "string") row.textContent = value;
        else if (value instanceof Node) row.append(value);
        else row.append(element("span", value[0]), element("small", value[1]));
        return row;
      });
    const list = element(
      "ul",
      undefined,
      compact ? "profile-summary-tokens" : "",
    );
    list.append(...items(values.slice(0, limit)));
    container.append(list);
    if (values.length > limit) {
      const collapsedLabel = `Show ${values.length - limit} more`,
        toggle = element("button", collapsedLabel, "profile-summary-toggle"),
        remaining = element(
          "ul",
          undefined,
          compact ? "profile-summary-tokens mt-3" : "mt-3",
        );
      remaining.id = `profile-summary-extra-${++summaryListId}`;
      remaining.hidden = true;
      toggle.type = "button";
      toggle.setAttribute("aria-controls", remaining.id);
      toggle.setAttribute("aria-expanded", "false");
      toggle.addEventListener("click", () => {
        remaining.hidden = !remaining.hidden;
        toggle.textContent = remaining.hidden ? collapsedLabel : "Show less";
        toggle.setAttribute("aria-expanded", String(!remaining.hidden));
        if (remaining.hidden) toggle.scrollIntoView({ block: "nearest" });
      });
      remaining.append(...items(values.slice(limit)));
      container.append(remaining, toggle);
    }
    card.append(container);
  }
  function describeRule(row) {
    const transport = row.ports
      .map((value) => {
        const [port, protocol] = value.split(" / ");
        return protocol ? `${protocol} ${port}` : port;
      })
      .join(", ");
    const peers = row.peers.join(", "),
      outgoing = row.direction === "Egress",
      web = row.checks.includes("HTTP rules apply"),
      service =
        web && row.ports.length === 1
          ? { "443 / TCP": "HTTPS", "80 / TCP": "HTTP" }[row.ports[0]]
          : null;
    const description =
      row.action === "Deny"
        ? `Block ${outgoing ? "outbound to" : "inbound from"} ${peers} on ${transport}`
        : row.dns_queries.length
          ? `DNS lookups via ${peers} on ${transport}`
          : `${service || (outgoing ? "Connect" : "Accept connections")} ${outgoing ? "to" : "from"} ${peers} on ${transport}`;
    const checks = row.checks.map((check) =>
      check === "TLS inspection + upstream TLS"
        ? "HTTPS inspection required"
        : check === "HTTP rules apply"
          ? "HTTP requests restricted"
          : check,
    );
    const outcome = {
      denied: "Covered by a deny rule.",
      "partially-denied": "Partly blocked by a deny rule.",
      unresolved: "Result needs further evaluation.",
      "not-analyzed": "Not evaluated by the processor.",
    }[row.outcome];
    return [
      description,
      `${outcome ? outcome + " " : ""}Applies to: ${row.scope}${checks.length ? " · " + checks.join("; ") : ""}`,
    ];
  }
  function renderAnalysis(report) {
    const titles = {
      supported: "Supported checks passed",
      conflicting: "Overlapping or conflicting rules",
      indeterminate: "Cannot determine",
      invalid: "Rejected by profile validation",
    };
    const card = summaryCard(
      "analysis",
      "Profile validation",
      titles[report.state],
      "Offline checks of this saved profile. Native server-side validation and live enforcement checks are still required.",
    );
    card.dataset.analysisState = report.state;
    if (report.findings.length) {
      summaryList(
        card,
        report.findings.map((finding) => {
          const detail = element("div");
          detail.append(element("p", finding.message));
          for (const reference of finding.rules) {
            const [key, path] = reference.split("#"),
              entry = selected.entries.find((item) => item.key === key);
            if (!entry) {
              detail.append(element("small", reference));
              continue;
            }
            const source = action(
              `Review ${entry.name}`,
              () => {
                setProfileView(false);
                edit(entry);
              },
              "profile-summary-toggle",
            );
            source.title = reference;
            detail.append(source);
            if (path) detail.append(element("small", path));
          }
          return detail;
        }),
        3,
      );
    } else
      card.append(
        element(
          "p",
          "No conflicts found within the supported checks. This is not a guarantee of effective cluster access.",
          "section-note",
        ),
      );
    const limits = element("details");
    limits.append(element("summary", "What was checked?"));
    summaryList(limits, report.limitations);
    card.append(limits);
    $("profile-analysis").replaceChildren(card);
  }
  function renderSummary(summary) {
    const report = summary.analysis;
    if (
      !report ||
      report.version !== 1 ||
      report.profile_id !== summary.id ||
      report.profile_revision !== summary.revision ||
      !["supported", "conflicting", "indeterminate", "invalid"].includes(
        report.state,
      )
    )
      throw new Error(
        "Profile processor report is unavailable. Refresh the summary.",
      );
    renderAnalysis(report);
    const allowed = summary.traffic.filter((row) => row.action === "Allow"),
      denied = summary.traffic.filter((row) => row.action === "Deny"),
      addresses = allowed.filter(
        (row) =>
          row.ips.length ||
          row.peers.some((peer) =>
            ["All peers", "External destinations"].includes(peer),
          ),
      );
    const onlyWebAndDns =
        report.state === "supported" &&
        report.restricted_web.confirmed &&
        !summary.warnings.length,
      webDomains = report.restricted_web.domains;
    const overview = summaryCard(
      "overview",
      "Network access",
      onlyWebAndDns
        ? "Not all outbound traffic is allowed."
        : "Check the scoped connection rules below.",
      "For workloads covered by this profile.",
    );
    if (onlyWebAndDns) {
      overview.append(
        element(
          "p",
          webDomains.includes("*")
            ? "Web traffic: any domain matching the HTTP rules."
            : webDomains.length === 1
              ? `Web traffic: only ${webDomains[0]}.`
              : `Web traffic: only these domains: ${webDomains.join(", ")}.`,
          "text-sm font-semibold",
        ),
      );
      overview.append(
        element("p", report.restricted_web.services.join(" · "), "text-sm"),
      );
      overview.append(
        element(
          "p",
          "The DNS list below also allows name lookups. It does not allow web access to those other domains.",
          "section-note",
        ),
      );
    } else {
      overview.append(
        element(
          "p",
          report.state !== "supported" || summary.warnings.length
            ? "Resolve the validation findings before drawing conclusions about access."
            : "This profile includes other connection rules. Do not treat its web-domain list as a limit on all traffic.",
          "section-note",
        ),
      );
    }
    const domains = summaryCard(
      "domains",
      "DNS lookups",
      summary.dns.includes("*")
        ? "Any name may be looked up by the selected workloads"
        : `${summary.dns.length} names or patterns may be looked up`,
      "A lookup finds a domain's IP address. It does not grant access to that website or service.",
    );
    summaryList(
      domains,
      summary.dns.map((name) =>
        name === "*"
          ? "Any DNS name"
          : name.startsWith("**.")
            ? `*.${name.slice(3)} (all subdomains)`
            : name,
      ),
    );
    const dnsScopes = element("details");
    dnsScopes.append(element("summary", "Which workloads can look these up?"));
    summaryList(
      dnsScopes,
      allowed
        .filter((row) => row.dns_queries.length)
        .map((row) => [
          row.dns_queries.join(", "),
          `${row.scope} · ${row.ports.join(", ")} · ${row.peers.join(", ")}`,
        ]),
    );
    if (summary.dns.length) domains.append(dnsScopes);
    const portCard = summaryCard(
      "ports",
      report.state === "supported"
        ? "Allowed connections"
        : "Declared allow rules",
      "Services and ports workloads may use",
      "Each entry applies only to its listed workloads. A matching block still wins.",
    );
    summaryList(portCard, allowed.map(describeRule));
    if (!allowed.length)
      portCard.append(
        element(
          "p",
          "No connections can be summarized here. Check Advanced.",
          "section-note",
        ),
      );
    const ips = summaryCard(
      "ips",
      "Direct IP access",
      addresses.length
        ? "Address-based connections are allowed below"
        : summary.warnings.length
          ? "Some address rules need Advanced review"
          : "No separate IP-address allowlist",
      "Other connection rules select domains or Pods instead of fixed IP addresses.",
    );
    summaryList(ips, addresses.map(describeRule));
    const sandbox = summaryCard(
      "sandbox",
      "Workload isolation",
      "Safeguards included in this profile",
    );
    summaryList(
      sandbox,
      summary.safeguards.map((item) => `${item.name}: ${item.state}`),
    );
    const syscall = summaryCard(
      "syscalls",
      "Syscall monitoring",
      `Can observe ${summary.syscalls.names.length} system calls`,
      "Configured separately from this profile. These are the repository defaults, not a live check.",
    );
    syscall.append(
      element(
        "p",
        `Records ${summary.syscalls.stages.map((stage) => (stage === "enter" ? "entry" : "exit")).join(" and ")} for the whole Pod while subscribed. Numeric arguments and results, not buffer contents. Applying this profile does not start capture.`,
        "section-note",
      ),
    );
    summaryList(syscall, summary.syscalls.names, 8, true);
    const fields = element("details");
    fields.append(
      element("summary", "Captured context"),
      element(
        "p",
        summary.syscalls.context_fields.join(", "),
        "section-note mt-3",
      ),
    );
    syscall.append(fields);
    const viewer = element(
      "a",
      "Check the installed capture settings",
      "text-xs font-semibold",
    );
    viewer.href = "#gvisor-telemetry";
    syscall.append(viewer);
    const host = summaryCard(
      "host",
      "Host monitoring",
      summary.host_monitoring.length
        ? "What Tetragon observes on the nodes"
        : "No additional host policies",
      "These are host events, not application syscalls inside gVisor.",
    );
    summaryList(
      host,
      summary.host_monitoring.map((item) => [
        item.development_observation
          ? "File opens + TCP connections · observe only"
          : item.hooks.join(", ") || "Custom host policy",
        `${item.scope} · ${item.name}${item.actions.length ? " · " + item.actions.join(", ") : ""}`,
      ]),
    );
    const blocks = summaryCard(
      "blocks",
      "Blocked connections",
      denied.length
        ? "These blocks override matching allow rules"
        : "No extra block rules",
      "A port missing from this list is not automatically allowed.",
    );
    summaryList(blocks, denied.map(describeRule));
    const cards = [
      overview,
      portCard,
      domains,
      blocks,
      ips,
      sandbox,
      host,
      syscall,
    ];
    if (summary.warnings.length) {
      const review = summaryCard(
        "review",
        "Needs Advanced review",
        "Some rules could not be rolled up.",
        "Those rules are omitted here, not treated as blocked or unrestricted.",
      );
      summaryList(review, summary.warnings);
      review.append(action("Open Advanced", () => setProfileView(false)));
      cards.unshift(review);
    }
    $("profile-summary-cards").replaceChildren(...cards);
    $("profile-summary-state").textContent = "";
  }
  async function loadSummary() {
    if (!selected || $("profiles-view").hidden || $("profile-details").hidden)
      return;
    const profile = selected,
      key = `${profile.id}:${profile.revision}`;
    if (key === summaryKey) return;
    summaryKey = key;
    const version = ++summaryEpoch;
    $("profile-summary-cards").replaceChildren();
    $("profile-analysis").replaceChildren();
    $("profile-summary-error").textContent = "";
    $("profile-summary-retry").hidden = true;
    $("profile-summary-state").textContent = "Checking profile...";
    try {
      const summary = await api(
        `/api/policy-profiles/${encodeURIComponent(profile.id)}/summary?revision=${profile.revision}`,
      );
      if (
        version !== summaryEpoch ||
        selected?.id !== profile.id ||
        selected?.revision !== profile.revision
      )
        return;
      if (summary.id !== profile.id || summary.revision !== profile.revision)
        throw new Error("Profile changed. Refresh its summary.");
      renderSummary(summary);
    } catch (error) {
      if (
        version !== summaryEpoch ||
        selected?.id !== profile.id ||
        selected?.revision !== profile.revision
      )
        return;
      $("profile-summary-state").textContent = "";
      $("profile-summary-error").textContent = error.message;
      $("profile-summary-retry").hidden = false;
    }
  }
  $("profile-view-simple").addEventListener("click", () =>
    setProfileView(true),
  );
  $("profile-view-advanced").addEventListener("click", () =>
    setProfileView(false),
  );
  $("profile-summary-retry").addEventListener("click", () => {
    summaryKey = "";
    void loadSummary();
  });
  $("profile-close").addEventListener("click", () => {
    viewedProfile = null;
    summaryEpoch++;
    summaryKey = "";
    $("profile-details").hidden = true;
    const card = [
      ...document.querySelectorAll("article[data-profile-id]"),
    ].find((item) => item.dataset.profileId === selected?.id);
    card?.querySelector("button")?.focus();
  });
  function render() {
    if (!selected) return;
    $("profile-details").hidden = viewedProfile !== selected.id;
    setProfileView(simpleView);
    renderMonitoring();
    $("policy-profile-select").replaceChildren(
      ...profiles.map(
        (profile) =>
          new Option(
            `${profile.name} · ${latestVersion(profile.revision)}` +
              (profile.baseline ? " · Baseline" : " · Custom"),
            profile.id,
          ),
      ),
    );
    $("policy-profile-select").value = selected.id;
    $("profile-load").disabled = loadingProfile || selected.dns_draft;
    $("profile-inspect").disabled = checkingImplementation;
    $("policy-check-state").hidden =
      Boolean(observation) && !checkingImplementation && !implementationError;
    $("policy-check-state").textContent = checkingImplementation
      ? "Checking cluster policies..."
      : implementationError
        ? "Policy check unavailable."
        : "Connect a cluster to check its policies.";
    $("policy-check-error").textContent = implementationError;
    renderActiveProfile();
    $("policy-technologies").replaceChildren(
      ...["", "cilium", "tetragon", "gvisor", "kyverno"].map((id) => {
        const product = getTechnologies().find((item) => item.id === id);
        const entries = selected.entries.filter(
          (item) => !id || item.technology === id,
        );
        const item = action(
          "",
          () => {
            technology = id;
            render();
          },
          "policy-technology",
        );
        item.setAttribute("aria-pressed", String(technology === id));
        item.setAttribute("aria-label", brands[id] || "All technologies");
        if (product) {
          const image = element("img");
          image.src = product.logo;
          image.alt = "";
          image.width = 28;
          image.height = 28;
          item.append(image);
        }
        item.append(
          element("strong", brands[id] || "All policies"),
          element(
            "small",
            `${entries.length} ${id === "tetragon" ? "node/host policies" : "policies"}`,
          ),
        );
        return item;
      }),
    );
    const domains = action("", openDomains, "policy-technology");
    domains.setAttribute("aria-label", "Domain lists");
    domains.append(
      element("span", "DNS", "inline-flex h-7 items-center text-slate-400"),
      element("strong", "Domain lists"),
      element(
        "small",
        `${selected.dns.baselines.length} baseline lists · ${selected.dns.additional_domains.length} custom additions`,
      ),
    );
    $("policy-technologies").append(domains);
    $("policy-technology-details").replaceChildren();
    if (technology) {
      const link = element(
        "a",
        `${brands[technology]} settings & copy-only commands`,
        "button secondary",
      );
      link.href = "#product/" + technology;
      $("policy-technology-details").append(link);
      if (technology === "cilium") {
        const flows = element("a", "View network flows", "button secondary");
        flows.href = "#insight/flows";
        $("policy-technology-details").append(
          flows,
          element(
            "p",
            "Native Cilium policies enforce these rules. Hubble exposes allowed and policy-denied attempts; collection is bounded, not durable auditing.",
            "section-note",
          ),
        );
      } else if (technology === "tetragon") {
        const events = element(
          "a",
          "View node/host events",
          "button secondary",
        );
        events.href = "#insight/tetragon";
        const note = element("p", tetragonScope + " ", "section-note");
        const guest = element("a", "View gVisor guest syscalls");
        guest.href = "#insight/gvisor";
        note.append(guest);
        $("policy-technology-details").append(events, note);
      }
    }
    const library = $("policy-scope-filter").value === "library";
    const search = $("search").value.toLowerCase(),
      kind = $("kind-filter").value,
      namespace = $("namespace-filter").value;
    const entries = (
      library
        ? catalog.map((release) => {
            const template = getLibrary().find(
              (item) =>
                item.name === release.name &&
                item.kind === release.kind &&
                item.namespace === release.namespace,
            );
            return {
              ...release,
              technology: tech(release.kind),
              policy_id: release.id,
              policy_version: release.version,
              policy_latest: release.latest,
              policy_revision: release.revision,
              policy_versions: release.versions,
              notes: template?.notes || "",
              stage: template?.stage || "Published",
              policy_error: template?.policy_error || "",
              template,
            };
          })
        : selected.entries
    ).filter(
      (entry) =>
        (!technology || entry.technology === technology) &&
        (!kind || entry.kind === kind) &&
        (!namespace || entry.namespace === namespace) &&
        `${entry.name} ${entry.notes || ""} ${entry.yaml}`
          .toLowerCase()
          .includes(search),
    );
    $("policy-list").replaceChildren(
      ...entries.map((entry) => {
        const row = element("tr"),
          name = element("td"),
          scope = element("td"),
          status = element("td"),
          product = getTechnologies().find(
            (item) => item.id === entry.technology,
          ),
          mark = element("td"),
          actions = element("td");
        name.append(element("strong", entry.name, "policy-name"));
        if (library) name.append(element("small", entry.stage, "subtle"));
        row.dataset.policyId = entry.policy_id;
        if (entry.platform)
          name.append(element("small", "Platform safeguard", "subtle"));
        scope.append(
          element("div", entry.kind),
          element(
            "small",
            entry.technology === "tetragon"
              ? `Node/host · ${entry.namespace ? "Namespace: " + entry.namespace : "Cluster-wide"}`
              : entry.namespace || "Cluster-wide",
            "subtle",
          ),
        );
        const observed = observation?.policies.find(
          (item) => item.key === entry.key,
        );
        if (!library && observed) {
          row.className =
            observed.state === "implemented"
              ? "policy-row-match"
              : ["missing", "different", "invalid"].includes(observed.state)
                ? "policy-row-drift"
                : "";
          row.title =
            observed.state === "implemented"
              ? "Matches the selected profile"
              : ["missing", "different", "invalid"].includes(observed.state)
                ? "Needs reconciliation with the selected profile"
                : "Policy check unavailable";
        }
        status.append(
          element(
            "span",
            library
              ? "Shared template"
              : checkingImplementation
                ? "Checking"
                : observed?.state === "implemented"
                  ? "Matches selected profile"
                  : ["missing", "different", "invalid"].includes(
                        observed?.state,
                      )
                    ? "Needs reconciliation with the selected profile"
                    : observed
                      ? "Policy check unavailable"
                      : "Not connected",
            "sr-only",
          ),
        );
        const version = library ? entry.policy_version : entry.version;
        status.append(
          element(
            "strong",
            version + (version === entry.policy_latest ? " (latest)" : ""),
            "policy-version whitespace-nowrap",
          ),
        );
        if (version !== entry.policy_latest)
          status.append(
            element("small", `Latest: ${entry.policy_latest}`, "subtle"),
          );
        if (entry.policy_error)
          status.append(element("small", entry.policy_error, "error"));
        if (product) {
          const logo = element("img");
          logo.src = product.logo;
          logo.alt = product.name;
          logo.width = 28;
          logo.height = 28;
          logo.className = "policy-mark";
          mark.append(logo);
        }
        if (library) {
          const included = selected.entries.some(
            (item) =>
              item.name === entry.name &&
              item.kind === entry.kind &&
              item.namespace === entry.namespace,
          );
          const add = action(included ? "In profile" : "Add to profile", () =>
            save([...selected.policies, entry.yaml]),
          );
          add.disabled = included;
          actions.append(
            action("Review / edit", () => edit(entry, true)),
            add,
          );
          if (entry.template)
            actions.append(
              action("Review notes", () => openLibrary(entry.template)),
            );
        } else actions.append(action("Review / edit", () => edit(entry)));
        row.append(name, scope, status, mark, actions);
        return row;
      }),
    );
    $("empty").hidden = entries.length !== 0;
  }
  async function refresh() {
    const version = ++epoch,
      cluster = getCluster().id;
    clearObservation();
    summaryEpoch++;
    summaryKey = "";
    $("profile-summary-cards").replaceChildren();
    $("profile-analysis").replaceChildren();
    checkingImplementation = Boolean(connectionKey);
    if (binding?.cluster_id !== cluster) {
      binding = null;
      selected = null;
      viewedProfile = null;
      $("profile-details").hidden = true;
      activeObservation = null;
      activeEpoch++;
      checkingActive = false;
      renderActiveProfile();
    } else render();
    const [values, selection, releases] = await Promise.all([
      api("/api/policy-profiles"),
      api(`/api/clusters/${encodeURIComponent(cluster)}/policy-profile`),
      api("/api/policy-catalog"),
    ]);
    if (version !== epoch || cluster !== getCluster().id) return;
    profiles = values;
    catalog = releases;
    binding = selection;
    selected = profiles.find((item) => item.id === binding.selected);
    if (!selected) throw new Error("Selected policy profile is unavailable.");
    comparisonChoices();
    render();
    if (connectionKey) await Promise.all([refreshActive(), observe()]);
  }
  async function select(identifier) {
    await api(
      `/api/clusters/${encodeURIComponent(getCluster().id)}/policy-profile`,
      "PUT",
      { profile: identifier },
    );
    await refresh();
  }
  async function openProfile(identifier) {
    const origin = location.hash,
      navigation = navigationEpoch,
      cluster = getCluster().id,
      opening = ++openingEpoch;
    $("profile-details").inert = true;
    $("profile-details").setAttribute("aria-busy", "true");
    $("policy-profile-state").textContent = "Loading profile...";
    try {
      await select(identifier);
      if (
        location.hash !== origin ||
        navigation !== navigationEpoch ||
        getCluster().id !== cluster ||
        opening !== openingEpoch
      )
        return;
      technology = "";
      viewedProfile = selected.id;
      $("policy-scope-filter").value = "profile";
      render();
      location.hash = "profiles";
      focusProfile();
    } finally {
      if (opening === openingEpoch) {
        $("profile-details").inert = false;
        $("profile-details").removeAttribute("aria-busy");
      }
    }
  }
  function focusProfile() {
    requestAnimationFrame(() => {
      if (location.hash !== "#profiles") return;
      $("profile-details").scrollIntoView({ block: "start" });
      $("profile-details").focus({ preventScroll: true });
    });
  }
  function edit(entry = null, shared = false) {
    editingEpoch++;
    editing = entry;
    editingCatalog = shared;
    editingSource = {
      profile: selected,
      epoch,
      cluster: getCluster().id,
    };
    editingRelease = entry
      ? {
          id: entry.policy_id,
          version: entry.version || entry.policy_version,
          revision: entry.policy_revision,
          yaml: entry.yaml,
        }
      : null;
    releasePending = false;
    releaseFailed = false;
    policyBusy = false;
    $("profile-policy-title").textContent = shared
      ? "Shared policy release"
      : "Profile policy";
    $("profile-policy-release-field").hidden = !entry;
    $("profile-policy-version-select").replaceChildren(
      ...(entry
        ? [
            new Option(`latest (${entry.policy_latest})`, "latest"),
            ...entry.policy_versions.map(
              (version) => new Option(version, version),
            ),
          ]
        : []),
    );
    if (entry)
      $("profile-policy-version-select").value = editingRelease.version;
    $("profile-policy-version").textContent = entry
      ? `${shared ? "Viewing" : "Bound to"} ${editingRelease.version}. Latest: ${entry.policy_latest}.`
      : "New policy: 0.0.1.";
    $("profile-policy-note").textContent = shared
      ? "Publish a shared policy release. Existing profile bindings stay pinned until explicitly changed."
      : "Profiles pin exact policy versions. YAML edits publish a shared release and pin it only to this profile. Nothing is applied to the cluster.";
    if (entry?.technology === "tetragon")
      $("profile-policy-note").textContent += " " + tetragonScope;
    $("profile-policy-bump").value = "patch";
    $("profile-policy-yaml").value =
      entry?.yaml ||
      "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: sj-profile-example\n  namespace: workloads\nspec:\n  endpointSelector:\n    matchLabels:\n      app: example\n  ingress:\n    - fromEndpoints:\n        - matchLabels:\n            app: client\n  egress:\n    - toEndpoints:\n        - matchLabels:\n            app: backend\n";
    $("profile-policy-error").textContent = "";
    $("remove-profile-policy").hidden = !entry || shared;
    $("save-profile-policy").textContent = shared
      ? "Publish release"
      : "Save profile";
    policyControls();
    $("profile-policy-editor").showModal();
  }
  function policyControls() {
    $("save-profile-policy").disabled =
      policyBusy || releasePending || releaseFailed;
    $("remove-profile-policy").disabled = policyBusy || releasePending;
    $("profile-policy-version-select").disabled = policyBusy;
    $("profile-policy-yaml").readOnly =
      policyBusy || releasePending || releaseFailed;
    $("profile-policy-bump").disabled = policyBusy || releasePending;
    $("profile-policy-editor").querySelector("[data-close]").disabled =
      policyBusy;
  }
  $("profile-policy-editor").addEventListener("close", () => editingEpoch++);
  $("profile-policy-editor").addEventListener("cancel", (event) => {
    if (policyBusy) event.preventDefault();
  });
  $("profile-policy-version-select").addEventListener("change", async () => {
    if (!editing) return;
    const request = ++editingEpoch,
      source = editingSource,
      version = $("profile-policy-version-select").value;
    const current = () =>
      request === editingEpoch &&
      source === editingSource &&
      source.epoch === epoch &&
      source.cluster === getCluster().id &&
      $("profile-policy-editor").open;
    releasePending = true;
    releaseFailed = false;
    $("profile-policy-error").textContent = "";
    $("profile-policy-version").textContent = "Loading policy version...";
    policyControls();
    try {
      const release = await api(
        `/api/policy-catalog/${encodeURIComponent(editing.policy_id)}?version=${encodeURIComponent(version)}`,
      );
      if (!current()) return;
      if (version === "latest" && release.version !== release.latest)
        throw new Error(
          "The latest policy changed while loading. Select its version again.",
        );
      editingRelease = {
        id: release.id,
        version: release.version,
        revision: release.revision,
        yaml: release.yaml,
      };
      $("profile-policy-yaml").value = release.yaml;
      $("profile-policy-version").textContent =
        `Selected ${release.version}. Latest: ${release.latest}. Saving pins the previewed exact version.`;
      $("profile-policy-version-select").replaceChildren(
        new Option(`latest (${release.latest})`, "latest"),
        ...release.versions.map((item) => new Option(item, item)),
      );
      $("profile-policy-version-select").value = version;
    } catch (error) {
      if (!current()) return;
      releaseFailed = true;
      $("profile-policy-version").textContent = "Policy version unavailable.";
      $("profile-policy-error").textContent = error.message;
    } finally {
      if (current()) {
        releasePending = false;
        policyControls();
      }
    }
  });
  function clearObservation() {
    inspectionEpoch++;
    observation = null;
    checkingImplementation = false;
    implementationError = "";
  }
  async function observe(connect = false) {
    if (!selected || (!connectionKey && !connect)) return;
    const version = epoch,
      request = ++inspectionEpoch,
      key = connectionKey,
      id = selected.id,
      revision = selected.revision;
    observation = null;
    checkingImplementation = true;
    implementationError = "";
    render();
    const current = () =>
      request === inspectionEpoch &&
      version === epoch &&
      key === connectionKey &&
      id === selected?.id &&
      revision === selected.revision;
    try {
      const result = await live.profileStatus(id);
      if (current()) {
        if (result.profile !== id || result.revision !== revision)
          throw new Error(
            "The profile changed while checking. Refresh policy status to reload it.",
          );
        observation = result;
        implementationError = Object.entries(result.errors)
          .map(([kind, message]) => `${kind}: ${message}`)
          .join("\n");
      }
    } catch (error) {
      if (current()) implementationError = error.message;
    } finally {
      if (current()) {
        checkingImplementation = false;
        render();
      }
    }
  }
  $("profile-name-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const name = $("profile-friendly-name").value.trim();
    if (!name) return;
    const resolve = naming;
    naming = null;
    $("profile-name-dialog").close();
    resolve?.(name);
  });
  $("profile-compare-form").addEventListener("submit", compareProfiles);
  for (const side of ["before", "after"])
    $("profile-compare-" + side).addEventListener("change", clearComparison);
  $("profile-name-dialog").addEventListener("close", () => {
    naming?.(null);
    naming = null;
  });
  $("profile-delete-dialog").addEventListener("cancel", (event) => {
    if (deletingBusy) event.preventDefault();
  });
  $("profile-delete-dialog").addEventListener("close", () => {
    deleting = null;
  });
  $("profile-delete-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!deleting || deletingBusy) return;
    const profile = deleting;
    deletingBusy = true;
    $("profile-delete-error").textContent = "";
    $("profile-delete-confirm").disabled = true;
    $("profile-delete-cancel").disabled = true;
    try {
      await api(
        `/api/policy-profiles/${encodeURIComponent(profile.id)}?revision=${profile.revision}`,
        "DELETE",
      );
    } catch (error) {
      $("profile-delete-error").textContent = error.message;
      return;
    } finally {
      deletingBusy = false;
      $("profile-delete-confirm").disabled = false;
      $("profile-delete-cancel").disabled = false;
    }
    $("profile-delete-dialog").close();
    notify("Profile deleted. Cluster policies are unchanged.");
    try {
      await refresh();
    } catch (error) {
      fail(error);
    }
  });
  $("profile-policy-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (policyBusy || releasePending || releaseFailed) return;
    policyBusy = true;
    policyControls();
    $("profile-policy-error").textContent = "";
    try {
      if (
        editingSource.epoch !== epoch ||
        editingSource.cluster !== getCluster().id
      )
        throw new Error(
          "The selected profile changed. Reopen the policy editor.",
        );
      const source = editingSource.profile;
      if (editingCatalog) {
        const released = await api("/api/policy-catalog", "POST", {
          yaml: $("profile-policy-yaml").value,
          revision: editingRelease?.revision || 0,
          bump: $("profile-policy-bump").value,
        });
        $("profile-policy-editor").close();
        await refresh();
        notify(
          `Published policy ${released.version}. Existing profile bindings are unchanged.`,
        );
        return;
      }
      const next = [...source.policies],
        settings = { policy_bump: $("profile-policy-bump").value };
      if (editing)
        next[source.entries.findIndex((entry) => entry.key === editing.key)] =
          $("profile-policy-yaml").value;
      else next.push($("profile-policy-yaml").value);
      if (editingRelease) {
        settings.bindings = source.entries.map((entry) => ({
          id: entry.key === editing.key ? editingRelease.id : entry.policy_id,
          version:
            entry.key === editing.key ? editingRelease.version : entry.version,
        }));
        settings.publish_changes = true;
        settings.policy_revisions = {
          [editingRelease.id]: editingRelease.revision,
        };
      }
      if (await save(next, false, source, settings))
        $("profile-policy-editor").close();
    } catch (error) {
      $("profile-policy-error").textContent = error.message;
      notify(error.message);
    } finally {
      policyBusy = false;
      policyControls();
    }
  });
  $("remove-profile-policy").addEventListener("click", async () => {
    if (!editing) return;
    try {
      if (
        await save(
          selected.policies.filter(
            (_, index) => selected.entries[index].key !== editing.key,
          ),
        )
      )
        $("profile-policy-editor").close();
    } catch (error) {
      $("profile-policy-error").textContent = error.message;
    }
  });
  $("clone-policy-profile").addEventListener("click", () => {
    const baseline = profiles.find((profile) => profile.baseline);
    save([...baseline.policies], true, baseline).catch(fail);
  });
  $("policy-profile-select").addEventListener("change", (event) =>
    openProfile(event.target.value).catch(fail),
  );
  $("policy-scope-filter").addEventListener("change", render);
  $("profile-inspect").addEventListener("click", () =>
    refresh()
      .then(() => {
        if (!connectionKey) return observe(true);
      })
      .catch(fail),
  );
  async function applyProfile(profile = selected) {
    if (loadingProfile) return;
    const version = epoch;
    loadingProfile = true;
    render();
    $("policy-profile-error").textContent = "";
    try {
      const loaded = await live.loadProfile(profile);
      if (loaded && version === epoch) {
        await refresh();
      }
    } catch (error) {
      fail(error);
    } finally {
      loadingProfile = false;
      render();
    }
  }
  $("profile-load").addEventListener("click", () => applyProfile());
  async function exportProfile(profile) {
    const exported = await api(
      `/api/policy-profiles/${encodeURIComponent(profile.id)}/export`,
    );
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(exported, null, 2) + "\n"], {
        type: "application/json",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `${exported.bundle.id}-v${exported.bundle.version}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
  $("import-policy-profile").addEventListener("click", () => {
    $("profile-import-form").reset();
    $("profile-import-error").textContent = "";
    $("profile-import-dialog").showModal();
  });
  $("profile-import-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = $("profile-import-file").files[0];
    if (!file) return;
    $("profile-import-error").textContent = "";
    $("profile-import-confirm").disabled = true;
    try {
      if (file.size > 2097152) throw new Error("Profile bundle exceeds 2 MiB.");
      const exported = JSON.parse(await file.text());
      await api("/api/policy-profiles/import", "POST", {
        ...exported,
        name: $("profile-import-name").value.trim(),
      });
      $("profile-import-dialog").close();
      await refresh();
      notify("Custom profile imported. Nothing was applied to a cluster.");
    } catch (error) {
      $("profile-import-error").textContent = error.message;
      notify(error.message);
    } finally {
      $("profile-import-confirm").disabled = false;
    }
  });
  return {
    refresh,
    render,
    connectionChanged(value) {
      const next =
        value?.fresh && value.profile === getCluster().id ? value.id : null;
      if (next === connectionKey) return;
      connectionKey = next;
      activeEpoch++;
      activeObservation = null;
      checkingActive = false;
      activeError = "";
      clearObservation();
      if (selected) render();
      else renderActiveProfile();
      if (connectionKey && selected) Promise.all([refreshActive(), observe()]);
    },
    browsePolicies() {
      technology = "";
      render();
    },
    showTechnology(id) {
      technology = id;
      viewedProfile = selected?.id;
      setProfileView(false);
      $("policy-scope-filter").value = "profile";
      render();
      location.hash = "profiles";
      focusProfile();
    },
    clearObservation() {
      clearObservation();
      render();
    },
    newPolicy(shared = false) {
      edit(null, shared);
    },
    saveDns(settings, source) {
      if (source.id !== selected.id || source.revision !== selected.revision)
        throw new Error(
          "The selected profile changed. Reopen DNS allowlisting before saving.",
        );
      return save([...source.policies], false, source, { dns: settings });
    },
    get selected() {
      return selected;
    },
  };
}
