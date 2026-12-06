const $ = (id) => document.getElementById(id);
function node(tag, text, className = "") {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  element.className = className;
  return element;
}
function action(text, callback, className = "secondary") {
  const element = node("button", text, className);
  element.type = "button";
  element.addEventListener("click", callback);
  return element;
}

export function createResources({
  request,
  getConnection,
  onFollow,
  onGuest,
  notify,
}) {
  const browser = $("resource-browser"),
    home = document.createComment("Resource browser");
  browser.before(home);
  let items = [],
    selected = null,
    container = null,
    lifecycleAvailable = false,
    coordinationProtocol = null,
    lifecycleBusy = false,
    epoch = 0,
    listRequest = null,
    detailRequest = null,
    logRequest = null;
  let states = new Map(),
    stateRequest = null,
    stateTimer = null,
    stateFailure = "",
    pendingAction = null;
  let lifecycleMode = null;
  function mode(value) {
    lifecycleMode = value;
    $("resource-title").textContent = value
      ? "Workload pods"
      : "Pods & containers";
    $("resource-actions-heading").hidden = !value;
    $("resource-state-heading").hidden = !value;
    $("resource-lifecycle-note").textContent =
      value === "gvisor-pause"
        ? "Pause lasts until explicitly resumed."
        : value === "gvisor-snapshot"
          ? "Snapshot briefly suspends the Pod and saves sensitive checkpoint files to private storage."
          : "Pause lasts until explicitly resumed. Snapshot briefly suspends the Pod and saves sensitive checkpoint files to private storage.";
    $("resource-availability").hidden = !value;
    browser.querySelectorAll("[data-resource-extra]").forEach((element) => {
      element.hidden = Boolean(value);
    });
    for (const id of ["resource-pause", "resource-resume", "resource-snapshot"])
      $(id).hidden = Boolean(value);
  }
  function path(suffix = "") {
    const connection = getConnection();
    if (!connection)
      throw new Error("Connect a cluster to browse its resources.");
    return `/connections/${encodeURIComponent(connection.id)}${suffix}`;
  }
  function failure(error) {
    if (error.name === "AbortError") return;
    $("resource-error").textContent = error.message;
  }
  function sandboxState(pod) {
    if (lifecycleBusy && selected?.uid === pod.uid && pendingAction)
      return {
        label: {
          pause: "Pausing...",
          resume: "Resuming...",
          snapshot: "Snapshotting...",
        }[pendingAction],
        tone: "planned",
      };
    if (stateFailure)
      return { label: "Unknown", tone: "neutral", message: stateFailure };
    const observed = states.get(pod.uid);
    if (
      !observed ||
      observed.namespace !== pod.namespace ||
      observed.node !== pod.node
    )
      return {
        label: "Not observed",
        tone: "neutral",
        message:
          "No controller runtime observation exists for this Pod instance.",
      };
    const age = Date.now() - Date.parse(observed.observed_at);
    const fresh = age >= 0 && age <= 30_000;
    const state = fresh ? observed.state : "unknown";
    const holders = (observed.holds || [])
      .map(
        (hold) =>
          `${hold.kind}: ${hold.requestedBy}${hold.incidentID ? ` (${hold.incidentID})` : ""}`,
      )
      .join("; ");
    return {
      label:
        { paused: "Paused", running: "Running", unknown: "Unknown" }[state] ||
        "Unknown",
      tone:
        state === "paused" ? "planned" : state === "running" ? "on" : "neutral",
      message: `${observed.message || (fresh ? "Controller observed runtime state." : "Runtime observation is stale.")} Last observed ${observed.observed_at}.`,
      holders,
    };
  }
  function lifecycleRefusal(pod, name) {
    if (!coordinationProtocol) return "";
    const observed = states.get(pod.uid);
    const age = observed ? Date.now() - Date.parse(observed.observed_at) : NaN;
    if (
      !observed ||
      observed.namespace !== pod.namespace ||
      observed.node !== pod.node ||
      !Number.isFinite(age) ||
      age < 0 ||
      age > 30_000 ||
      observed.ownership_unknown
    )
      return "Ownership is unknown or stale; wait for controller enrollment and observation.";
    if (
      (name === "resume" && !observed.resume_allowed) ||
      (name === "snapshot" && !observed.snapshot_allowed)
    )
      return (
        observed.message ||
        "Active pause holds must be released before taking a snapshot."
      );
    return "";
  }
  function stateBadge(pod) {
    const state = sandboxState(pod);
    const badge = node("span", state.label, "capability-status " + state.tone);
    badge.title = state.message || "";
    if (state.holders) badge.append(node("span", ` · Holds: ${state.holders}`));
    return badge;
  }
  function paintRuntimeStates() {
    if (selected) {
      const observed = sandboxState(selected);
      $("resource-runtime-state").textContent = selected.guest_eligible
        ? `Sandbox: ${observed.label}${observed.holders ? ` · Holds: ${observed.holders}` : ""}${states.get(selected.uid)?.message ? ` · ${states.get(selected.uid).message}` : ""}`
        : "";
      $("resource-runtime-state").title = observed.message || "";
      for (const name of ["pause", "resume", "snapshot"]) {
        const control = $("resource-" + name);
        control.title = lifecycleRefusal(selected, name);
        control.disabled =
          !selected.guest_eligible ||
          !lifecycleAvailable ||
          lifecycleBusy ||
          Boolean(control.title);
      }
    }
    const podsByUid = new Map(items.map((pod) => [pod.uid, pod]));
    for (const cell of $("resource-rows").querySelectorAll(
      "[data-sandbox-state]",
    )) {
      const pod = podsByUid.get(cell.dataset.sandboxState);
      if (pod) cell.replaceChildren(stateBadge(pod));
    }
    for (const control of $("resource-rows").querySelectorAll(
      "[data-lifecycle-action]",
    )) {
      const pod = podsByUid.get(control.dataset.podUid);
      if (!pod) continue;
      control.title = lifecycleRefusal(pod, control.dataset.lifecycleAction);
      control.disabled =
        !lifecycleAvailable ||
        lifecycleBusy ||
        Boolean(detailRequest) ||
        Boolean(control.title);
    }
  }
  async function refreshStates() {
    if (
      !getConnection() ||
      stateRequest ||
      (!lifecycleMode && !selected?.guest_eligible)
    )
      return;
    if (!lifecycleAvailable) {
      paintRuntimeStates();
      return;
    }
    const controller = new AbortController();
    stateRequest = controller;
    const version = epoch,
      connection = getConnection()?.id;
    try {
      const values = await request(
        path(
          "/sandbox/states?namespace=" +
            encodeURIComponent($("resource-namespace").value),
        ),
        "GET",
        undefined,
        controller.signal,
      );
      if (version !== epoch || connection !== getConnection()?.id) return;
      states = new Map(values.map((value) => [value.pod_uid, value]));
      stateFailure = "";
      $("resource-state-error").textContent = "";
      paintRuntimeStates();
    } catch (error) {
      if (version === epoch && !controller.signal.aborted) {
        states.clear();
        stateFailure = error.message;
        $("resource-state-error").textContent =
          "Sandbox state unavailable: " + error.message;
        paintRuntimeStates();
      }
    } finally {
      if (stateRequest === controller) stateRequest = null;
    }
  }
  function pollStates() {
    clearInterval(stateTimer);
    stateTimer = setInterval(refreshStates, 3000);
    return refreshStates();
  }
  function render() {
    const search = $("resource-search").value.toLowerCase();
    const namespace = $("resource-namespace").value;
    const filtered = items.filter(
      (pod) =>
        (!namespace || pod.namespace === namespace) &&
        `${pod.name} ${pod.namespace} ${pod.owner?.name || ""} ${pod.node} ${pod.phase}`
          .toLowerCase()
          .includes(search),
    );
    $("resource-count").textContent =
      `${filtered.length} matching / ${items.length} Pods · last checked ${new Date().toLocaleTimeString()}`;
    $("resource-rows").replaceChildren(
      ...filtered.map((pod) => {
        const row = node("tr");
        row.dataset.podUid = pod.uid;
        if (selected?.uid === pod.uid) row.className = "bg-indigo-50";
        const name = node("td");
        const selectPod = action(
          pod.name,
          () => select(pod),
          "secondary !px-2 !py-1 !text-xs",
        );
        selectPod.disabled = Boolean(
          lifecycleMode && (lifecycleBusy || detailRequest),
        );
        name.append(selectPod);
        const details = pod.container_details;
        row.append(
          name,
          node("td", pod.namespace),
          node("td", pod.deleting ? "Terminating" : pod.phase),
          node(
            "td",
            `${details.filter((c) => c.kind === "application" && c.ready).length}/${details.filter((c) => c.kind === "application").length}`,
          ),
          node("td", String(details.reduce((sum, c) => sum + c.restarts, 0))),
          node(
            "td",
            pod.owner ? `${pod.owner.kind}/${pod.owner.name}` : "Standalone",
          ),
          node("td", pod.node || "Unscheduled"),
          node("td", pod.runtime),
        );
        if (lifecycleMode) {
          const stateCell = node("td");
          stateCell.dataset.sandboxState = pod.uid;
          stateCell.append(stateBadge(pod));
          row.append(stateCell);
          const actions = node("td");
          const controls = node("div", undefined, "flex gap-2");
          for (const name of lifecycleMode === "gvisor-snapshot"
            ? ["snapshot"]
            : ["pause", "resume"]) {
            const control = action(
              { pause: "Pause", resume: "Resume", snapshot: "Snapshot" }[name],
              () => rowLifecycle(pod, name).catch(failure),
              "secondary !px-2 !py-1 !text-xs",
            );
            control.disabled =
              !lifecycleAvailable ||
              lifecycleBusy ||
              Boolean(detailRequest) ||
              Boolean(lifecycleRefusal(pod, name));
            control.title = lifecycleRefusal(pod, name);
            control.dataset.lifecycleAction = name;
            control.dataset.podUid = pod.uid;
            controls.append(control);
          }
          actions.append(controls);
          row.append(actions);
        }
        return row;
      }),
    );
    $("resource-empty").hidden = filtered.length !== 0;
  }
  async function rowLifecycle(pod, name) {
    if (lifecycleBusy || detailRequest) return;
    const connection = getConnection()?.id;
    if (selected?.uid !== pod.uid && !(await select(pod))) return;
    if (connection === getConnection()?.id && selected?.uid === pod.uid)
      await lifecycle(name);
  }
  function detailPath(pod) {
    return path(
      `/pods/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(pod.name)}`,
    );
  }
  function paintDetails() {
    $("resource-shell-command").textContent = "";
    $("resource-detail").hidden = !selected;
    if (!selected) return;
    $("resource-pod-name").textContent =
      `${selected.namespace}/${selected.name}`;
    $("resource-pod-status").textContent =
      `Kubernetes phase: ${selected.phase} · Ready=${selected.ready} · runtime=${selected.runtime} · ${selected.node || "Unscheduled"}`;
    paintRuntimeStates();
    $("resource-pod-meta").textContent =
      `UID ${selected.uid} · IP ${selected.ip || "pending"} · service account ${selected.service_account}`;
    $("resource-conditions").replaceChildren(
      ...selected.conditions.map((condition) =>
        node(
          "p",
          `${condition.type}: ${condition.status}${condition.reason ? " · " + condition.reason : ""}${condition.message ? " · " + condition.message : ""}`,
          "section-note break-words",
        ),
      ),
    );
    $("resource-containers").replaceChildren(
      ...selected.container_details.map((value) => {
        const button = action(
          `${value.name} · ${value.kind} · ${Object.keys(value.state)[0] || "pending"} · ${value.restarts} restarts`,
          () => {
            container = value.name;
            $("resource-log").textContent = "";
            paintDetails();
          },
          "secondary !text-xs" +
            (container === value.name
              ? " !border-indigo-600 !bg-indigo-50"
              : ""),
        );
        button.dataset.containerName = value.name;
        button.setAttribute("aria-pressed", String(container === value.name));
        return button;
      }),
    );
    const value = selected.container_details.find(
      (item) => item.name === container,
    );
    $("resource-container-detail").textContent = value
      ? JSON.stringify(value, null, 2)
      : "";
    $("resource-follow").disabled = !value || !value.state.running;
    $("resource-shell").disabled = !value || !value.state.running;
    $("resource-guest").disabled = !selected.guest_eligible;
    $("resource-guest-note").textContent = selected.guest_eligible
      ? "Guest capture observes syscalls across the whole Pod sandbox, not just this container's stdout."
      : "Guest capture requires a running, non-terminating gVisor workload Pod outside platform namespaces.";
    $("resource-logs").disabled = !value;
    $("resource-previous").disabled = !value || !value.restarts;
    const lifecycle =
      selected.guest_eligible && lifecycleAvailable && !lifecycleBusy;
    for (const id of ["resource-pause", "resource-resume", "resource-snapshot"])
      $(id).disabled =
        !lifecycle ||
        Boolean(lifecycleRefusal(selected, id.replace("resource-", "")));
    $("resource-sandbox-refresh").disabled = lifecycleBusy;
  }
  async function select(pod) {
    detailRequest?.abort();
    logRequest?.abort();
    const controller = new AbortController();
    detailRequest = controller;
    const version = ++epoch,
      connection = getConnection()?.id;
    selected = null;
    container = null;
    lifecycleAvailable = false;
    lifecycleBusy = false;
    $("resource-error").textContent = "";
    $("resource-log").textContent = "";
    paintDetails();
    $("resource-progress").textContent =
      `Loading ${pod.namespace}/${pod.name}...`;
    render();
    try {
      const value = await request(
        detailPath(pod) + "?uid=" + encodeURIComponent(pod.uid),
        "GET",
        undefined,
        controller.signal,
      );
      if (version !== epoch || connection !== getConnection()?.id) return;
      selected = value;
      $("resource-sandbox-status").textContent =
        "Checking the optional sandbox controller...";
      $("resource-sandbox-files").replaceChildren();
      container =
        value.container_details.find((c) => c.kind === "application")?.name ||
        value.containers[0];
      paintDetails();
      render();
      const availability = await request(
        path("/sandbox/availability"),
        "GET",
        undefined,
        controller.signal,
      );
      if (version !== epoch || connection !== getConnection()?.id) return;
      lifecycleAvailable = availability.available;
      coordinationProtocol = availability.coordination_protocol || null;
      $("resource-sandbox-status").textContent = availability.message;
      if (lifecycleMode)
        $("resource-availability").textContent = availability.message;
      $("resource-availability").hidden =
        !lifecycleMode || !availability.message;
      paintDetails();
      if (lifecycleAvailable) {
        await operations();
        await pollStates();
      }
      return version === epoch && connection === getConnection()?.id;
    } catch (error) {
      if (version === epoch && !controller.signal.aborted) failure(error);
    } finally {
      if (detailRequest === controller) {
        detailRequest = null;
        $("resource-progress").textContent = "";
        render();
      }
    }
  }
  async function refresh(replace = false) {
    if (!getConnection() || (listRequest && !replace)) return;
    listRequest?.abort();
    const controller = new AbortController();
    listRequest = controller;
    const version = epoch,
      connection = getConnection().id;
    $("resource-refresh").disabled = true;
    $("resource-count").textContent = "Loading Pods...";
    if (lifecycleMode) {
      lifecycleAvailable = false;
      $("resource-availability").textContent =
        "Checking the optional sandbox controller...";
      paintDetails();
      render();
    }
    try {
      const namespace = $("resource-namespace").value;
      const values = await request(
        path(
          "/pods?namespace=" +
            encodeURIComponent(namespace) +
            (lifecycleMode ? "&workload_only=true" : ""),
        ),
        "GET",
        undefined,
        controller.signal,
      );
      if (version !== epoch || connection !== getConnection()?.id) return;
      items = lifecycleMode
        ? values.filter((pod) => pod.guest_eligible)
        : values;
      render();
      if (lifecycleMode) {
        const availability = await request(
          path("/sandbox/availability"),
          "GET",
          undefined,
          controller.signal,
        );
        if (version !== epoch || connection !== getConnection()?.id) return;
        lifecycleAvailable = availability.available;
        coordinationProtocol = availability.coordination_protocol || null;
        $("resource-availability").textContent = availability.message;
        $("resource-availability").hidden = !availability.message;
      }
      $("resource-error").textContent = "";
      if (selected) {
        const updated = items.find((pod) => pod.uid === selected.uid);
        if (!updated) {
          selected = null;
          container = null;
          $("resource-log").textContent = "";
          failure(
            new Error(
              "The selected Pod was deleted or replaced. Select its new instance.",
            ),
          );
        } else selected = updated;
      }
      paintDetails();
      render();
      if (lifecycleMode && lifecycleAvailable) await pollStates();
    } catch (error) {
      if (connection === getConnection()?.id && !controller.signal.aborted) {
        failure(error);
        $("resource-count").textContent =
          "Resource refresh failed; displayed results may be stale.";
      }
    } finally {
      if (listRequest === controller) {
        listRequest = null;
        $("resource-refresh").disabled = false;
      }
    }
  }
  async function logs(previous) {
    if (!selected || !container) return;
    logRequest?.abort();
    const controller = new AbortController();
    logRequest = controller;
    const pod = selected,
      name = container,
      version = epoch;
    $("resource-log").textContent = "Reading container output...";
    try {
      const params = new URLSearchParams({
        uid: pod.uid,
        container: name,
        previous: String(previous),
      });
      const result = await request(
        detailPath(pod) + "/logs?" + params,
        "GET",
        undefined,
        controller.signal,
      );
      if (version !== epoch || container !== name) return;
      $("resource-log").textContent =
        result.text || "No output is available for this container.";
    } catch (error) {
      if (
        version === epoch &&
        container === name &&
        !controller.signal.aborted
      ) {
        $("resource-log").textContent = "";
        failure(error);
      }
    }
  }
  async function operations(operationName = "") {
    if (!selected) return;
    const pod = selected,
      version = epoch,
      connection = getConnection()?.id;
    $("resource-sandbox-files").replaceChildren();
    let result;
    if (operationName) {
      result = await request(
        path(
          `/sandbox/operations/${encodeURIComponent(pod.namespace)}/${encodeURIComponent(operationName)}`,
        ),
      );
    } else {
      const values = await request(
        path(
          `/sandbox/operations?namespace=${encodeURIComponent(pod.namespace)}&pod_uid=${encodeURIComponent(pod.uid)}`,
        ),
      );
      result = values
        .slice()
        .sort((left, right) =>
          String(right.created).localeCompare(String(left.created)),
        )[0];
    }
    if (
      version !== epoch ||
      connection !== getConnection()?.id ||
      selected?.uid !== pod.uid
    )
      return;
    if (!result) {
      $("resource-sandbox-status").textContent =
        "No sandbox lifecycle operations exist for this Pod instance.";
      return result;
    }
    $("resource-sandbox-status").textContent =
      `${result.status.phase || "Pending"} · ${result.spec.action} · ${result.name}` +
      (result.status.message ? ` · ${result.status.message}` : "");
    if (result.downloadable) {
      const download = action("Generate 10-minute download links", () =>
        signedLinks(result).catch(failure),
      );
      $("resource-sandbox-files").replaceChildren(download);
    }
    return result;
  }
  async function signedLinks(operation) {
    const pod = selected,
      version = epoch,
      connection = getConnection()?.id;
    if (!pod || operation.spec.podUID !== pod.uid) return;
    $("resource-sandbox-files").textContent = "Generating private SAS URLs...";
    const result = await request(
      path(
        `/sandbox/operations/${encodeURIComponent(operation.namespace)}/${encodeURIComponent(operation.name)}/download`,
      ),
      "POST",
    );
    if (
      version !== epoch ||
      connection !== getConnection()?.id ||
      selected?.uid !== pod.uid
    )
      return;
    $("resource-sandbox-files").replaceChildren(
      ...result.files.map((file) => {
        const link = node("a", `Download ${file.name}`, "secondary");
        link.href = file.url;
        link.download = file.name;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.referrerPolicy = "no-referrer";
        return link;
      }),
      node("p", result.warning, "section-note"),
    );
  }
  async function lifecycle(actionName) {
    if (!selected?.guest_eligible || !lifecycleAvailable || lifecycleBusy)
      return;
    const refusal = lifecycleRefusal(selected, actionName);
    if (refusal) {
      failure(new Error(refusal));
      return;
    }
    const pod = selected;
    const version = epoch;
    const connection = getConnection()?.id;
    lifecycleBusy = true;
    pendingAction = actionName;
    paintDetails();
    render();
    $("resource-error").textContent = "";
    $("resource-sandbox-files").replaceChildren();
    $("resource-sandbox-status").textContent =
      "Revalidating the Pod and controller...";
    try {
      const plan = await request(path("/sandbox/plan"), "POST", {
        namespace: pod.namespace,
        pod: pod.name,
        pod_uid: pod.uid,
        action: actionName,
      });
      if (version !== epoch || connection !== getConnection()?.id) return;
      const created = await request(path("/sandbox/apply"), "POST", {
        plan: plan.id,
        confirmed: true,
      });
      if (version !== epoch || connection !== getConnection()?.id) return;
      pendingAction = actionName;
      paintRuntimeStates();
      notify(`${actionName} submitted as ${created.name}.`);
      for (let attempt = 0; attempt < 1800; attempt++) {
        if (
          version !== epoch ||
          selected?.uid !== pod.uid ||
          connection !== getConnection()?.id
        )
          return;
        const operation = await operations(created.name);
        if (["Succeeded", "Failed"].includes(operation?.status.phase)) {
          stateRequest?.abort();
          stateRequest = null;
          await refreshStates();
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
      failure(
        new Error("The operation is still running. Refresh the Pod details."),
      );
    } catch (error) {
      if (version === epoch && selected?.uid === pod.uid) failure(error);
    } finally {
      if (version === epoch && connection === getConnection()?.id) {
        lifecycleBusy = false;
        pendingAction = null;
        paintDetails();
        render();
      }
    }
  }
  $("resource-search").addEventListener("input", render);
  $("resource-namespace").addEventListener("change", () => {
    epoch++;
    stateRequest?.abort();
    stateRequest = null;
    lifecycleBusy = false;
    pendingAction = null;
    selected = null;
    container = null;
    items = [];
    $("resource-log").textContent = "";
    paintDetails();
    render();
    refresh(true);
  });
  $("resource-refresh").addEventListener("click", refresh);
  $("resource-logs").addEventListener("click", () => logs(false));
  $("resource-previous").addEventListener("click", () => logs(true));
  $("resource-follow").addEventListener("click", () => {
    if (selected && container) onFollow(selected, container).catch(failure);
  });
  $("resource-guest").addEventListener("click", () => {
    if (selected?.guest_eligible) onGuest(selected).catch(failure);
  });
  $("resource-pause").addEventListener("click", () => lifecycle("pause"));
  $("resource-resume").addEventListener("click", () => lifecycle("resume"));
  $("resource-snapshot").addEventListener("click", () => lifecycle("snapshot"));
  $("resource-sandbox-refresh").addEventListener("click", () => {
    operations().catch(failure);
  });
  $("resource-shell").addEventListener("click", async () => {
    if (!selected || !container) return;
    const pod = selected,
      name = container,
      version = epoch;
    $("resource-shell-command").textContent = "";
    try {
      const result = await request(
        detailPath(pod) +
          "/shell?" +
          new URLSearchParams({ uid: pod.uid, container: name }),
      );
      if (version !== epoch || container !== name) return;
      $("resource-shell-command").textContent = result.command;
      await navigator.clipboard.writeText(result.command);
      notify(
        "Copied an interactive bash command. Run it in your terminal; the app did not exec.",
      );
    } catch (error) {
      if (version === epoch && container === name) failure(error);
    }
  });
  return {
    refresh,
    async mountLifecycle(host, value) {
      mode(value);
      $("resource-search").value = "";
      host.replaceChildren(browser);
      await refresh(true);
    },
    restore() {
      if (!lifecycleMode) return false;
      mode(null);
      home.after(browser);
      return true;
    },
    async openPod(pod) {
      const connection = getConnection()?.id;
      $("resource-namespace").value = pod.namespace;
      $("resource-search").value = "";
      await refresh(true);
      if (connection !== getConnection()?.id) return;
      await select(pod);
      $("resource-detail").scrollIntoView({ behavior: "smooth" });
    },
    namespaces(names) {
      const current = $("resource-namespace").value;
      $("resource-namespace").replaceChildren(
        new Option("All namespaces", ""),
        ...names.map((name) => new Option(name, name)),
      );
      if (names.includes(current)) $("resource-namespace").value = current;
    },
    reset() {
      clearInterval(stateTimer);
      stateTimer = null;
      stateRequest?.abort();
      stateRequest = null;
      states.clear();
      stateFailure = "";
      pendingAction = null;
      listRequest?.abort();
      detailRequest?.abort();
      logRequest?.abort();
      listRequest = detailRequest = logRequest = null;
      $("resource-refresh").disabled = false;
      $("resource-progress").textContent = "";
      epoch++;
      items = [];
      selected = container = null;
      lifecycleAvailable = lifecycleBusy = false;
      coordinationProtocol = null;
      $("resource-rows").replaceChildren();
      $("resource-namespace").replaceChildren(new Option("All namespaces", ""));
      $("resource-detail").hidden = true;
      $("resource-log").textContent = "";
      $("resource-shell-command").textContent = "";
      $("resource-sandbox-status").textContent = "";
      $("resource-sandbox-files").replaceChildren();
      $("resource-error").textContent = "";
      $("resource-state-error").textContent = "";
      $("resource-availability").textContent =
        "Connect the selected cluster using the navbar to load eligible Pods.";
      $("resource-count").textContent = "Connect a cluster to load Pods.";
    },
  };
}
