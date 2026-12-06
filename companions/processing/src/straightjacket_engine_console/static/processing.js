const sources = [
  ["activity", "gVisor guest syscalls"],
  ["runtime", "Sentry diagnostics"],
  ["tetragon", "Tetragon node events"],
  ["application", "Application logs"],
  ["network", "Cilium / Hubble flows"],
  ["dns", "Cilium DNS"],
  ["http", "Inspected HTTP"],
  ["packets", "Raw packets"],
];
const $ = (id) => document.getElementById(id);
function node(tag, text, className) {
  const result = document.createElement(tag);
  result.textContent = text;
  if (className) result.className = className;
  return result;
}

export function createProcessing({ read }) {
  let connection = null,
    visible = false,
    version = 0,
    request = null,
    timer = null,
    snapshot = null,
    previous = null;
  const state = $("processing-state");
  function controls() {
    $("processing-read").disabled = Boolean(request);
    $("processing-stop").disabled = !request && !timer;
  }
  function stop(clear = false) {
    version++;
    clearTimeout(timer);
    timer = null;
    request?.abort();
    request = null;
    if (clear) {
      snapshot = previous = null;
      $("processing-results").hidden = true;
      $("processing-sources").replaceChildren();
      $("processing-detail").textContent = "";
    } else if (snapshot) {
      for (const card of $("processing-sources").children)
        card.children[1].textContent = "Saved snapshot (refresh paused)";
    }
    controls();
  }
  function render() {
    if (!snapshot) return;
    const mode = $("processing-mode").value;
    const rows = snapshot.sources.filter((row) => row.mode === mode);
    const old = previous?.sources.filter((row) => row.mode === mode) || [];
    $("processing-results").hidden = false;
    $("processing-summary").textContent =
      `${snapshot.context} · ${mode === "live" ? "Recorded telemetry" : "Test replays"} · ` +
      `Read at ${new Date(snapshot.observed_at).toLocaleTimeString()}.`;
    const accepted = rows.reduce((total, row) => total + row.accepted, 0);
    const projected = rows.reduce((total, row) => total + row.projected, 0);
    $("processing-totals").replaceChildren(
      ...[
        ["Received", accepted],
        ["Ready to query", projected],
        ["Waiting", accepted - projected],
      ].map(([label, count]) => {
        const metric = node("div", "", "signal-metric");
        metric.append(
          node("span", label),
          node("strong", count.toLocaleString()),
        );
        return metric;
      }),
    );
    $("processing-detail").textContent =
      `Waiting to enter processing: ${snapshot.pipeline.pending.toLocaleString()}. ` +
      `Retained reports: ${snapshot.pipeline.errors.toLocaleString()} (historical, not current failures). ` +
      `Pending actions: ${snapshot.pipeline.pending_actions.toLocaleString()}. ` +
      `Engine workload control: ${snapshot.control_enabled ? "enabled" : "disabled"}; ` +
      `automatic release: ${snapshot.automatic_release ? "enabled" : "disabled"}. ` +
      "These engine totals include recorded telemetry and test replays. This view cannot change controls.";
    $("processing-sources").replaceChildren(
      ...sources.map(([id, title]) => {
        const matching = rows.filter((row) => row.source === id);
        const accepted = matching.reduce((n, row) => n + row.accepted, 0);
        const projected = matching.reduce((n, row) => n + row.projected, 0);
        const coverage = matching.reduce(
          (n, row) => n + row.coverage_records,
          0,
        );
        const last = Math.max(
          0,
          ...matching.map((row) => Date.parse(row.latest_acceptance) || 0),
        );
        const age = Math.max(
          0,
          Math.floor((Date.parse(snapshot.observed_at) - last) / 1000),
        );
        const before = old.filter((row) => row.source === id);
        const delta = previous
          ? accepted - before.reduce((n, row) => n + row.accepted, 0)
          : null;
        const activity = !accepted
          ? "Nothing received yet"
          : age > 30
            ? "No recent events"
            : delta > 0
              ? `Arriving: +${delta.toLocaleString()} since previous read`
              : "Recently received; collection status unknown";
        const card = node("article", "", "card");
        card.dataset.processingSource = id;
        card.append(
          node("h4", title),
          node("p", activity, "section-note"),
          node(
            "p",
            `${accepted.toLocaleString()} received · ${projected.toLocaleString()} ready to query`,
          ),
          node(
            "p",
            `${(accepted - projected).toLocaleString()} waiting · ${coverage.toLocaleString()} collection notices`,
          ),
          node(
            "p",
            last
              ? `Last received: ${new Date(last).toLocaleString()}`
              : "No retained records for this source.",
            "section-note",
          ),
        );
        return card;
      }),
    );
  }
  async function refresh() {
    if (!visible || request) return;
    if (!connection?.fresh) {
      state.textContent =
        "The configured processing engine is not connected. Retry the connection above.";
      return;
    }
    if (!$("processing-ack").checked) {
      state.textContent =
        "First allow the temporary connection using the checkbox below.";
      $("processing-ack").focus();
      return;
    }
    const epoch = version;
    request = new AbortController();
    clearTimeout(timer);
    timer = null;
    state.textContent = "Reading the selected engine over verified HTTPS…";
    controls();
    try {
      const value = await read(request.signal);
      if (epoch !== version) return;
      previous = snapshot;
      snapshot = value;
      render();
      state.textContent = "Counts updated.";
      if ($("processing-auto").checked) timer = setTimeout(refresh, 15000);
    } catch (error) {
      if (epoch !== version) return;
      snapshot = previous = null;
      $("processing-results").hidden = true;
      $("processing-sources").replaceChildren();
      $("processing-detail").textContent = "";
      state.textContent = `Read failed: ${error.message} Select and connect the processing cluster, then retry.`;
    } finally {
      if (epoch === version) {
        request = null;
        controls();
      }
    }
  }
  $("processing-read").addEventListener("click", refresh);
  $("processing-ack").addEventListener("change", () => {
    if (!$("processing-ack").checked) stop(true);
    controls();
  });
  $("processing-auto").addEventListener("change", () => {
    if (!$("processing-auto").checked) {
      clearTimeout(timer);
      timer = null;
      controls();
    }
  });
  $("processing-mode").addEventListener("change", () => {
    previous = null;
    render();
  });
  $("processing-stop").addEventListener("click", () => {
    stop();
    state.textContent =
      "Refresh paused. Displayed values are a saved snapshot, not a live connection.";
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stop();
      state.textContent =
        "Refresh paused while this tab is hidden. Read again to resume.";
    }
  });
  controls();
  return {
    connectionChanged(value) {
      if (value?.id !== connection?.id || !value?.fresh) {
        stop(true);
        $("processing-ack").checked = false;
        state.textContent = value?.fresh
          ? `Selected: ${value.context}. Read counts from this processing cluster.`
          : "Connect to the configured processing engine to read these counts.";
      }
      connection = value;
      controls();
    },
    setVisible(value) {
      if (!value && visible) {
        stop(true);
        state.textContent =
          "Refresh stopped when leaving this view. Read again to reconnect.";
      }
      visible = value;
    },
  };
}
