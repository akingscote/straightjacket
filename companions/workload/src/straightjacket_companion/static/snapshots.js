function node(tag, text, className = "") {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  element.className = className;
  return element;
}

export function createSnapshots({ request, getConnection }) {
  let epoch = 0,
    controller = null,
    items = new Map(),
    marker = "",
    rows,
    error,
    status,
    storage,
    refresh,
    more;
  function current(version, connection) {
    return version === epoch && connection.id === getConnection()?.id;
  }
  function path(connection, suffix = "") {
    return `/connections/${encodeURIComponent(connection.id)}/sandbox/snapshots${suffix}`;
  }
  async function download(item, button, links) {
    const connection = getConnection(),
      version = epoch;
    if (!connection) {
      error.textContent =
        "Connect the selected cluster, then refresh snapshots.";
      return;
    }
    button.disabled = true;
    links.replaceChildren();
    error.textContent = "";
    try {
      const result = await request(path(connection, "/download"), "POST", {
        prefix: item.prefix,
      });
      if (!current(version, connection)) return;
      links.replaceChildren(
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
    } catch (failure) {
      if (current(version, connection)) error.textContent = failure.message;
    } finally {
      if (current(version, connection)) button.disabled = false;
    }
  }
  function render() {
    rows.replaceChildren(
      ...[...items.values()]
        .sort((left, right) => right.saved_at.localeCompare(left.saved_at))
        .map((item) => {
          const row = node("tr");
          for (const value of [
            item.saved_at,
            item.namespace,
            item.pod_uid,
            item.operation_uid,
          ])
            row.append(node("td", value));
          const cell = node("td"),
            button = node("button", "Get download links", "secondary"),
            links = node("div", undefined, "flex flex-wrap gap-2");
          button.type = "button";
          button.addEventListener("click", () => download(item, button, links));
          cell.append(button, links);
          row.append(cell);
          return row;
        }),
    );
    status.textContent = items.size
      ? `${items.size} snapshots loaded.${marker ? " More storage entries are available." : ""}`
      : marker
        ? "No completed snapshots on this storage page. Load more to continue."
        : "No completed snapshots were found for this cluster.";
    more.hidden = !marker;
  }
  async function load(append = false) {
    controller?.abort();
    const connection = getConnection(),
      version = ++epoch;
    controller = new AbortController();
    error.textContent = "";
    if (!append) {
      items.clear();
      marker = "";
      rows.replaceChildren();
      more.hidden = true;
      storage.textContent = "";
    }
    if (!connection) {
      error.textContent =
        "Connect the selected cluster, then refresh snapshots.";
      status.textContent = "";
      return;
    }
    refresh.disabled = more.disabled = true;
    status.textContent = "Reading snapshot storage...";
    try {
      const result = await request(
        path(connection, marker ? `?marker=${encodeURIComponent(marker)}` : ""),
        "GET",
        undefined,
        controller.signal,
      );
      if (!current(version, connection)) return;
      if (result.next_marker && result.next_marker === marker)
        throw new Error(
          "Snapshot storage pagination did not advance. Refresh and retry.",
        );
      marker = result.next_marker;
      for (const item of result.items) items.set(item.prefix, item);
      storage.textContent = `${result.account} / ${result.container}`;
      render();
    } catch (failure) {
      if (current(version, connection) && failure.name !== "AbortError") {
        error.textContent = failure.message;
        status.textContent = "Snapshot listing failed; refresh to retry.";
      }
    } finally {
      if (current(version, connection))
        refresh.disabled = more.disabled = false;
    }
  }
  function reset() {
    epoch++;
    controller?.abort();
    controller = null;
    items.clear();
    marker = "";
    rows?.replaceChildren();
    if (storage) storage.textContent = "";
    if (status) status.textContent = "";
    if (error)
      error.textContent = "Connection changed. Refresh snapshots to reload.";
    if (refresh) refresh.disabled = false;
    if (more) more.hidden = true;
  }
  return {
    reset,
    async mount(host) {
      reset();
      const section = node("section", undefined, "space-y-4"),
        table = node("table"),
        header = node("tr"),
        head = node("thead"),
        scroll = node("div", undefined, "overflow-x-auto");
      section.dataset.savedSnapshots = "";
      for (const title of [
        "Saved",
        "Namespace",
        "Pod UID",
        "Snapshot ID",
        "Downloads",
      ])
        header.append(node("th", title));
      head.append(header);
      rows = node("tbody");
      table.append(head, rows);
      scroll.append(table);
      storage = node("p", "", "section-note");
      status = node("p", "", "section-note");
      status.setAttribute("role", "status");
      error = node("p", "", "error");
      error.setAttribute("role", "alert");
      refresh = node("button", "Refresh snapshots", "secondary");
      more = node("button", "Load more", "secondary");
      refresh.type = more.type = "button";
      more.hidden = true;
      refresh.addEventListener("click", () => load());
      more.addEventListener("click", () => load(true));
      section.append(
        node(
          "p",
          "Completed snapshots in this cluster's private storage, including deleted Pods. Read-only: no delete or restore actions.",
          "section-note",
        ),
        storage,
        refresh,
        error,
        status,
        scroll,
        more,
      );
      host.replaceChildren(section);
      await load();
    },
  };
}
