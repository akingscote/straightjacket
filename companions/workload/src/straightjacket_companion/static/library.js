const $ = (id) => document.getElementById(id);

export function createLibrary({
  api,
  node,
  button,
  notify,
  deploy,
  invalidate,
}) {
  let entries = [],
    editing = null,
    viewing = null,
    deleting = null,
    requestVersion = 0;
  const path = (id) => "/api/library/" + encodeURIComponent(id);
  const download = (entry) =>
    `${path(entry.id)}/manifest?revision=${entry.revision}`;

  function render() {
    const search = $("library-search").value.trim().toLowerCase();
    const tag = $("library-tag-filter").value;
    const source = $("library-source-filter").value;
    const matches = entries.filter(
      (entry) =>
        (!tag || entry.tags.includes(tag)) &&
        (!source || entry.source === source) &&
        `${entry.name} ${entry.description} ${entry.pod_name} ${entry.tags.join(" ")}`
          .toLowerCase()
          .includes(search),
    );
    $("library-list").replaceChildren(
      ...matches.map((entry) => {
        const row = node("li", undefined, "panel section-heading");
        row.dataset.entryId = entry.id;
        const details = node("div", undefined, "min-w-0 space-y-2");
        details.append(node("h2", entry.name, "break-all"));
        if (entry.description)
          details.append(
            node("p", entry.description, "section-note break-words"),
          );
        const tags = node("div", undefined, "flex flex-wrap gap-2");
        tags.append(
          node(
            "span",
            entry.source === "example" ? "Example" : "Custom",
            "badge",
          ),
          ...entry.tags.map((tag) => node("span", tag, "badge")),
        );
        details.append(tags);
        const actions = node("div", undefined, "flex flex-wrap gap-2");
        for (const [label, action] of [
          ["View", view],
          ["Deploy", deployEntry],
          ["Edit", edit],
          ["Delete", remove],
        ]) {
          actions.append(
            button(
              label,
              () => load(entry.id, action),
              label === "Deploy" ? "" : "secondary",
            ),
          );
        }
        row.append(details, actions);
        return row;
      }),
    );
    $("library-count").textContent =
      `${matches.length} of ${entries.length} workload files`;
    $("library-empty").hidden = matches.length > 0;
  }

  async function refresh() {
    const version = ++requestVersion;
    const result = await api("/api/library");
    if (version !== requestVersion) return;
    entries = result;
    const previous = $("library-tag-filter").value;
    const tags = [...new Set(entries.flatMap((entry) => entry.tags))].sort();
    $("library-tag-filter").replaceChildren(
      new Option("All tags", ""),
      ...tags.map((tag) => new Option(tag, tag)),
    );
    $("library-tag-filter").value = tags.includes(previous) ? previous : "";
    $("library-error").textContent = "";
    render();
  }

  async function load(id, action) {
    const version = ++requestVersion;
    $("library-error").textContent = "";
    try {
      const entry = await api(path(id));
      if (version === requestVersion) action(entry);
    } catch (error) {
      if (version === requestVersion)
        $("library-error").textContent = error.message;
    }
  }

  function view(entry) {
    viewing = entry;
    $("library-view-title").textContent = entry.name;
    $("library-view-path").textContent = entry.path;
    $("library-view-yaml").textContent = entry.yaml;
    $("library-view-download").href = download(entry);
    $("library-view-error").textContent = "";
    $("library-view-dialog").showModal();
  }

  function deployEntry(entry) {
    $("library-view-dialog").close();
    deploy(entry);
  }

  function edit(entry) {
    editing = entry;
    $("library-view-dialog").close();
    $("library-editor-title").textContent = entry.id
      ? "Edit workload file"
      : "Add workload file";
    $("library-name").value = entry.name;
    $("library-description").value = entry.description;
    $("library-tags").value = entry.tags.join(", ");
    $("library-yaml").value = entry.yaml;
    $("library-file").value = "";
    $("library-editor-error").textContent = "";
    $("library-editor-dialog").showModal();
  }

  function remove(entry) {
    deleting = entry;
    $("library-delete-name").textContent = entry.name;
    $("library-delete-error").textContent = "";
    $("library-delete-dialog").showModal();
  }

  for (const id of [
    "library-search",
    "library-tag-filter",
    "library-source-filter",
  ])
    $(id).addEventListener("input", render);

  $("library-add").addEventListener("click", async () => {
    try {
      const result = await api("/api/library/template");
      edit({ name: "", description: "", tags: [], yaml: result.yaml });
    } catch (error) {
      $("library-error").textContent = error.message;
    }
  });
  $("library-file").addEventListener("change", async () => {
    const file = $("library-file").files[0];
    if (!file) return;
    if (file.size > 1048576) {
      $("library-editor-error").textContent =
        "Pod YAML exceeds the 1 MiB limit.";
      return;
    }
    const current = editing;
    try {
      const text = await file.text();
      if (current !== editing || !$("library-editor-dialog").open) return;
      $("library-yaml").value = text;
      if (!$("library-name").value)
        $("library-name").value = file.name.replace(/\.ya?ml$/i, "");
      $("library-editor-error").textContent = "";
    } catch (error) {
      $("library-editor-error").textContent =
        "Could not read the file: " + error.message;
    }
  });
  $("library-editor-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("library-save").disabled = true;
    $("library-editor-error").textContent = "";
    const entry = editing;
    try {
      const value = {
        name: $("library-name").value,
        description: $("library-description").value,
        tags: $("library-tags")
          .value.split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
        yaml: $("library-yaml").value,
        ...(entry.id ? { revision: entry.revision } : {}),
      };
      const result = await api(
        entry.id ? path(entry.id) : "/api/library",
        entry.id ? "PUT" : "POST",
        value,
      );
      invalidate(result.id);
      $("library-editor-dialog").close();
      await refresh();
      notify("Library workload file saved locally. No cluster changed.");
    } catch (error) {
      $("library-editor-error").textContent = error.message;
    } finally {
      $("library-save").disabled = false;
    }
  });
  $("library-delete-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("library-delete-confirm").disabled = true;
    try {
      await api(`${path(deleting.id)}?revision=${deleting.revision}`, "DELETE");
      invalidate(deleting.id);
      $("library-delete-dialog").close();
      await refresh();
      notify(
        "Library entry and its managed YAML files deleted. Running Pods are unchanged.",
      );
    } catch (error) {
      $("library-delete-error").textContent = error.message;
    } finally {
      $("library-delete-confirm").disabled = false;
    }
  });
  $("library-view-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(viewing.yaml);
      notify("Copied Pod YAML; nothing was deployed.");
    } catch (error) {
      $("library-view-error").textContent = error.message;
    }
  });
  $("library-view-edit").addEventListener("click", () => edit(viewing));
  $("library-view-deploy").addEventListener("click", () =>
    deployEntry(viewing),
  );
  return { refresh };
}
