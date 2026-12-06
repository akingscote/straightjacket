import { profileVersion } from "./profile-ui.js";

const $ = (id) => document.getElementById(id);
const lines = (text) =>
  text
    .split(/\r?\n/)
    .map((value) => value.trim())
    .filter(Boolean);
const domainVersion = (version, latest) =>
  `${profileVersion(version)}${version === latest ? " (latest)" : ""}`;

export function createDomains({ api, node, button, notify, onPublished }) {
  let editing = null,
    publishing = false,
    libraryRequest = 0;
  const note = (text) => node("p", text, "section-note");
  const code = (text) =>
    node(
      "pre",
      text,
      "max-h-48 overflow-auto rounded-md bg-slate-50 p-3 font-mono text-xs break-all whitespace-pre-wrap",
    );

  function content(list) {
    const body = node("div", undefined, "space-y-3");
    if (list.description) body.append(note(list.description));
    body.append(code(list.domains.join("\n")));
    return body;
  }
  function edit(list = null) {
    editing = list;
    $("domain-list-title").textContent = list
      ? `Publish ${list.name} ${profileVersion(list.version + 1)}`
      : "New baseline domain list";
    $("domain-list-name").value = list?.name || "";
    $("domain-list-description").value = list?.description || "";
    $("domain-list-domains").value = list?.domains.join("\n") || "";
    $("domain-list-references").value = list?.references.join("\n") || "";
    $("domain-list-error").textContent = "";
    $("domain-list-dialog").showModal();
  }
  async function refreshLibrary() {
    const request = ++libraryRequest;
    $("domain-library-error").textContent = "";
    try {
      const lists = await api("/api/domain-lists");
      if (request !== libraryRequest) return;
      $("domain-baseline-library").replaceChildren(
        ...lists.map((list) => {
          const details = node("details", undefined, "domain-list-card");
          const summary = node("summary");
          const versionName = node(
            "span",
            domainVersion(list.version, list.latest_version),
            "badge ml-auto",
          );
          summary.append(
            node("strong", list.name, "min-w-0 truncate"),
            versionName,
          );
          const body = node("div", undefined, "mt-3 space-y-3");
          const label = node("label", "Version history");
          label.hidden = list.versions.length < 2;
          const version = node("select");
          version.setAttribute("aria-label", `View version of ${list.name}`);
          version.append(
            ...list.versions.map(
              (value) =>
                new Option(domainVersion(value, list.latest_version), value),
            ),
          );
          label.append(version);
          const preview = content(list),
            error = node("div", "", "error");
          error.setAttribute("role", "alert");
          let versionRequest = 0;
          version.addEventListener("change", async () => {
            const current = ++versionRequest;
            versionName.textContent = domainVersion(
              Number(version.value),
              list.latest_version,
            );
            preview.replaceChildren(note("Loading version..."));
            error.textContent = "";
            try {
              const result = await api(
                `/api/domain-lists/${encodeURIComponent(list.id)}?version=${version.value}`,
              );
              if (current === versionRequest && details.isConnected) {
                preview.replaceChildren(content(result));
                versionName.textContent = domainVersion(
                  result.version,
                  result.latest_version,
                );
              }
            } catch (failure) {
              if (current === versionRequest && details.isConnected) {
                preview.replaceChildren();
                error.textContent = failure.message;
              }
            }
          });
          const publish = button(
            "Edit list",
            () => edit(list),
            "secondary text-xs",
          );
          publish.setAttribute("aria-label", `Edit ${list.name} domain list`);
          body.append(label, preview, error, publish);
          details.append(summary, body);
          return details;
        }),
      );
    } catch (error) {
      if (request === libraryRequest)
        $("domain-library-error").textContent = error.message;
    }
  }

  async function editor({
    source,
    legacy,
    onSave,
    title = "DNS allowlisting",
  }) {
    const requestPreview = (settings, extra = {}) =>
      api("/api/networking/dns-preview", "POST", {
        profile: source.id,
        revision: source.revision,
        settings,
        ...extra,
      });
    const [sharedLists, initial] = await Promise.all([
      api("/api/domain-lists"),
      requestPreview(source.dns),
    ]);
    const lists = sharedLists.map((item) => {
      const frozen = source.resolved_domain_lists.find(
        (snapshot) => snapshot.id === item.id,
      );
      return frozen
        ? {
            ...item,
            versions: [...new Set([...item.versions, frozen.version])].sort(
              (a, b) => b - a,
            ),
          }
        : item;
    });
    for (const frozen of source.resolved_domain_lists)
      if (!lists.some((item) => item.id === frozen.id))
        lists.push({
          ...frozen,
          versions: [frozen.version],
          latest_version: frozen.version,
          snapshot_only: true,
        });
    const root = node("div", undefined, "space-y-5");
    const panel = node("section", undefined, "panel space-y-5");
    const heading = node(
      "div",
      undefined,
      "flex flex-wrap items-center justify-between gap-3",
    );
    const status = node("span", "", "badge");
    status.id = "dns-status";
    heading.append(node("h2", title), status);
    const profileLink = node("a", source.name);
    profileLink.href = "#profiles";
    const profileName = note("Profile: ");
    profileName.append(
      profileLink,
      document.createTextNode(` · ${profileVersion(source.revision)}`),
    );
    panel.append(
      heading,
      profileName,
      note(
        "Saving publishes a profile version, not a cluster change. Review & apply the profile separately. DNS filtering is independent of TLS inspection, ports and other network rules.",
      ),
    );
    const form = node("form", undefined, "space-y-5");
    const fields = node(
      "fieldset",
      undefined,
      "min-w-0 space-y-5 border-0 p-0",
    );
    const enabledLabel = node(
      "label",
      "Enable DNS allowlisting",
      "checkbox-field",
    );
    const enabled = node("input");
    enabled.type = "checkbox";
    enabled.id = "dns-enabled";
    enabled.checked = source.dns.enabled;
    enabledLabel.prepend(enabled);
    fields.append(
      enabledLabel,
      note(
        "Off allows any DNS lookup only. It does not allow all traffic or bypass HTTPS/TLS, port or default-deny policies.",
      ),
    );
    const picker = node(
      "details",
      undefined,
      "domain-list-card dns-baseline-picker",
    );
    picker.id = "dns-baseline-picker";
    const pickerSummary = node("summary");
    const selection = node("span", undefined, "dns-baseline-summary");
    const selectedNames = node("span", "", "truncate text-slate-500");
    selectedNames.id = "dns-selected-lists";
    const selectedCount = node("span", "", "badge shrink-0");
    selectedCount.id = "dns-selected-count";
    selection.append(node("strong", "Baseline domain lists"), selectedNames);
    pickerSummary.append(selection, selectedCount);
    const choices = node("div", undefined, "mt-3");
    choices.setAttribute("role", "group");
    choices.setAttribute("aria-label", "Baseline domain lists");
    const controls = new Map();
    for (const list of lists) {
      const row = node("div", undefined, "dns-baseline-row");
      const label = node("label", list.name, "dns-baseline-check");
      const check = node("input");
      check.type = "checkbox";
      check.id = "dns-list-" + list.id;
      const selected = source.dns.baselines.find((item) => item.id === list.id);
      check.checked = Boolean(selected);
      label.prepend(check);
      const version = node("select", undefined, "dns-baseline-version");
      version.setAttribute("aria-label", `Version for ${list.name}`);
      if (!list.snapshot_only)
        version.append(
          new Option(`${profileVersion(list.version)} (latest)`, ""),
        );
      version.append(
        ...list.versions.map(
          (value) => new Option(`${profileVersion(value)} (pinned)`, value),
        ),
      );
      version.value = selected?.version ? String(selected.version) : "";
      version.disabled = !check.checked;
      const body = content(list);
      body.id = "dns-list-preview-" + list.id;
      body.classList.add("dns-baseline-content");
      body.hidden = true;
      const previewButton = button(
        `${list.domains.length} domains`,
        () => {
          body.hidden = !body.hidden;
          previewButton.setAttribute("aria-expanded", String(!body.hidden));
        },
        "dns-baseline-preview-button",
      );
      previewButton.setAttribute("aria-label", `Preview ${list.name} domains`);
      previewButton.setAttribute("aria-expanded", "false");
      previewButton.setAttribute("aria-controls", body.id);
      row.append(label, version, previewButton, body);
      choices.append(row);
      controls.set(list.id, {
        name: list.name,
        check,
        version,
        body,
        previewButton,
      });
      check.addEventListener("change", () => {
        version.disabled = !check.checked;
      });
    }
    const manage = node(
      "a",
      "Manage shared baseline lists",
      "text-xs font-medium",
    );
    manage.href = "#policies";
    picker.append(
      pickerSummary,
      choices,
      note(
        "Combine lists, follow latest or pin a version. Changes stay local until the profile is applied.",
      ),
      manage,
    );
    fields.append(picker);
    function renderSelection() {
      const selected = [...controls.values()].filter(
        (item) => item.check.checked,
      );
      selectedNames.textContent =
        selected.map((item) => item.name).join(" · ") || "None selected";
      selectedNames.title = selectedNames.textContent;
      selectedCount.textContent = `${selected.length} selected`;
    }
    renderSelection();
    const additionLabel = node("label", "Additional domains for this profile");
    const additions = node("textarea");
    additions.id = "dns-additional-domains";
    additions.rows = 5;
    additions.spellcheck = false;
    additions.value = source.dns.additional_domains.join("\n");
    additions.placeholder = "whatismyip.com\n*.example.com";
    additionLabel.append(additions);
    fields.append(
      additionLabel,
      note(
        "These additions belong only to this profile, not to the shared baseline lists. One name per line. *.test.com covers subdomains at any depth, including *.hello.test.com, but not the apex test.com. Broader patterns take precedence in the effective preview; original lists and additions are retained.",
      ),
    );
    if (legacy.configuration.revision > 0) {
      const retained = node("details", undefined, "notice space-y-3");
      retained.append(
        node("summary", "Existing cluster DNS draft"),
        note(
          "This older cluster-specific draft is preserved separately. Import its domains explicitly if you want them in this profile.",
        ),
        code((legacy.configuration_values.allowed_domains || []).join("\n")),
      );
      retained.append(
        button("Import saved domains as additions", () => {
          additions.value = [
            ...new Set([
              ...lines(additions.value),
              ...(legacy.configuration_values.allowed_domains || []),
            ]),
          ].join("\n");
          additions.dispatchEvent(new Event("input", { bubbles: true }));
        }),
      );
      fields.append(retained);
    }
    const error = node("div", "", "error");
    error.id = "dns-error";
    error.setAttribute("role", "alert");
    const save = node("button", "Save to profile");
    save.type = "submit";
    save.id = "dns-save";
    fields.append(error, save);
    form.append(fields);
    panel.append(form);
    const preview = node("section", undefined, "panel space-y-3");
    const summary = note("");
    summary.id = "dns-preview-summary";
    summary.setAttribute("role", "status");
    const effective = code("");
    effective.id = "dns-effective-domains";
    const redundant = node("ul", undefined, "space-y-1 text-xs text-slate-500");
    redundant.id = "dns-redundant";
    const resolved = note("");
    const native = node("details");
    const nativeCode = code("");
    native.append(
      node(
        "summary",
        "Cilium DNS-match preview",
        "text-xs font-medium text-indigo-600",
      ),
      note(
        "The app's recursive *. wildcard translates to Cilium 1.20.4 **. syntax. Native Cilium *. covers one label only. This shows profile configuration; cluster verification is separate.",
      ),
      nativeCode,
    );
    preview.append(
      node("h3", "Effective allowlist"),
      summary,
      resolved,
      effective,
      redundant,
      native,
    );
    const testForm = node("form", undefined, "flex flex-wrap items-end gap-3");
    const testLabel = node("label", "Test a domain", "min-w-0 flex-1");
    const testInput = node("input");
    testInput.id = "dns-test-domain";
    testInput.placeholder = "api.hello.test.com";
    testInput.required = true;
    testLabel.append(testInput);
    const testButton = node("button", "Test DNS match", "secondary");
    testButton.type = "submit";
    testForm.append(testLabel, testButton);
    const testResult = note("");
    testResult.id = "dns-test-result";
    testResult.setAttribute("role", "status");
    preview.append(
      testForm,
      testResult,
      note(
        "Matching is local; no DNS query or network request is sent to the tested domain. An allowed lookup does not prove that other network policies permit access.",
      ),
    );
    root.append(panel, preview);
    let previewRequest = 0,
      testRequest = 0,
      previewTimer = null;
    function settings() {
      return {
        matcher: source.dns.matcher,
        enabled: enabled.checked,
        baselines: [...controls]
          .filter(([, value]) => value.check.checked)
          .map(([id, value]) => ({
            id,
            version: value.version.value ? Number(value.version.value) : null,
          })),
        additional_domains: lines(additions.value),
      };
    }
    const settingsKey = (value) =>
      JSON.stringify({
        ...value,
        baselines: [...value.baselines].sort((a, b) =>
          a.id.localeCompare(b.id),
        ),
      });
    const savedSettings = settingsKey(source.dns);
    const changed = () => settingsKey(settings()) !== savedSettings;
    function paint(result) {
      const unsaved = changed();
      status.textContent =
        (result.settings.enabled ? "On" : "Off") +
        (unsaved ? " · unsaved" : "");
      status.className = "badge" + (unsaved ? " draft" : "");
      save.disabled = !unsaved;
      testButton.disabled = false;
      preview.setAttribute("aria-busy", "false");
      summary.textContent = [
        result.settings.enabled
          ? `${result.domains.length} effective patterns · ${result.redundant.length} redundant entries`
          : "DNS filtering off · all DNS names allowed",
        unsaved
          ? "unsaved changes"
          : `${source.name} ${profileVersion(source.revision)}`,
      ].join(" · ");
      effective.textContent = result.settings.enabled
        ? result.domains.join("\n")
        : "All DNS names allowed. Other network rules remain unchanged.";
      redundant.replaceChildren(
        ...result.redundant.map((item) =>
          node("li", `${item.domain} covered by ${item.covered_by}`),
        ),
      );
      resolved.textContent = result.baselines
        .map((item) => `${item.name} ${profileVersion(item.version)}`)
        .join(" · ");
      nativeCode.textContent = JSON.stringify(result.dns_rules, null, 2);
      for (const list of result.baselines) {
        const control = controls.get(list.id);
        control.body.replaceChildren(content(list));
        control.previewButton.textContent = `${list.domains.length} domains`;
      }
    }
    function refreshPreview() {
      const request = ++previewRequest;
      clearTimeout(previewTimer);
      renderSelection();
      testRequest++;
      testResult.textContent = "";
      error.textContent = "";
      if (!changed()) {
        paint(initial);
        return;
      }
      save.disabled = true;
      testButton.disabled = true;
      preview.setAttribute("aria-busy", "true");
      summary.textContent = "Updating preview...";
      effective.textContent = "Updating allowlist...";
      redundant.replaceChildren();
      resolved.textContent = "";
      nativeCode.textContent = "";
      status.textContent = enabled.checked ? "On · unsaved" : "Off · unsaved";
      status.className = "badge draft";
      previewTimer = setTimeout(async () => {
        if (!root.isConnected) return;
        try {
          const result = await requestPreview(settings());
          if (request === previewRequest && root.isConnected) paint(result);
        } catch (failure) {
          if (request === previewRequest && root.isConnected) {
            preview.setAttribute("aria-busy", "false");
            summary.textContent = "Preview unavailable.";
            effective.textContent =
              "Unable to display the effective allowlist.";
            error.textContent = failure.message;
          }
        }
      }, 150);
    }
    form.addEventListener("input", refreshPreview);
    form.addEventListener("change", (event) => {
      if (event.target.matches("select, input[type=checkbox]"))
        refreshPreview();
    });
    testInput.addEventListener("input", () => {
      testRequest++;
      testResult.textContent = "";
    });
    testForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const request = ++testRequest;
      testResult.textContent = "Testing...";
      try {
        const result = await requestPreview(settings(), {
          test_domain: testInput.value,
        });
        if (request !== testRequest || !root.isConnected) return;
        testResult.textContent = result.test.allowed
          ? `Allowed by DNS filter${result.test.matched_by ? `: ${result.test.matched_by}` : " (filter off)"}. Other network rules still apply.`
          : "Blocked by this DNS filter.";
      } catch (failure) {
        if (request === testRequest && root.isConnected)
          testResult.textContent = failure.message;
      }
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      fields.disabled = true;
      error.textContent = "";
      try {
        if (await onSave(settings(), source))
          notify(
            "DNS settings published to profile. No cluster policy changed.",
          );
      } catch (failure) {
        error.textContent = failure.message;
      } finally {
        fields.disabled = false;
      }
    });
    paint(initial);
    return root;
  }

  $("new-domain-list").addEventListener("click", () => edit());
  $("domain-list-dialog").addEventListener("cancel", (event) => {
    if (publishing) event.preventDefault();
  });
  $("domain-list-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (publishing) return;
    publishing = true;
    $("domain-list-fields").disabled = true;
    $("domain-list-error").textContent = "";
    try {
      const value = {
        name: $("domain-list-name").value,
        description: $("domain-list-description").value,
        domains: lines($("domain-list-domains").value),
        references: lines($("domain-list-references").value),
        revision: editing?.version || 0,
      };
      const result = await api(
        editing
          ? `/api/domain-lists/${encodeURIComponent(editing.id)}`
          : "/api/domain-lists",
        editing ? "PUT" : "POST",
        value,
      );
      $("domain-list-dialog").close();
      await onPublished();
      await refreshLibrary();
      notify(
        `${result.name} ${profileVersion(result.version)} published. Existing versions and running clusters are unchanged.`,
      );
    } catch (error) {
      $("domain-list-error").textContent = error.message;
    } finally {
      publishing = false;
      $("domain-list-fields").disabled = false;
    }
  });
  return { refreshLibrary, editor };
}
