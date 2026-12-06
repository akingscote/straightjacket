export function createWorkloads({
  prefix = "toolbox",
  podspec = "ubuntu-toolbox",
  request,
  getConnection,
  confirm,
  runJob,
  onCreated,
  onNamespaceCreated,
  notify,
  connect,
  discover,
}) {
  const $ = (name) => document.getElementById(`${prefix}-${name}`);
  const isLibrary = podspec === "library";
  const createNamespaceValue = "__create_namespace__";
  let version = 0,
    entry = null,
    namespaceTemplate = "",
    reviewing = false,
    reviewLabel = "Reviewing...",
    createdTarget = null;
  const form = $("form");
  async function connectSelected(resumeReview = false) {
    if (reviewing) return;
    const selected = entry;
    const draft = value();
    let resume = false;
    reviewing = true;
    reviewLabel = "Connecting...";
    namespaceControls();
    $("dialog").close();
    try {
      const connected = await connect();
      if (connected && getConnection() && selected && entry === selected) {
        if (draft.create_namespace) {
          $("namespace").value = createNamespaceValue;
          $("namespace-name").value = draft.namespace;
        } else if (draft.namespace || resumeReview) {
          $("namespace").value = draft.namespace;
        }
        open(selected);
        resume = resumeReview;
      }
    } catch (error) {
      notify("Connection failed: " + error.message);
    } finally {
      reviewing = false;
      namespaceControls();
    }
    if (resume) form.requestSubmit();
  }
  $("connect")?.addEventListener("click", () => connectSelected());
  $("discover")?.addEventListener("click", async () => {
    $("dialog").close();
    await discover();
  });
  $("dialog")?.addEventListener("close", () => {
    version++;
  });
  function value() {
    return {
      template: podspec,
      namespace: newNamespace()
        ? $("namespace-name").value.trim()
        : $("namespace").value,
      ...(isLibrary ? { create_namespace: newNamespace() } : {}),
      name: $("name").value.trim(),
      ...(isLibrary ? { library_id: entry.id, revision: entry.revision } : {}),
    };
  }
  function newNamespace() {
    return isLibrary && $("namespace").value === createNamespaceValue;
  }
  function namespaceSelected() {
    return newNamespace()
      ? Boolean($("namespace-name").value.trim()) &&
          $("namespace-name").checkValidity()
      : Boolean($("namespace").value);
  }
  function createdHere() {
    if (!createdTarget || !getConnection() || (isLibrary && !entry))
      return false;
    const target = value();
    return (
      createdTarget.connection === getConnection().id &&
      createdTarget.namespace === target.namespace &&
      createdTarget.base_name === target.name &&
      (!isLibrary ||
        (createdTarget.library_id === target.library_id &&
          createdTarget.revision === target.revision))
    );
  }
  function namespaceControls() {
    const creating = isLibrary && $("namespace").value === createNamespaceValue;
    if (isLibrary) {
      for (const option of $("namespace").options)
        option.disabled =
          Boolean(entry?.is_bundle) && option.value !== createNamespaceValue;
      $("namespace-new").hidden = !creating;
      $("namespace-name").disabled = !creating;
      $("namespace-connection-note").hidden = Boolean(getConnection());
    }
    $("review").disabled =
      reviewing ||
      (!isLibrary && createdHere()) ||
      (isLibrary ? !entry : !getConnection() || !namespaceSelected());
    $("review").textContent = reviewing
      ? reviewLabel
      : createdHere()
        ? isLibrary
          ? `Deploy another ${entry.pod_name}`
          : "Pod created"
        : isLibrary
          ? `Review & deploy ${entry?.pod_name || "Pod"}`
          : "Review & deploy toolbox";
    $("preview").disabled =
      !getConnection() || (isLibrary ? !entry : !namespaceSelected());
    if (isLibrary) {
      $("prerequisites").textContent = !getConnection()
        ? "Review & deploy will connect the selected cluster first. Use Get clusters if you have not selected one."
        : !namespaceSelected()
          ? "Select an existing namespace or enter a valid new namespace name."
          : "";
      $("prerequisites").hidden = !$("prerequisites").textContent;
    }
  }
  function open(selected) {
    entry = selected;
    namespaceTemplate = "";
    $("name").value = selected.pod_name;
    if (selected.is_bundle) $("namespace").value = createNamespaceValue;
    clear();
    $("title").textContent = `Deploy ${selected.name}`;
    $("file").textContent = selected.deployment_path;
    $("download").href =
      `/api/library/${encodeURIComponent(selected.id)}/manifest?revision=${selected.revision}&deployment=true`;
    $("target").textContent = getConnection()
      ? `Cluster context: ${getConnection().context}`
      : "No cluster is connected. Connect the selected cluster, or close this dialog and use Get clusters in the navbar.";
    $("connect").hidden = Boolean(getConnection());
    $("discover").hidden = Boolean(getConnection());
    namespaceControls();
    showPreview({
      yaml: selected.deployment_yaml,
      command: selected.command_template,
      templated: true,
    });
    $("dialog").showModal();
    if (getConnection())
      template().catch((error) => {
        $("error").textContent = error.message;
      });
    else
      $("status").textContent = getConnection()
        ? "Choose an existing namespace or create a restricted namespace below."
        : "Viewing this local file does not require a cluster. Deployment does.";
  }
  function showPreview(result) {
    $("yaml").textContent = result.yaml;
    $("copy").disabled = false;
    if ($("command")) {
      showCommand(result.command || "", Boolean(result.templated));
    }
  }
  function showCommand(command, templated) {
    if (!$("command")) return;
    const ready = Boolean(command) && !templated;
    $("command").textContent = ready ? command : "";
    $("copy-command").disabled = !ready;
    $("copy-command").textContent = "Copy deploy command";
    $("command-title").textContent = "Ready-to-paste deploy command";
    $("command-note").textContent = ready
      ? "Ready to paste in a terminal on this machine. Cluster credentials, context and namespace are filled automatically; explicit targeting prevents writes to your terminal's current cluster. Requires mise and valid credentials. Copying does not execute it."
      : "Connect the selected cluster and choose a namespace to generate a complete command. No parameters need to be filled in manually.";
  }
  function clear() {
    version++;
    $("yaml").textContent = "";
    $("copy").disabled = true;
    showCommand(
      isLibrary ? namespaceTemplate || entry?.command_template || "" : "",
      true,
    );
    $("error").textContent = "";
    $("status").textContent = createdHere()
      ? `Created ${createdTarget.namespace}/${createdTarget.name}. Readiness is checked separately.`
      : "Nothing deployed. Review checks the requested resources before confirmation.";
  }
  form.addEventListener("input", (event) => {
    clear();
    namespaceControls();
    if (
      isLibrary &&
      event.target === $("namespace-name") &&
      getConnection() &&
      namespaceSelected()
    )
      template().catch((error) => {
        $("error").textContent = error.message;
      });
  });
  $("namespace").addEventListener("change", () => {
    if (!isLibrary || !entry) return;
    namespaceControls();
    if ($("namespace").value === createNamespaceValue)
      $("namespace-name").focus();
    template().catch((error) => {
      $("error").textContent = error.message;
    });
  });
  $("namespace-name")?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      $("review").click();
    }
  });
  $("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("yaml").textContent);
      notify("Copied the Pod YAML; nothing was applied.");
    } catch (error) {
      $("error").textContent = error.message;
    }
  });
  $("copy-command")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("command").textContent);
      notify(
        "Copied the command. Replace any <PLACEHOLDER> before running; nothing was executed.",
      );
    } catch (error) {
      $("error").textContent = error.message;
    }
  });
  async function template(show = false) {
    const connection = getConnection(),
      current = version;
    if (isLibrary && (!connection || !namespaceSelected())) {
      const result = connection
        ? await request(
            `/connections/${encodeURIComponent(connection.id)}/library/${encodeURIComponent(entry.id)}/command?revision=${entry.revision}`,
          )
        : { command: entry.command_template };
      if (current !== version || getConnection()?.id !== connection?.id) return;
      namespaceTemplate = result.command;
      showPreview({
        yaml: entry.deployment_yaml,
        command: result.command,
        templated: true,
      });
      if (show) $("spec").open = true;
      return;
    }
    if (!connection) throw new Error("Connect a cluster first.");
    const result = await request(
      `/connections/${encodeURIComponent(connection.id)}/toolbox/template`,
      "POST",
      value(),
    );
    if (version !== current || getConnection()?.id !== connection.id) return;
    showPreview(result);
    if (show) $("spec").open = true;
  }
  $("preview").addEventListener("click", () => {
    if (!namespaceSelected() || form.reportValidity())
      template(true).catch((error) => {
        $("error").textContent = error.message;
      });
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (reviewing || (!isLibrary && createdHere())) return;
    const connection = getConnection(),
      current = version;
    if (!connection) {
      if (isLibrary) await connectSelected(true);
      else $("error").textContent = "Connect a cluster first.";
      return;
    }
    if (!namespaceSelected()) {
      $("error").textContent =
        "Select an existing namespace or enter a valid new namespace name.";
      form.reportValidity();
      return;
    }
    if (!form.reportValidity()) return;
    const path = `/connections/${encodeURIComponent(connection.id)}/toolbox`;
    const submitted = value();
    const unchanged = () =>
      current === version && getConnection()?.id === connection.id;
    let created = false;
    reviewing = true;
    reviewLabel = "Reviewing...";
    namespaceControls();
    $("error").textContent = "";
    $("status").textContent = "Checking prerequisites and admission...";
    try {
      const plan = await runJob(path + "/plan", submitted);
      if (!unchanged()) return;
      showPreview(plan);
      $("status").textContent = plan.create_namespace
        ? "Review creates the namespace and workload resources together. Admission runs after the namespace exists."
        : "Dry-run passed. No Pod exists until you confirm creation.";
      if (
        !(await confirm(
          isLibrary
            ? `Deploy ${entry.name}?`
            : "Deploy Ubuntu development toolbox?",
          [`Target: ${plan.context} · ${plan.server}`, plan.warning],
          {
            details:
              (plan.namespace_yaml
                ? "NEW NAMESPACE (DRY-RUN):\n" + plan.namespace_yaml + "\n"
                : "") +
              "SUBMITTED RESOURCES:\n" +
              plan.yaml +
              (plan.admitted_yaml
                ? "\nSERVER-SIDE DRY-RUN:\n" + plan.admitted_yaml
                : "\nResource server-side dry-run is deferred until the new namespace exists."),
          },
        ))
      )
        return;
      if (!unchanged())
        throw new Error("Cluster or Pod selection changed; review again.");
      reviewLabel = "Deploying...";
      namespaceControls();
      const result = await runJob(path + "/apply", {
        plan: plan.id,
        confirmed: true,
      });
      created = true;
      createdTarget = {
        connection: connection.id,
        namespace: result.namespace,
        name: result.name,
        base_name: submitted.name,
        library_id: submitted.library_id,
        revision: submitted.revision,
      };
      namespaceControls();
      notify(
        `Created ${result.namespace}/${result.name} on ${plan.context}. Readiness is checked separately.`,
      );
      if (!unchanged()) return;
      if (result.namespace_created) await onNamespaceCreated(result.namespace);
      $("status").textContent = result.is_bundle
        ? `Created ${result.resources_created.length} resources in ${result.namespace}. Refresh resources to check scheduling and image pulls; creation does not prove readiness.`
        : `Created ${result.namespace}/${result.name}. Refresh resources to follow scheduling/image pull; select the Pod for shell and guest capture actions.`;
      await onCreated(result);
    } catch (error) {
      if (unchanged()) {
        if (error.result?.namespace_created) {
          try {
            await onNamespaceCreated(error.result.namespace);
          } catch (refreshError) {
            error.message +=
              " Namespace selection refresh failed: " + refreshError.message;
          }
        }
        $("error").textContent = error.message;
        $("status").textContent = error.result?.namespace_created
          ? `Namespace ${error.result.namespace} remains. Pod deployment did not complete; no rollback was attempted.`
          : created
            ? "The Pod was created, but loading its details failed. Use Refresh resources; do not redeploy."
            : "Operation did not complete. Check the Pod list before retrying; completed writes are not rolled back.";
      } else notify(error.message);
    } finally {
      reviewing = false;
      namespaceControls();
    }
  });
  return {
    open,
    invalidate(id) {
      if (entry?.id === id) {
        createdTarget = null;
        entry = null;
        namespaceTemplate = "";
        clear();
        $("dialog").close();
      }
    },
    async namespaces(names, selected = null) {
      clear();
      const current = $("namespace").value;
      const allowed = names.filter(
        (name) => !getConnection()?.system_namespaces.includes(name),
      );
      $("namespace").replaceChildren(
        ...allowed.map((name) => new Option(name, name)),
        ...(isLibrary
          ? [new Option("Create new namespace...", createNamespaceValue)]
          : []),
      );
      $("namespace").value =
        allowed.includes(selected) && !entry?.is_bundle
          ? selected
          : entry?.is_bundle
            ? createNamespaceValue
            : isLibrary && current === createNamespaceValue
              ? createNamespaceValue
              : allowed.includes(current)
                ? current
                : allowed.includes("workloads")
                  ? "workloads"
                  : allowed[0] || (isLibrary ? createNamespaceValue : "");
      namespaceControls();
      if (selected && entry?.is_bundle) {
        $("namespace-name").value = "";
        clear();
      } else if (selected && isLibrary && entry) await template();
      if (allowed.length && !isLibrary)
        template().catch((error) => {
          $("error").textContent = error.message;
        });
      else if (!allowed.length)
        $("status").textContent = isLibrary
          ? "No workload namespace exists. Use Create new namespace below."
          : "No workload namespace exists. Create a restricted namespace through your deployment workflow first.";
    },
    reset() {
      createdTarget = null;
      namespaceTemplate = "";
      clear();
      $("dialog")?.close();
      const creating = $("namespace").value === createNamespaceValue;
      $("namespace").replaceChildren(
        ...(isLibrary
          ? [
              new Option("Select a namespace", ""),
              new Option("Create new namespace...", createNamespaceValue),
            ]
          : []),
      );
      if (isLibrary && creating) $("namespace").value = createNamespaceValue;
      $("review").disabled = true;
      $("preview").disabled = true;
      if (isLibrary) $("namespace-new").hidden = true;
      $("status").textContent = "Connect a cluster to prepare its example Pod.";
    },
  };
}
