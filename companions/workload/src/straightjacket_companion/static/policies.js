const $ = (id) => document.getElementById(id);

export function createPolicyWorkbench({
  request,
  getConnection,
  confirm,
  runJob,
  notify,
}) {
  const form = $("network-bundle-form");
  function target(prefix) {
    return {
      namespace: $(`network-${prefix}-namespace`).value.trim(),
      labels: $(`network-${prefix}-labels`).value.trim(),
    };
  }
  function tls(prefix) {
    return {
      server_names: $(`network-${prefix}-names`)
        .value.split(/[\s,]+/)
        .filter(Boolean),
      terminating_secret: $(`network-${prefix}-terminating`).value.trim(),
      upstream_secret: $(`network-${prefix}-upstream`).value.trim(),
    };
  }
  function update() {
    $("network-pair-fields").disabled = !$("network-pair-enabled").checked;
    $("network-pair-tls-fields").disabled =
      !$("network-pair-enabled").checked ||
      !$("network-pair-inspection").checked;
    $("network-egress-fields").disabled = !$("network-egress-enabled").checked;
    $("network-bundle-yaml").textContent = "";
    $("network-bundle-status").textContent =
      "Changes are not applied until reviewed and confirmed.";
  }
  form.addEventListener("input", update);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    $("network-bundle-error").textContent = "";
    const connection = getConnection();
    if (!connection) {
      $("network-bundle-error").textContent = "Connect a cluster first.";
      return;
    }
    const button = $("network-bundle-review");
    button.disabled = true;
    const path = `/connections/${encodeURIComponent(connection.id)}/network`;
    try {
      const value = {
        name: $("network-bundle-name").value.trim(),
        source: target("source"),
        destination: $("network-pair-enabled").checked
          ? target("destination")
          : null,
        pair_protocol: $("network-pair-protocol").value,
        pair_ports: $("network-pair-ports")
          .value.split(/[\s,]+/)
          .filter(Boolean),
        pair_tls:
          $("network-pair-enabled").checked &&
          $("network-pair-inspection").checked
            ? tls("pair")
            : null,
        egress_tls: $("network-egress-enabled").checked ? tls("egress") : null,
        detail: $("network-view-detail").value,
        minimum_severity: $("network-view-severity").value,
      };
      $("network-bundle-status").textContent =
        "Checking selectors and running Kubernetes server-side dry-run...";
      const plan = await request(path + "/plan", "POST", value);
      if (getConnection()?.id !== connection.id) return;
      $("network-bundle-yaml").textContent = plan.yaml;
      $("network-bundle-status").textContent =
        "Server-side dry-run passed. Review the exact policy bundle.";
      if (
        !(await confirm(
          "Apply scoped Cilium policies?",
          [
            `Target: ${plan.context}. Matched Pods: ${JSON.stringify(plan.matched_pods)}`,
            plan.warning,
            "This changes the cluster network boundary now. Existing traffic may be interrupted. It does not restart Pods or nodes.",
          ],
          {
            details:
              (plan.previous_yaml
                ? "CURRENT:\n" + plan.previous_yaml + "\nPROPOSED:\n"
                : "") + plan.yaml,
          },
        ))
      )
        return;
      if (getConnection()?.id !== connection.id)
        throw new Error("Cluster selection changed; review again.");
      const result = await runJob(path + "/apply", {
        plan: plan.id,
        acknowledge_network_change: true,
      });
      if (getConnection()?.id !== connection.id) return;
      $("network-bundle-status").textContent =
        `Written to Kubernetes: ${result.applied.join(", ")}. Verify traffic separately; persistence is not proof of enforcement.`;
      notify("Reviewed Cilium policy bundle written to the selected cluster.");
    } catch (error) {
      $("network-bundle-error").textContent = error.message;
      $("network-bundle-status").textContent =
        "The operation did not complete. Review any partial writes in operation progress.";
    } finally {
      button.disabled = false;
    }
  });
  update();
  return {
    reset() {
      $("network-bundle-yaml").textContent = "";
      $("network-bundle-error").textContent = "";
      $("network-bundle-status").textContent =
        "Connect and review a policy bundle for this cluster.";
    },
  };
}
