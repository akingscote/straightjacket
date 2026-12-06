const $ = (id) => document.getElementById(id);
const services = ["grafana", "flink"];
const names = { grafana: "Grafana", flink: "Flink" };

export function createProcessingInterfaces({ request, notify, connectEngine }) {
  let connection = null,
    visible = false,
    epoch = 0,
    timer = null,
    certificateURL = null,
    selectedService = null;
  const records = new Map(),
    pending = new Map(),
    openingWindows = new Map(),
    dialog = $("processing-open-dialog");
  function paint() {
    for (const service of services) {
      const record = records.get(service);
      const connected = record?.state === "connected";
      $(`${service}-connect`).hidden = connected;
      $(`${service}-connect`).disabled = pending.has(service);
      $(`${service}-disconnect`).hidden = !connected;
      $(`${service}-disconnect`).disabled = pending.has(service);
      const link = $(`${service}-open`);
      link.hidden = !connected;
      if (connected) link.href = record.url;
      else link.removeAttribute("href");
      $(`${service}-state`).textContent = pending.has(service)
        ? pending.get(service)
        : connected
          ? `Available until ${new Date(record.expires_at).toLocaleTimeString()}`
          : record?.message || "Opens in a new tab.";
    }
    if (certificateURL) URL.revokeObjectURL(certificateURL);
    certificateURL = null;
    const ca = records.get("grafana");
    $("grafana-ca").hidden = !(ca?.state === "connected" && ca.public_ca);
    $("grafana-ca").removeAttribute("href");
    if (!$("grafana-ca").hidden) {
      certificateURL = URL.createObjectURL(
        new Blob([ca.public_ca], { type: "application/x-x509-ca-cert" }),
      );
      $("grafana-ca").href = certificateURL;
    }
  }
  async function closeAll() {
    const identifier = connection?.id;
    const active = [...records.values()].filter(
      (record) => record?.state === "connected",
    );
    epoch++;
    dialog.close();
    selectedService = null;
    for (const popup of openingWindows.values()) popup.close();
    openingWindows.clear();
    clearTimeout(timer);
    timer = null;
    records.clear();
    pending.clear();
    paint();
    if (identifier)
      await Promise.all(
        active.map(async (record) => {
          try {
            await request(identifier, "DELETE", record.service, {
              tunnel: record.id,
            });
          } catch (error) {
            notify(
              `Could not confirm ${record.service} tunnel cleanup: ${error.message}`,
            );
          }
        }),
      );
  }
  function schedule() {
    clearTimeout(timer);
    if (
      visible &&
      [...records.values()].some((record) => record?.state === "connected")
    )
      timer = setTimeout(poll, 5000);
  }
  async function poll() {
    const version = epoch,
      identifier = connection?.id;
    if (!visible || !identifier) return;
    try {
      const values = await request(identifier);
      if (version !== epoch) return;
      for (const service of services) {
        if (!pending.has(service))
          records.set(
            service,
            values.find((value) => value.service === service),
          );
      }
      paint();
      schedule();
    } catch (error) {
      if (version !== epoch) return;
      $("interfaces-state").textContent =
        `Dashboard connection lost: ${error.message}`;
      await closeAll();
    }
  }
  function showOpen(service) {
    selectedService = service;
    $("processing-open-title").textContent = `Open ${names[service]}`;
    $("processing-open-confirm").textContent = `Open ${names[service]}`;
    $("processing-open-setup").hidden = Boolean(connection?.fresh);
    $("processing-open-access").hidden = !connection?.fresh;
    $("processing-open-target").textContent =
      `Selected cluster: ${$("selected-cluster-name").textContent}.`;
    $("processing-open-connect-selected").disabled =
      $("engine-connect").disabled;
    $("processing-open-admin-field").hidden = service !== "flink";
    $("processing-open-admin").checked = false;
    $("processing-open-confirm").disabled = service === "flink";
    dialog.showModal();
  }
  async function connect(service, popup) {
    if (!connection?.fresh || !visible) {
      popup?.close();
      $(`${service}-state`).textContent =
        "Choose and connect the processing cluster first.";
      return;
    }
    const version = epoch,
      identifier = connection.id;
    pending.set(service, `Opening ${names[service]}...`);
    if (popup) openingWindows.set(service, popup);
    $("interfaces-state").textContent = "";
    paint();
    try {
      const result = await request(identifier, "POST", service, {
        acknowledge_loopback: true,
        acknowledge_admin: service === "flink",
      });
      if (version !== epoch) {
        popup?.close();
        await request(identifier, "DELETE", service, { tunnel: result.id });
        return;
      }
      const expected =
        service === "grafana"
          ? /^https:\/\/127\.0\.0\.1:\d+\/$/
          : /^http:\/\/127\.0\.0\.1:\d+\/$/;
      if (result.state !== "connected" || !expected.test(result.url))
        throw new Error("The dashboard did not return a local connection.");
      records.set(service, result);
      if (popup && !popup.closed) popup.location.replace(result.url);
      else
        $("interfaces-state").textContent =
          `${names[service]} is ready. Use its Open link if your browser blocked the new tab.`;
    } catch (error) {
      popup?.close();
      if (version !== epoch) {
        notify(`Dashboard connection cleanup: ${error.message}`);
        return;
      }
      records.set(service, {
        state: "error",
        message: `Couldn't open ${names[service]}: ${error.message}`,
      });
    } finally {
      if (version === epoch) {
        pending.delete(service);
        openingWindows.delete(service);
        paint();
        schedule();
      }
    }
  }
  async function disconnect(service) {
    const version = epoch,
      identifier = connection?.id,
      record = records.get(service);
    if (!identifier || !record?.id) return;
    pending.set(service, "Closing dashboard access...");
    records.delete(service);
    paint();
    try {
      await request(identifier, "DELETE", service, { tunnel: record.id });
    } catch (error) {
      if (version === epoch)
        records.set(service, {
          state: "error",
          message: `Cleanup failed: ${error.message}`,
        });
    } finally {
      if (version === epoch) {
        pending.delete(service);
        paint();
        schedule();
      }
    }
  }
  for (const service of services) {
    $(`${service}-connect`).addEventListener("click", () => showOpen(service));
    $(`${service}-disconnect`).addEventListener("click", () =>
      disconnect(service),
    );
  }
  $("processing-open-connect-selected").addEventListener("click", async () => {
    const service = selectedService;
    dialog.close();
    if (await connectEngine()) showOpen(service);
  });
  $("processing-open-admin").addEventListener("change", () => {
    $("processing-open-confirm").disabled =
      selectedService === "flink" && !$("processing-open-admin").checked;
  });
  $("processing-open-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const service = selectedService;
    if (
      !service ||
      !connection?.fresh ||
      (service === "flink" && !$("processing-open-admin").checked)
    )
      return;
    dialog.close();
    const popup = window.open("about:blank", "_blank");
    if (popup) {
      popup.opener = null;
      popup.document.title = `Opening ${names[service]}`;
      const message = popup.document.createElement("p");
      message.textContent = `Opening ${names[service]} from the processing cluster...`;
      popup.document.body.append(message);
    }
    connect(service, popup);
  });
  paint();
  return {
    connectionChanged(value) {
      if (value?.id !== connection?.id || !value?.fresh) {
        closeAll();
        $("interfaces-state").textContent = "";
      }
      connection = value;
      paint();
    },
    setVisible(value) {
      if (!value && visible) closeAll();
      visible = value;
    },
  };
}
