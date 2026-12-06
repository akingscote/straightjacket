import { createProcessing } from "./processing.js";
import { createProcessingInterfaces } from "./processing-interfaces.js";

const $ = (id) => document.getElementById(id);
let tab = sessionStorage.getItem("straightjacket-processing-tab");
if (!tab) {
  tab = crypto.randomUUID();
  sessionStorage.setItem("straightjacket-processing-tab", tab);
}
let connection = null,
  connecting = false,
  timer = null,
  generation = 0;
const headers = { "Content-Type": "application/json", "X-Processing-Tab": tab };
function notify(message) {
  $("console-error").textContent = message;
}
function closeCompanionMenu(restoreFocus = false) {
  $("companion-menu").hidden = true;
  $("companion-menu-trigger").setAttribute("aria-expanded", "false");
  if (restoreFocus) $("companion-menu-trigger").focus();
}
function openCompanionMenu() {
  $("companion-menu").hidden = false;
  $("companion-menu-trigger").setAttribute("aria-expanded", "true");
  $("companion-menu").querySelector('[role="menuitem"]').focus();
}
async function request(path, method = "GET", data, signal) {
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetch("/api" + path, {
      method,
      headers,
      body: data === undefined ? undefined : JSON.stringify(data),
      signal: signal
        ? AbortSignal.any([signal, controller.signal])
        : controller.signal,
    });
    if (response.status === 204) return null;
    const value = await response.json();
    if (!response.ok)
      throw new Error(
        typeof value.detail === "string"
          ? value.detail
          : "Engine request failed.",
      );
    return value;
  } finally {
    clearTimeout(deadline);
  }
}
function changed(value) {
  connection = value;
  overview.connectionChanged(value);
  interfaces.connectionChanged(value);
  $("engine-disconnect").hidden = !value;
  $("engine-connect").hidden = Boolean(value);
  const networking = value?.networking;
  $("network-readiness").textContent = !value
    ? "Network platform readiness has not been checked."
    : networking?.state === "ready"
      ? "Calico platform controllers are ready. Traffic tests, not readiness alone, verify network-policy enforcement."
      : `Network platform ${networking?.state || "unknown"}: ${
          (networking?.controllers || [])
            .filter((item) => item.state !== "ready")
            .map((item) => `${item.namespace}/${item.name} (${item.state})`)
            .join(", ") || "controller checks completed"
        }. ${networking?.api_egress?.state !== "ready" ? networking?.api_egress?.detail || "" : ""}
        Engine counts and dashboard access do not prove working network isolation.`;
}
async function disconnect() {
  generation++;
  clearTimeout(timer);
  const previous = connection;
  changed(null);
  $("engine-state").textContent =
    "Disconnected; engine services are unchanged.";
  if (previous)
    await request("/connections/" + encodeURIComponent(previous.id), "DELETE");
}
async function connect() {
  if (connecting) return false;
  const version = ++generation;
  connecting = true;
  $("engine-connect").disabled = true;
  notify("");
  try {
    clearTimeout(timer);
    changed(null);
    $("engine-state").textContent =
      "Verifying the configured processing engine...";
    const value = await request("/connections", "POST", {});
    if (version !== generation) {
      await request("/connections/" + encodeURIComponent(value.id), "DELETE");
      return false;
    }
    changed(value);
    $("engine-state").textContent = "Processing engine connected";
    timer = setTimeout(refreshConnection, 20000);
    return true;
  } catch (error) {
    notify(error.message);
    $("engine-state").textContent =
      "Engine unavailable — retry after resolving the error.";
    return false;
  } finally {
    connecting = false;
    $("engine-connect").disabled = false;
  }
}
async function refreshConnection() {
  if (!connection) return;
  const current = connection,
    version = generation;
  try {
    const value = await request(
      "/connections/" + encodeURIComponent(current.id),
    );
    if (version !== generation) return;
    changed(value);
    timer = setTimeout(refreshConnection, 20000);
  } catch (error) {
    if (version !== generation) return;
    changed(null);
    $("engine-state").textContent = "Engine connection lost";
    notify(error.message);
  }
}
const overview = createProcessing({
  read: (signal) =>
    request(
      "/connections/" + encodeURIComponent(connection.id) + "/processing",
      "POST",
      { acknowledge_loopback: true },
      signal,
    ),
});
const interfaces = createProcessingInterfaces({
  notify,
  connectEngine: connect,
  request: (identifier, method = "GET", service = "", data) =>
    request(
      "/connections/" +
        encodeURIComponent(identifier) +
        "/processing/interfaces" +
        (service ? "/" + encodeURIComponent(service) : "") +
        (method === "DELETE"
          ? "?tunnel=" + encodeURIComponent(data.tunnel)
          : ""),
      method,
      method === "DELETE" ? undefined : data,
    ),
});
overview.setVisible(true);
interfaces.setVisible(true);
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
for (const name of ["click", "focusin"]) {
  document.addEventListener(name, (event) => {
    if (!$("companion-switcher").contains(event.target)) closeCompanionMenu();
  });
}
$("engine-connect").addEventListener("click", connect);
$("engine-disconnect").addEventListener("click", () =>
  disconnect().catch((error) => notify(error.message)),
);
document
  .querySelectorAll("[data-close]")
  .forEach((button) =>
    button.addEventListener("click", () => $(button.dataset.close).close()),
  );
window.addEventListener("pagehide", () => {
  fetch("/api/release", { method: "POST", headers, keepalive: true }).catch(
    (error) =>
      console.warn(
        "Could not confirm console cleanup; bounded server expiry still applies.",
        error.message,
      ),
  );
});
request("/target")
  .then((target) => {
    $("selected-cluster-name").textContent = target.name;
    return connect();
  })
  .catch((error) => notify(error.message));
