export async function clusterRequest(
  path,
  { tab, method = "GET", data, signal, timeout = 30000 },
) {
  const controller = new AbortController();
  const abort = () => controller.abort(signal.reason);
  if (signal?.aborted) abort();
  else signal?.addEventListener("abort", abort, { once: true });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeout);
  try {
    const response = await fetch("/api/live" + path, {
      method,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", "X-Companion-Tab": tab },
      body: data === undefined ? undefined : JSON.stringify(data),
      cache: "no-store",
    });
    if (response.status === 204) return null;
    const type = response.headers.get("content-type") || "";
    if (!type.includes("application/json"))
      throw new Error(
        `The companion returned HTTP ${response.status} without JSON. Check its terminal and retry.`,
      );
    const body = await response.json();
    if (!response.ok) {
      const message = Array.isArray(body.detail)
        ? body.detail.map((item) => item.msg).join("\n")
        : body.detail;
      const failure = new Error(
        message || `Cluster request failed (${response.status}).`,
      );
      failure.refreshCredentials = body.refresh_credentials;
      throw failure;
    }
    return body;
  } catch (error) {
    if (timedOut)
      throw new Error(
        `Request timed out after ${timeout / 1000}s. Check local credentials/connectivity and retry.`,
      );
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  }
}
