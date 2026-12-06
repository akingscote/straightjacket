const $ = (id) => document.getElementById(id);

export function createOperationConsole(notify) {
  const panel = $("live-job-panel"),
    toggle = $("operations-toggle"),
    resize = $("operations-resize"),
    popoutButton = $("operations-popout"),
    dockButton = $("operations-dock"),
    anchor = document.createComment("Operation console dock");
  panel.before(anchor);
  const elements = {
    state: $("live-job-state"),
    output: $("live-job-output"),
    result: $("live-job-result"),
    cancel: $("live-job-cancel"),
  };
  const jobsView = $("operations-jobs-view"),
    streamView = $("operations-stream-view"),
    jobPane = $("operations-job-pane"),
    streamPane = $("operations-stream-pane"),
    streamOutput = $("live-stream-output"),
    streamAnchor = document.createComment("Live stream output");
  streamOutput.before(streamAnchor);
  const stream = {
    output: streamOutput,
    message: $("live-stream-message"),
    records: $("live-records"),
    counters: $("live-counters"),
    target: $("operations-stream-target"),
    state: $("operations-stream-state"),
    pause: $("operations-stream-pause"),
    stop: $("operations-stream-stop"),
    clear: $("operations-stream-clear"),
  };
  function selectStream(enabled) {
    jobPane.hidden = enabled;
    streamPane.hidden = !enabled;
    jobsView.setAttribute("aria-pressed", String(!enabled));
    streamView.setAttribute("aria-pressed", String(enabled));
  }
  jobsView.addEventListener("click", () => selectStream(false));
  streamView.addEventListener("click", () => selectStream(true));
  let height = Math.min(384, window.innerHeight * 0.65),
    dragging = null,
    popup = null,
    closedTimer = null;
  function limits() {
    const max = Math.max(0, window.innerHeight - 80);
    return { min: Math.min(160, max), max };
  }
  function setHeight(value) {
    const { min, max } = limits();
    height = Math.round(Math.max(min, Math.min(max, value)));
    document.documentElement.style.setProperty(
      "--operations-height",
      `${height}px`,
    );
    resize.setAttribute("aria-valuemin", String(min));
    resize.setAttribute("aria-valuemax", String(max));
    resize.setAttribute("aria-valuenow", String(height));
    resize.setAttribute("aria-valuetext", `${height} pixels high`);
  }
  function visible(open, focus = false) {
    panel.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    document.body.classList.toggle("operations-open", open);
    if (focus) (open ? $("operations-close") : toggle).focus();
  }
  function dock(open = true, focus = false) {
    const previous = popup;
    popup = null;
    clearInterval(closedTimer);
    closedTimer = null;
    previous?.removeEventListener("pagehide", popupClosed);
    anchor.after(panel);
    resize.hidden = false;
    popoutButton.hidden = false;
    dockButton.hidden = true;
    toggle.setAttribute("aria-controls", panel.id);
    toggle.title = "Open operation console";
    setHeight(height);
    visible(open);
    if (previous && !previous.closed) previous.close();
    if (focus) (open ? $("operations-close") : toggle).focus();
  }
  function popupClosed() {
    if (popup) dock();
  }
  function show(open, focus = false) {
    if (popup?.closed) dock(open);
    if (popup) {
      if (open) popup.focus();
      else dock(false, focus);
      return;
    }
    visible(open, focus);
  }
  function popout() {
    if (popup && !popup.closed) return popup.focus();
    const child = window.open(
      "",
      "_blank",
      "popup,width=1000,height=480,resizable=yes,scrollbars=yes",
    );
    if (!child) {
      notify(
        "Pop-up blocked. Allow pop-ups for this localhost app to detach the console.",
      );
      return;
    }
    child.opener = null;
    child.document.title = "Straightjacket operation console";
    child.document.documentElement.lang = "en";
    const stylesheet = child.document.createElement("link");
    stylesheet.rel = "stylesheet";
    stylesheet.href = new URL("/static/style.css", location.href).href;
    child.document.head.append(stylesheet);
    child.document.body.className = "operations-popout";
    visible(false);
    child.document.body.append(panel);
    popup = child;
    panel.hidden = false;
    resize.hidden = true;
    popoutButton.hidden = true;
    dockButton.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    toggle.removeAttribute("aria-controls");
    toggle.title = "Focus operation console window";
    child.addEventListener("pagehide", popupClosed);
    child.document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !event.defaultPrevented) {
        event.preventDefault();
        dock(false, true);
      }
    });
    closedTimer = setInterval(() => {
      if (popup?.closed) popupClosed();
    }, 250);
    dockButton.focus();
  }
  resize.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    dragging = { pointer: event.pointerId, y: event.clientY, height };
    resize.setPointerCapture(event.pointerId);
    resize.focus({ preventScroll: true });
  });
  resize.addEventListener("pointermove", (event) => {
    if (dragging?.pointer === event.pointerId)
      setHeight(dragging.height + dragging.y - event.clientY);
  });
  resize.addEventListener("lostpointercapture", () => {
    dragging = null;
  });
  resize.addEventListener("keydown", (event) => {
    const { min, max } = limits();
    const sizes = {
      ArrowUp: height + 24,
      ArrowDown: height - 24,
      PageUp: height + 96,
      PageDown: height - 96,
      Home: min,
      End: max,
    };
    if (!Object.hasOwn(sizes, event.key)) return;
    event.preventDefault();
    setHeight(sizes[event.key]);
  });
  toggle.addEventListener("click", () => {
    if (popup && !popup.closed) popup.focus();
    else show(panel.hidden, true);
  });
  $("operations-close").addEventListener("click", () => show(false, true));
  popoutButton.addEventListener("click", popout);
  dockButton.addEventListener("click", () => dock(true, true));
  document.addEventListener("keydown", (event) => {
    if (
      event.key === "Escape" &&
      !event.defaultPrevented &&
      !popup &&
      !panel.hidden &&
      !document.querySelector("dialog[open]") &&
      $("cluster-picker").hidden &&
      $("navigation-toggle").getAttribute("aria-expanded") !== "true"
    ) {
      event.preventDefault();
      show(false, true);
    }
  });
  window.addEventListener("resize", () => setHeight(height));
  window.addEventListener("pagehide", () => {
    if (popup) dock(false);
  });
  setHeight(height);
  return {
    ...elements,
    show,
    stream,
    attachStream() {
      streamPane.append(streamOutput);
      streamView.hidden = false;
    },
    detachStream() {
      streamAnchor.after(streamOutput);
      streamView.hidden = true;
      selectStream(false);
    },
    showStream() {
      selectStream(true);
      show(true);
    },
    showJobs() {
      selectStream(false);
      show(true);
    },
  };
}
