import asyncio
import base64
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from conftest import REPOSITORY
from live_fakes import SUBSCRIPTIONS, fake_live, pod_value
from playwright.sync_api import Page, Route, expect
from straightjacket_telemetry.network_client import NetworkError
from test_browser import choose_cluster, prepare_discovered, serve
from test_browser import page as page
from test_live import completed

from straightjacket_companion.app import create_app
from straightjacket_companion.live import KYVERNO_APIS, Live

pytestmark = pytest.mark.browser


@pytest.fixture
def live_workspace(tmp_path: Path) -> Iterator[tuple[str, Live]]:
    live = fake_live(tmp_path)
    with serve(
        create_app(
            tmp_path / "browser-live.db",
            REPOSITORY,
            live=live,
        )
    ) as url:
        with httpx.Client(base_url=url) as client:
            prepare_discovered(client, live, primary="demo")
        yield url, live


def open_cluster(page: Page, url: str) -> None:
    page.goto(url + "/#insight/nodes")
    expect(page.get_by_role("link", name="Dashboard", exact=True)).to_be_visible()
    assert page.get_by_role("link", name="Live", exact=True).count() == 0
    expect(page.locator("#live-view")).to_be_visible()
    assert page.locator("#live-passphrase").count() == 0


def connect(page: Page) -> None:
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")


def test_independent_network_sources_and_packet_export_are_visible(
    page: Page, live_workspace
) -> None:
    url, _ = live_workspace
    open_cluster(page, url)
    connect(page)
    for source, description in {
        "network": "Independent continuous",
        "dns": "Cilium DNS proxy",
        "http": "Separate continuous Envoy",
        "packets": "Raw packet observations",
    }.items():
        page.locator("#live-source").select_option(source)
        expect(page.locator("#live-source-note")).to_contain_text(description)
        expect(page.locator("#live-namespace-field")).to_be_visible()
        expect(page.locator("#live-container-field")).to_be_hidden()
    expect(page.locator("#packet-export")).to_be_visible()
    page.locator("#live-source").select_option("dns")
    expect(page.locator("#packet-export")).to_be_hidden()
    page.goto(url + "/#architecture/network/network-broker")
    expect(page.locator("#architecture-detail-heading")).to_have_text(
        "Network telemetry controllers"
    )
    expect(page.locator("#architecture-detail")).to_contain_text(
        "closing one never stops collection"
    )
    page.locator("#architecture-detail").get_by_role("link", name="DNS observations").click()
    expect(page.locator("#live-source")).to_have_value("dns")


def discover(page: Page) -> None:
    page.locator("#get-clusters").click()


def test_tls_certificate_references_link_to_verified_azure_vaults_only(
    page: Page, live_workspace
) -> None:
    url, _ = live_workspace
    open_cluster(page, url)
    connect(page)
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='tls']").click()
    panel = page.locator("#capability-content")
    for reference in ("lab-root-ca", "lab-proxy-tls"):
        link = panel.get_by_role("link", name="straightjacket-system/" + reference, exact=True)
        expect(link).to_have_attribute(
            "href",
            f"https://portal.azure.com/#resource/subscriptions/{SUBSCRIPTIONS[0]}"
            "/resourceGroups/lab-rg/providers/Microsoft.KeyVault/vaults/lab-vault",
        )
        expect(link).to_have_attribute("target", "_blank")
    expect(panel.get_by_role("link", name="straightjacket-system/lab-origin-trust")).to_have_count(
        0
    )
    expect(panel).to_contain_text("Public upstream trust is a Kubernetes Secret")
    page.route(
        "**/api/live/connections/*/certificates",
        lambda route: route.fulfill(status=503, json={"detail": "Key Vault metadata unavailable."}),
    )
    page.get_by_role("button", name="Find Azure certificate resources", exact=True).click()
    expect(page.locator("#tls-certificate-status")).to_have_text("Key Vault metadata unavailable.")
    expect(panel.get_by_role("link", name="straightjacket-system/lab-root-ca")).to_have_count(0)


def test_navbar_operation_console_follows_jobs_across_pages(page: Page, live_workspace) -> None:
    url, live = live_workspace
    page.goto(url)
    toggle = page.get_by_role("button", name="Operations", exact=True)
    console = page.get_by_role("region", name="Operation console", exact=True)
    toggle.click()
    expect(console).to_be_visible()
    assert console.get_by_role("heading", name="Operations", exact=True).count() == 0
    expect(page.locator("#live-job-state")).to_have_text("No operations yet.")
    page.get_by_role("button", name="Close operation console", exact=True).click()
    expect(toggle).to_be_focused()
    held = []
    page.route("**/api/live/azure/discover", lambda route: held.append(route))
    discover(page)
    expect(console).to_be_visible()
    expect(toggle).to_have_attribute("data-state", "running")
    expect(page.locator("#live-job-cancel")).to_be_disabled()
    page.get_by_role("button", name="Close operation console", exact=True).click()
    page.get_by_role("link", name="Profiles", exact=True).click()
    expect(page.locator("#profiles-view")).to_be_visible()
    toggle.click()
    expect(page.locator("#live-job-state")).to_have_text("Starting operation...")
    assert held
    held.pop().continue_()
    expect(toggle).to_have_attribute("data-state", "succeeded")
    expect(page.locator("#live-job-output")).to_contain_text("Searching")
    expect(page.locator("#live-job-cancel")).to_be_hidden()
    assert page.locator("#main-content #live-job-panel").count() == 0
    page.get_by_role("button", name="Close operation console", exact=True).click()
    toggle.click()
    page.keyboard.press("Escape")
    expect(console).to_be_hidden()
    expect(toggle).to_be_focused()
    page.unroute("**/api/live/azure/discover")
    page.reload()
    discover(page)
    expect(page.locator("#live-job-state")).to_contain_text("succeeded")
    live.processes.fail_subscription = True
    discover(page)
    expect(toggle).to_have_attribute("data-state", "partial")
    expect(console).to_be_visible()
    expect(page.locator("#live-job-result")).not_to_be_empty()
    for width in (1440, 390, 320):
        page.set_viewport_size({"width": width, "height": 900})
        page.evaluate(
            "() => new Promise(resolve => requestAnimationFrame(() => "
            "requestAnimationFrame(resolve)))"
        )
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), (
            f"Page overflow at viewport width {width}"
        )
        bounds = console.bounding_box()
        assert bounds and bounds["x"] == 0 and bounds["width"] == width


def test_operation_console_resizes_and_reports_blocked_popouts(page: Page, live_workspace) -> None:
    url, _ = live_workspace
    page.goto(url)
    page.get_by_role("button", name="Operations", exact=True).click()
    console = page.get_by_role("region", name="Operation console", exact=True)
    handle = page.get_by_role("separator", name="Resize operation console", exact=True)
    bounds = handle.bounding_box()
    initial = console.bounding_box()["height"]
    assert bounds
    page.mouse.move(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
    page.mouse.down()
    page.mouse.move(bounds["x"] + bounds["width"] / 2, bounds["y"] - 117)
    page.mouse.up()
    resized = console.bounding_box()["height"]
    assert resized > initial + 100
    handle.press("ArrowDown")
    assert console.bounding_box()["height"] == pytest.approx(resized - 24)
    handle.press("Home")
    expect(handle).to_have_attribute("aria-valuenow", "160")
    assert console.bounding_box()["height"] == 160
    handle.press("End")
    assert console.bounding_box()["height"] == page.evaluate("window.innerHeight - 80")
    page.set_viewport_size({"width": 390, "height": 600})
    expect(handle).to_have_attribute("aria-valuemax", "520")
    assert console.bounding_box()["height"] == 520
    page.get_by_role("button", name="Close operation console", exact=True).click()
    page.get_by_role("button", name="Operations", exact=True).click()
    assert console.bounding_box()["height"] == 520
    page.evaluate("window.open = () => null")
    page.get_by_role("button", name="Pop out operation console", exact=True).click()
    expect(page.locator("#message")).to_contain_text("Pop-up blocked")
    expect(console).to_be_visible()


def test_operation_popout_retains_live_progress_cancellation_and_docking(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    page.goto(url)
    live.processes.discovery_delay = 10
    discover(page)
    expect(page.locator("#live-job-cancel")).to_be_enabled()
    with page.expect_popup() as opened:
        page.get_by_role("button", name="Pop out operation console", exact=True).click()
    popup = opened.value
    console = popup.get_by_role("region", name="Operation console", exact=True)
    expect(console).to_be_visible()
    assert popup.evaluate("window.opener === null")
    assert page.locator("#live-job-panel").count() == 0
    assert not page.locator("body").evaluate("body => body.classList.contains('operations-open')")
    popup.get_by_role("button", name="Cancel operation", exact=True).click()
    expect(popup.locator("#live-job-state")).to_contain_text("cancelled")
    expect(page.locator("#operations-toggle")).to_have_attribute("data-state", "cancelled")
    live.processes.discovery_delay = 0
    discover(page)
    expect(popup.locator("#live-job-state")).to_contain_text("succeeded")
    expect(popup.locator("#live-job-output")).to_contain_text("Searching")
    assert len(page.context.pages) == 2
    popup.set_viewport_size({"width": 700, "height": 620})
    expect(console).to_have_css("height", "620px")
    dock = popup.get_by_role("button", name="Dock operation console", exact=True)
    expect(dock).to_be_visible()
    expect(dock).to_be_enabled()
    with popup.expect_event("close"):
        # Docking moves the button to the parent document and closes this page synchronously.
        dock.dispatch_event("click")
    expect(page.get_by_role("region", name="Operation console", exact=True)).to_be_visible()
    expect(page.locator("#live-job-state")).to_contain_text("succeeded")
    assert popup.is_closed()


def test_closing_popout_redocks_running_job_and_parent_cleanup_closes_window(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    page.goto(url)
    live.processes.discovery_delay = 10
    discover(page)
    expect(page.locator("#live-job-cancel")).to_be_enabled()
    with page.expect_popup() as opened:
        page.get_by_role("button", name="Pop out operation console", exact=True).click()
    opened.value.close()
    expect(page.get_by_role("region", name="Operation console", exact=True)).to_be_visible()
    expect(page.locator("#operations-toggle")).to_have_attribute("data-state", "running")
    page.get_by_role("button", name="Cancel operation", exact=True).click()
    expect(page.locator("#operations-toggle")).to_have_attribute("data-state", "cancelled")
    with page.expect_popup() as reopened:
        page.get_by_role("button", name="Pop out operation console", exact=True).click()
    with reopened.value.expect_event("close"):
        page.close()


def test_azure_discovery_credential_review_live_nodes_and_context_switch(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    assert page.request.put(
        url + "/api/clusters/dev", data={"name": "straightjacket-dev", "context": ""}
    ).ok
    open_cluster(page, url)
    discover(page)
    expect(page.locator("#cluster-picker")).to_be_visible()
    page.get_by_role("option", name="demo", exact=True).first.click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Fetch AKS user credentials?")
    expect(dialog).to_contain_text("current context are not changed")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not any("get-credentials" in args for args, _ in live.processes.calls)
    page.get_by_role("button", name="Select cluster", exact=True).click()
    page.get_by_role("option", name="demo", exact=True).first.click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#selected-cluster-name")).to_have_text("demo")
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-records .live-record")).to_have_count(2)
    expect(page.locator("#live-command")).to_contain_text("KUBECONFIG=")
    page.get_by_role("button", name="Copy command", exact=True).click()
    copied = page.evaluate("navigator.clipboard.readText()")
    assert "mise" in copied and "--context sj-aks-" in copied
    page.locator(".topnav a[href='#dashboard']").click()
    expect(page.locator("#running-node-count")).to_have_text("2")
    expect(page.locator("#selected-cluster-status")).to_have_text("Connected now")
    page.get_by_role("link", name="Workload pool").click()
    expect(page.locator("#pool-nodes .live-node")).to_have_count(1)
    expect(page.locator("#pool-azure")).to_contain_text("autoscaler 1–2")
    page.get_by_role("link", name="Back to Dashboard").click()
    expect(page.locator("#workload-node-count")).to_have_text("1")
    choose_cluster(page, "other-local-context")
    expect(page.locator("#running-node-count")).to_have_text("Unknown")
    expect(page.locator("#selected-cluster-status")).to_contain_text("Azure Running")
    assert not live.connections
    assert not live.processes.following
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    page.locator("[data-capability-id='workload-logs']").click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    expect(page.locator("#live-records .live-record")).to_have_count(0)
    for width in (1440, 1024, 390):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        expect(page.locator("header #live-disconnect")).to_be_visible()
        page.get_by_role("button", name="Select cluster", exact=True).click()
        expect(page.get_by_role("button", name="Get clusters", exact=True)).to_be_visible()
        page.keyboard.press("Escape")


def test_live_kyverno_and_rollout_modal_require_explicit_acknowledgement(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.locator("#live-source").select_option("kyverno")
    page.get_by_role("button", name="Start stream", exact=True).click()
    expected = sum(len(live.processes.resource(path)["items"]) for path in KYVERNO_APIS)
    expect(page.locator("#live-records .live-record")).to_have_count(expected)
    expect(page.locator("#live-records")).to_contain_text("GeneratingPolicy")
    expect(page.locator("#live-command")).to_contain_text("policies.kyverno.io")
    expect(page.locator("#live-namespace-field")).to_be_hidden()
    expect(page.locator("#live-redaction-state")).to_have_text("Configured Off")
    page.locator("#live-redaction-choice").select_option("true")
    page.get_by_role("button", name="Review change & rollout", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("All 2 Cilium agents")
    expect(dialog).to_contain_text("not deliberately restarted")
    expect(dialog.get_by_role("button", name="Apply and roll Cilium agents")).to_be_disabled()
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not any("patch" in args for args, _ in live.processes.calls)
    page.get_by_role("button", name="Review change & rollout", exact=True).click()
    page.locator("#live-confirm-ack").check()
    dialog.get_by_role("button", name="Apply and roll Cilium agents").click()
    expect(page.locator("#live-redaction-state")).to_have_text("Configured On")
    expect(page.locator("#live-redaction-description")).to_contain_text("rollout is verified")
    assert len([args for args, _ in live.processes.calls if "patch" in args]) == 2
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#live-connection-state")).to_have_text("Not connected.")
    assert not live.connections and not live.processes.following


def test_stale_context_fails_actionably_and_navigation_remains_responsive(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    live.processes.connection_failure = True
    open_cluster(page, url)
    expect(page.locator("#live-connection-state")).to_have_text("Connection failed.")
    expect(page.locator("#live-error")).to_contain_text("no such host")
    expect(page.locator("#live-error")).to_contain_text("Get clusters")
    expect(page.locator("#live-error")).to_contain_text("If AKS is starting")
    expect(page.locator("#live-error")).to_contain_text("DNS can lag")
    expect(page.get_by_role("button", name="Connect selected cluster", exact=True)).to_be_enabled()
    page.locator(".topnav a[href='#policies']").click()
    expect(page.locator("#policies-view")).to_be_visible()
    live.processes.connection_failure = False
    page.get_by_role("button", name="Select cluster", exact=True).click()
    page.get_by_role("button", name="Refresh credentials", exact=True).click()
    page.locator("#live-confirm-dialog").get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")


def test_recreated_cluster_prompts_before_refreshing_its_private_credentials(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    previous = {path: path.read_bytes() for path in live.directory.glob("*.yaml")}
    live.processes.aks_fqdn = "recreated-cluster.invalid"
    open_cluster(page, url)
    dialog = page.locator("#live-confirm-dialog")
    expect(page.locator("#live-error")).to_contain_text("outdated AKS API hostname")
    expect(dialog).to_contain_text("Fetch AKS user credentials?")
    expect(dialog).to_contain_text("default kubeconfig and current context are not changed")
    assert not live.connections
    assert not any("get-credentials" in args for args, _ in live.processes.calls)
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert all(path.read_bytes() == value for path, value in previous.items())
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(dialog).to_be_visible()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    assert len(live.connections) == 1
    assert next(iter(live.connections.values())).server == "https://recreated-cluster.invalid"
    imports = [args for args, _ in live.processes.calls if "get-credentials" in args]
    assert len(imports) == 1
    assert sum(path.read_bytes() != value for path, value in previous.items()) == 1


@pytest.mark.parametrize(
    ("power", "provisioning"),
    [("Running", "Starting"), ("Stopped", "Succeeded"), (None, None)],
)
def test_cluster_readiness_disables_connections_until_refreshed(
    page: Page, live_workspace, power: str | None, provisioning: str | None
) -> None:
    url, live = live_workspace
    live.processes.aks_power_state = power
    live.processes.aks_provisioning_state = provisioning
    with httpx.Client(base_url=url, headers={"Origin": url}) as client:
        completed(client, client.post("/api/live/azure/discover"))
    requests = []
    page.on(
        "request",
        lambda request: requests.append(request.url) if request.method == "POST" else None,
    )
    open_cluster(page, url)
    expected = f"{power or 'Unknown'} / {provisioning or 'Unknown'}"
    reason = "is stopped" if power == "Stopped" else "isn't ready"
    expect(page.locator("#selected-cluster-status")).to_contain_text(expected)
    expect(page.locator("#cluster-readiness")).to_contain_text(reason)
    expect(page.locator("#cluster-readiness")).to_contain_text("Get clusters")
    expect(page.locator("#live-inspect")).to_be_disabled()
    page.get_by_role("button", name="Select cluster", exact=True).click()
    option = page.get_by_role("option", name="demo", exact=True)
    expect(option).to_contain_text(expected)
    tooltip = option.get_attribute("title")
    assert "Resource group: lab-rg" in tooltip
    assert "Subscription: Test subscription 0" in tooltip
    assert f"Subscription ID: {SUBSCRIPTIONS[0]}" in tooltip
    assert expected in tooltip and reason in tooltip
    expect(page.locator("#cluster-picker-trigger")).to_have_attribute("title", tooltip)
    expect(page.get_by_role("button", name="Refresh credentials", exact=True)).to_be_disabled()
    page.keyboard.press("Escape")
    assert not live.connections
    assert not any(
        urlsplit(request).path
        in ("/api/live/inspect", "/api/live/connections", "/api/live/azure/import")
        for request in requests
    )

    live.processes.aks_power_state = "Running"
    live.processes.aks_provisioning_state = "Succeeded"
    discover(page)
    expect(page.get_by_role("option", name="demo", exact=True)).to_contain_text(
        "Running / Succeeded"
    )
    expect(page.locator("#cluster-readiness")).to_be_hidden()
    expect(page.locator("#live-inspect")).to_be_enabled()
    page.keyboard.press("Escape")
    page.locator("#live-inspect").click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    assert not any("get-credentials" in args for args, _ in live.processes.calls)


def test_starting_cluster_does_not_prompt_for_credential_import(page: Page, live_workspace) -> None:
    url, live = live_workspace
    assert page.request.put(
        url + "/api/clusters/dev", data={"name": "straightjacket-dev", "context": ""}
    ).ok
    live.processes.aks_provisioning_state = "Starting"
    page.goto(url)
    discover(page)
    option = page.get_by_role("option", name="demo", exact=True)
    expect(option).to_contain_text("Running / Starting")
    option.click()
    expect(page.locator("#live-error")).to_contain_text("isn't ready (Running / Starting)")
    expect(page.locator("#live-confirm-dialog")).to_be_hidden()
    assert not any("get-credentials" in args for args, _ in live.processes.calls)
    assert not live.connections


def test_slow_connection_can_be_cancelled_without_leaking_a_backend_connection(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    live.processes.identity_delay = 10
    open_cluster(page, url)
    expect(page.get_by_role("button", name="Cancel connection", exact=True)).to_be_visible()
    page.get_by_role("button", name="Cancel connection", exact=True).click()
    expect(page.locator("#live-connection-state")).to_have_text("Connection cancelled.")
    expect(page.get_by_role("button", name="Connect selected cluster", exact=True)).to_be_enabled()
    page.wait_for_timeout(500)
    assert live.connecting == 0
    assert not live.connections
    live.processes.identity_delay = 0
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#resource-rows tr")).to_have_count(1)


def test_browser_request_deadline_clears_connecting_state(page: Page, live_workspace) -> None:
    url, _ = live_workspace
    page.clock.install()
    held = []
    page.route("**/api/live/inspect", lambda route: held.append(route))
    open_cluster(page, url)
    expect(page.get_by_role("button", name="Cancel connection", exact=True)).to_be_visible()
    page.clock.run_for(31_000)
    expect(page.locator("#live-connection-state")).to_have_text("Connection failed.")
    expect(page.locator("#live-error")).to_contain_text("timed out after 30s")
    expect(page.get_by_role("button", name="Connect selected cluster", exact=True)).to_be_enabled()
    page.unroute("**/api/live/inspect")


def test_slow_azure_sizing_does_not_block_pod_browsing(page: Page, live_workspace) -> None:
    url, live = live_workspace
    live.processes.azure_status_delay = 3
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#selected-cluster-name")).to_have_text("demo")
    expect(page.locator("#resource-rows tr")).to_have_count(1)
    assert live.processes.azure_status_active
    page.get_by_role("button", name="demo-pod", exact=True).click()
    expect(page.locator("#resource-detail")).to_be_visible()


def test_stream_start_waits_for_initial_namespace_loading(page: Page, live_workspace) -> None:
    url, live = live_workspace
    held = []
    page.route("**/api/live/connections/*/namespaces", lambda route: held.append(route))
    open_cluster(page, url)
    expect(page.locator("#live-connection-state")).to_contain_text("loading resources")
    page.locator("#live-source").select_option("kyverno")
    expect(page.locator("#live-command")).to_contain_text("generatingpolicies")
    expect(page.locator("#live-start")).to_be_disabled()
    assert held
    held[0].continue_()
    expect(page.locator("#live-start")).to_be_enabled()
    page.get_by_role("button", name="Start stream", exact=True).click()
    expected = sum(len(live.processes.resource(path)["items"]) for path in KYVERNO_APIS)
    expect(page.locator("#live-records .live-record")).to_have_count(expected)
    expect(page.locator("#live-source-state")).to_have_text("streaming")
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#live-connection-state")).to_have_text("Not connected.")


def test_browser_history_and_rendering_stay_bounded_under_a_large_stream(
    page: Page, live_workspace
) -> None:
    url, _ = live_workspace
    open_cluster(page, url)
    connect(page)

    def flood(route: Route) -> None:
        identifier = urlsplit(route.request.url).path.rsplit("/", 1)[-1]
        events = []
        for index in range(1100):
            event = {
                "sequence": index + 1,
                "kind": "log",
                "time": "2026-01-01T00:00:00Z",
                "summary": f"sample-{index}: literal <b>not markup</b> " + "x" * 3500,
                "details": {"padding": "x" * 1500},
            }
            events.append(f"id: {index + 1}\ndata: {json.dumps(event)}\n\n")
        state = {
            "id": identifier,
            "state": "stopped",
            "message": "Synthetic flood complete.",
            "counters": {"received": 1100},
            "command": "mise exec -- kubectl --context synthetic get nodes",
        }
        events.append("event: state\ndata: " + json.dumps(state) + "\n\n")
        route.fulfill(status=200, content_type="text/event-stream", body="".join(events))

    page.route(re.compile(r"/api/live/connections/[^/]+/streams/[^/?]+\?after="), flood)
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    expect(page.locator("#live-records .live-record")).to_have_count(200)
    expect(page.locator("#live-records summary").last).to_contain_text("sample-1099")
    assert page.locator("#live-records b").count() == 0
    counters = page.locator("#live-counters").inner_text()
    assert 200 <= int(re.search(r"Browser retained: (\d+)", counters).group(1)) < 1000
    assert int(re.search(r"Browser history evicted: (\d+)", counters).group(1)) > 0
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")


def test_hubble_tunnel_requires_shared_host_warning_and_omits_http_payloads(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.locator("#live-source").select_option("flows")
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("trusted-localhost app")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not any(Path(args[0]).name == "hubble" for args, _ in live.processes.calls)
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#live-records .live-record")).to_have_count(2)
    expect(page.locator("#live-records")).to_contain_text("DROPPED")
    expect(page.locator("#live-records")).not_to_contain_text("fixture-sensitive-marker")
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    assert not live.processes.following


def test_tls_inspection_entry_point_stream_and_safe_http_details(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    page.goto(url + "/#capability/tls")
    page.get_by_role("button", name="Open TLS inspection stream", exact=True).click()
    expect(page.locator("#live-source")).to_have_value("inspection")
    connect(page)
    page.locator("#live-pod").select_option("demo-pod")
    expect(page.locator("#live-severity-field")).to_be_hidden()
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("raw Relay feed")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#operations-stream-pane #live-records")).to_be_visible()
    expect(page.locator("#live-viewer #live-records")).to_have_count(0)
    expect(page.locator("#operations-stream-target")).to_contain_text("HTTP inspection metadata")
    expect(page.locator("#live-records .live-record")).to_have_count(3)
    expect(page.locator("#live-records")).to_contain_text("REQUEST HEAD https://example.invalid")
    expect(page.locator("#live-records")).to_contain_text("RESPONSE HEAD https://example.invalid")
    expect(page.locator("#live-records")).to_contain_text("12.34 ms")
    response = page.locator(".live-record").filter(has_text="RESPONSE HEAD")
    response.locator("summary").click()
    expect(response.locator("pre")).to_contain_text('"status_code": 200')
    expect(response.locator("pre")).to_contain_text("not reported by this HTTP event")
    expect(page.locator("#live-records")).not_to_contain_text("fixture-sensitive-marker")
    expect(page.locator("#live-command")).to_contain_text("--protocol http")
    expect(page.locator("#live-command")).to_contain_text("--pod workloads/demo-pod")
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    assert not live.processes.following
    page.get_by_role("button", name="Disconnect", exact=True).click()


@pytest.mark.parametrize("available", [True, False], ids=["http-records", "missing-broker"])
def test_http_contents_have_one_output_in_operations(
    page: Page, live_workspace, monkeypatch, available: bool
) -> None:
    class Peer:
        async def status(self):
            if not available:
                raise NetworkError("Network telemetry broker unavailable: synthetic missing socket")
            return {"sources": {"http": {"coverage": {"state": "ready"}}}}

        async def events(self, source, **filters):
            assert source == "http" and filters["pod_uid"]
            payload = json.dumps(
                {"response_body": {"body": base64.b64encode(b"synthetic HTTPS response").decode()}}
            ).encode()
            yield {
                "broker_id": "synthetic-broker",
                "sequence": 1,
                "event": {
                    "kind": "record-chunk",
                    "capture_id": "synthetic-capture",
                    "trace": 1,
                    "message": 1,
                    "part": 0,
                    "parts": 1,
                    "data": base64.b64encode(payload).decode(),
                },
            }
            await asyncio.Event().wait()

    monkeypatch.setattr("straightjacket_companion.network_streams.client", lambda _: Peer())
    url, _live = live_workspace
    page.goto(url + "/#capability/tls-traffic")
    connect(page)
    expect(page.locator("#live-source")).to_have_value("http")
    expect(page.locator("#capability-content")).to_contain_text("global Operations console")
    expect(page.locator("#live-viewer #live-records")).to_have_count(0)
    page.locator("#live-pod").select_option("demo-pod")
    page.get_by_role("button", name="Start stream", exact=True).click()
    page.locator("#live-confirm-dialog").get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#operations-stream-pane")).to_be_visible()
    expect(page.locator("#operations-stream-target")).to_have_text(
        "workloads/demo-pod · Decrypted HTTP contents"
    )
    if available:
        expect(page.locator("#operations-stream-pane #live-records")).to_contain_text(
            "synthetic HTTPS response"
        )
        page.get_by_role("button", name="Close operation console", exact=True).click()
        page.get_by_role("button", name="Open HTTP stream in Operations", exact=True).click()
        expect(page.locator("#live-records")).to_contain_text("synthetic HTTPS response")
        page.get_by_role("button", name="Stop stream", exact=True).click()
        expect(page.locator("#live-source-state")).to_have_text("stopped")
    else:
        expect(page.locator("#operations-stream-state")).to_have_text("error")
        expect(page.locator("#operations-stream-pane")).to_contain_text(
            "Network telemetry broker unavailable"
        )
    page.locator("#live-source").select_option("nodes")
    expect(page.locator("#live-viewer #live-records")).to_have_count(1)
    expect(page.locator("#operations-stream-pane #live-records")).to_have_count(0)


@pytest.mark.parametrize("retired", ["realtime-processing", "workload-traces"])
def test_retired_telemetry_links_return_to_actual_source_cards(
    page: Page, live_workspace, retired: str
) -> None:
    url, _ = live_workspace
    page.goto(url + "/#capability/" + retired)
    expect(page).to_have_url(url + "/#dashboard")
    expect(page.locator(f"[data-capability-id='{retired}']")).to_have_count(0)
    page.locator("[data-capability-id='tls-traffic']").click()
    expect(page.locator("#capability-content")).to_contain_text("TLS-decrypted HTTP")
    page.get_by_role("button", name="View inspection metadata (no bodies)", exact=True).click()
    expect(page.locator("#live-source")).to_have_value("inspection")
    connect(page)
    page.get_by_role("button", name="Disconnect", exact=True).click()


def test_full_capture_review_stop_and_download_without_stale_status(page: Page, live_workspace):
    url, _ = live_workspace
    capture = {
        "id": "a" * 32,
        "state": "recording",
        "records": 3,
        "bytes": 1000,
        "path": "/private/captures/fixture.jsonl",
    }
    snapshot = {
        "id": "capture-test",
        "source": "capture",
        "state": "stopped",
        "message": "Closing recording.",
        "command": "",
        "counters": {},
        "capture": capture,
    }
    page.route(
        "**/capture/plan",
        lambda route: route.fulfill(
            json={
                "id": "review-job",
                "kind": "full-capture-review",
                "state": "succeeded",
                "message": "Completed",
                "progress": [],
                "result": {
                    "id": "review-plan",
                    "context": "synthetic",
                    "pod": "workloads/demo-pod",
                    "domains": ["example.invalid"],
                    "yaml": "kind: CiliumNetworkPolicy",
                    "directory": "/private/captures",
                    "warning": "Sensitive data. Routing changes require review.",
                },
            }
        ),
    )

    def start(route: Route):
        body = route.request.post_data_json
        assert body["capture_plan"] == "review-plan" and body["acknowledge_full_capture"] is True
        capture["state"] = "recording"
        route.fulfill(status=201, json=snapshot)

    page.route(re.compile(r"/api/live/connections/[^/]+/streams$"), start)
    page.route(
        re.compile(r"/streams/capture-test\?after="),
        lambda route: route.fulfill(
            content_type="text/event-stream",
            body="event: state\ndata: " + json.dumps(snapshot) + "\n\n",
        ),
    )

    def stop(route: Route):
        capture["state"] = "stopped"
        route.fulfill(status=204)

    page.route(re.compile(r"/streams/capture-test$"), stop)

    def status(route: Route):
        response = route.fetch()
        value = response.json()
        value["stream"] = snapshot
        route.fulfill(response=response, json=value)

    page.route(
        re.compile(r"/api/live/connections/[^/?]+$"),
        lambda route: status(route) if route.request.method == "GET" else route.continue_(),
    )
    page.route(
        "**/captures/" + "a" * 32 + "/file",
        lambda route: route.fulfill(
            body='{"kind":"capture-end","state":"stopped"}\n',
            headers={
                "Content-Type": "application/x-ndjson",
                "Content-Disposition": 'attachment; filename="capture.jsonl"',
            },
        ),
    )
    page.goto(url + "/#live/capture")
    expect(page.locator("#live-source")).to_have_value("capture")
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Record complete HTTP traffic to local files?")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#capture-status")).to_contain_text("recording")
    expect(page.locator("#capture-download")).to_be_hidden()
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    expect(page.locator("#capture-status")).to_contain_text("stopped")
    with page.expect_download() as downloaded:
        page.locator("#capture-download").click()
    assert downloaded.value.suggested_filename == "capture.jsonl"
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#capture-status")).to_contain_text("recording")
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#live-connection-state")).to_have_text("Not connected.")
    expect(page.locator("#live-error")).to_be_empty()


def test_pod_container_drilldown_recent_previous_and_followed_logs(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#resource-rows tr")).to_have_count(1)
    page.get_by_role("button", name="demo-pod", exact=True).click()
    expect(page.locator("#resource-pod-name")).to_have_text("workloads/demo-pod")
    page.locator("[data-container-name='prepare']").click()
    expect(page.locator("#resource-container-detail")).to_contain_text("Completed")
    expect(page.locator("#resource-follow")).to_be_disabled()
    page.get_by_role("button", name="Previous instance logs", exact=True).click()
    expect(page.locator("#resource-log")).to_contain_text("synthetic recent container log")
    page.locator("[data-container-name='app']").click()
    page.get_by_role("button", name="Recent logs", exact=True).click()
    expect(page.locator("#resource-log")).to_contain_text("synthetic recent container log")
    page.get_by_role("button", name="Follow container logs", exact=True).click()
    expect(page.locator("#live-records")).to_contain_text("synthetic container")
    expect(page.locator("#live-command")).to_contain_text("demo-pod")
    expect(page.locator("#live-command")).to_contain_text("-c app")
    page.locator("#live-severity").select_option("critical")
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    page.locator("#live-record-detail").select_option("summary")
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-counters")).to_contain_text("Unclassified logs retained: 1")
    expect(page.locator("#live-command")).to_contain_text("filters are not applied here")
    assert "fixture-sensitive-env" not in page.locator("#resource-detail").inner_text()
    page.locator("#resource-search").fill("no-such-pod")
    expect(page.locator("#resource-empty")).to_be_visible()
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#resource-detail")).to_be_hidden()
    assert not live.connections and not live.processes.following


def test_pod_sandbox_pause_snapshot_and_private_download_links(page: Page, live_workspace) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.get_by_role("button", name="demo-pod", exact=True).click()
    expect(page.locator("#resource-pause")).to_be_enabled()
    expect(page.locator("#resource-pause-seconds")).to_have_count(0)
    page.get_by_role("button", name="Pause sandbox", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(page.locator("#resource-sandbox-status")).to_contain_text("Succeeded · pause")
    expect(dialog).to_be_hidden()
    expect(page.locator("#resource-runtime-state")).to_have_text("Sandbox: Paused")
    assert "pauseSeconds" not in live.processes.sandbox_operations[0]["spec"]
    page.get_by_role("button", name="Resume sandbox", exact=True).click()
    expect(page.locator("#resource-sandbox-status")).to_contain_text("Succeeded · resume")
    expect(dialog).to_be_hidden()
    expect(page.locator("#resource-runtime-state")).to_have_text("Sandbox: Running")
    page.get_by_role("button", name="Snapshot to Blob", exact=True).click()
    expect(page.locator("#resource-sandbox-status")).to_contain_text("Succeeded · snapshot")
    expect(dialog).to_be_hidden()
    page.get_by_role("button", name="Generate 10-minute download links", exact=True).click()
    expect(page.locator("#resource-sandbox-files a")).to_have_count(4)
    assert [item["spec"]["action"] for item in live.processes.sandbox_operations] == [
        "pause",
        "resume",
        "snapshot",
    ]
    page.get_by_role("button", name="Snapshot to Blob", exact=True).click()
    expect(page.locator("#resource-sandbox-files a")).to_have_count(0)
    expect(dialog).to_be_hidden()


def test_sandbox_actions_are_unavailable_when_controller_is_not_ready(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    live.processes.sandbox_daemon["status"]["numberReady"] = 0
    open_cluster(page, url)
    connect(page)
    page.get_by_role("button", name="demo-pod", exact=True).click()
    expect(page.locator("#resource-sandbox-status")).to_contain_text("not ready")
    for name in ("resource-pause", "resource-resume", "resource-snapshot"):
        expect(page.locator("#" + name)).to_be_disabled()
    assert not live.processes.sandbox_operations


def test_saved_snapshots_browse_storage_without_source_pods_or_operations(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.goto(url + "/#capability/gvisor-snapshot")
    page.locator("#resource-rows").get_by_role("button", name="Snapshot", exact=True).click()
    expect(page.locator("#resource-sandbox-status")).to_contain_text("Succeeded · snapshot")
    expect(page.locator("#live-confirm-dialog")).to_be_hidden()
    live.processes.sandbox_operations.clear()
    live.processes.empty_workloads = True
    live.processes.snapshot_blobs.extend(
        [
            {
                "name": live.processes.cluster_uid
                + "/workloads/deleted-pod-uid/old-snapshot/manifest.json",
                "properties": {"lastModified": "2026-01-01T00:00:00Z"},
            },
            {"name": live.processes.cluster_uid + "/workloads/pod/incomplete/checkpoint.img"},
        ]
    )
    live.processes.snapshot_page_size = 1
    page.get_by_role("link", name="View saved snapshots", exact=True).click()
    expect(page).to_have_url(url + "/#snapshots")
    expect(page.locator("#page-title")).to_have_text("Saved snapshots")
    browser = page.locator("[data-saved-snapshots]")
    rows = browser.locator("tbody tr")
    expect(rows).to_have_count(1)
    browser.get_by_role("button", name="Load more", exact=True).click()
    expect(rows).to_have_count(2)
    expect(rows).to_contain_text(["demo-pod-uid", "deleted-pod-uid"])
    browser.get_by_role("button", name="Load more", exact=True).click()
    expect(browser.get_by_role("button", name="Load more", exact=True)).to_be_hidden()
    rows.first.get_by_role("button", name="Get download links", exact=True).click()
    expect(rows.first.get_by_role("link")).to_have_count(4)
    live.processes.snapshot_read_failure = True
    browser.get_by_role("button", name="Refresh snapshots", exact=True).click()
    expect(browser.get_by_role("alert")).to_contain_text("Blob Data Reader")
    expect(rows).to_have_count(0)
    live.processes.snapshot_read_failure = False
    browser.get_by_role("button", name="Refresh snapshots", exact=True).click()
    expect(rows).to_have_count(1)
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(rows).to_have_count(0)
    expect(browser.get_by_role("link")).to_have_count(0)


def test_dedicated_sandbox_pages_list_workloads_and_pause_without_confirmation(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    for name in ("system-pod", "wrong-node", "runc-pod", "pending-pod", "deleting-pod"):
        namespace = "kube-system" if name == "system-pod" else "workloads"
        pod = pod_value(name, "app", namespace)
        if name == "wrong-node":
            pod["spec"]["nodeName"] = "system-one"
        elif name == "runc-pod":
            pod["spec"]["runtimeClassName"] = "runc"
        elif name == "pending-pod":
            pod["status"]["phase"] = "Pending"
        elif name == "deleting-pod":
            pod["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        live.processes.created_pods[(namespace, name)] = pod
    page.goto(url + "/#dashboard")
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    connect(page)
    card = page.locator("[data-capability-id='gvisor-pause']")
    expect(card.locator(".capability-status")).to_have_count(0)
    expect(page.locator("[data-capability-id='gvisor-snapshot'] .capability-status")).to_have_count(
        0
    )
    card.click()
    panel = page.locator("#capability-content")
    expect(panel).to_be_visible()
    expect(panel.get_by_role("heading", name="Workload pods", exact=True)).to_be_visible()
    expect(page).to_have_url(url + "/#capability/gvisor-pause")
    expect(page.locator("#page-title")).to_have_text("Pause / resume")
    rows = panel.locator("#resource-rows tr")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("demo-pod")
    expect(rows.get_by_role("button", name="Snapshot", exact=True)).to_have_count(0)
    pause = rows.get_by_role("button", name="Pause", exact=True)
    expect(pause).to_be_enabled()
    pause.click()
    dialog = page.locator("#live-confirm-dialog")
    expect(panel.locator("#resource-sandbox-status")).to_contain_text("Succeeded · pause")
    expect(dialog).to_be_hidden()
    expect(rows.locator("[data-sandbox-state]")).to_have_text("Paused")
    expect(rows).to_contain_text("Running")
    rows.get_by_role("button", name="Resume", exact=True).click()
    expect(panel.locator("#resource-sandbox-status")).to_contain_text("Succeeded · resume")
    expect(rows.locator("[data-sandbox-state]")).to_have_text("Running")
    expect(dialog).to_be_hidden()
    resume = rows.get_by_role("button", name="Resume", exact=True)
    resume.focus()
    runtime = live.processes.sandbox_operations[-1]["status"]["runtime"]
    runtime["state"] = "paused"
    expect(rows.locator("[data-sandbox-state]")).to_have_text("Paused", timeout=10_000)
    expect(resume).to_be_focused()
    for operation in live.processes.sandbox_operations:
        operation["status"]["runtime"]["observedAt"] = "2000-01-01T00:00:00Z"
    expect(rows.locator("[data-sandbox-state]")).to_have_text("Unknown", timeout=10_000)
    runtime.update(state="running", observedAt=datetime.now(UTC).isoformat())
    expect(rows.locator("[data-sandbox-state]")).to_have_text("Running", timeout=10_000)
    page.locator("#capability-back").click()
    page.locator("[data-capability-id='gvisor-snapshot']").click()
    expect(page).to_have_url(url + "/#capability/gvisor-snapshot")
    expect(page.locator("#page-title")).to_have_text("Snapshot")
    expect(rows.get_by_role("button", name="Pause", exact=True)).to_have_count(0)
    expect(rows.get_by_role("button", name="Resume", exact=True)).to_have_count(0)
    rows.get_by_role("button", name="Snapshot", exact=True).click()
    expect(page.locator("#resource-pause-lease")).to_have_count(0)
    expect(panel.locator("#resource-sandbox-status")).to_contain_text("Succeeded · snapshot")
    expect(dialog).to_be_hidden()
    panel.get_by_role("button", name="Generate 10-minute download links", exact=True).click()
    expect(panel.locator("#resource-sandbox-files a")).to_have_count(4)
    expect(page).to_have_url(url + "/#capability/gvisor-snapshot")
    assert [item["spec"]["action"] for item in live.processes.sandbox_operations] == [
        "pause",
        "resume",
        "snapshot",
    ]
    page.locator("#capability-back").click()
    page.evaluate("location.hash = 'insight/nodes'")
    expect(page.locator("#live-view #resource-browser")).to_be_visible()
    page.get_by_role("button", name="demo-pod", exact=True).click()
    expect(page.locator("#resource-containers")).to_be_visible()
    expect(page.locator("#resource-pause")).to_be_enabled()


@pytest.mark.parametrize("unavailable", ["controller", "pods"])
def test_dashboard_sandbox_controls_handle_unavailable_controller_and_empty_workloads(
    page: Page, live_workspace, unavailable: str
) -> None:
    url, live = live_workspace
    if unavailable == "controller":
        live.processes.sandbox_daemon["status"]["numberReady"] = 0
    else:
        live.processes.empty_workloads = True
    page.goto(url + "/#dashboard")
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    connect(page)
    page.locator("[data-capability-id='gvisor-pause']").click()
    panel = page.locator("#capability-content")
    expect(panel).to_be_visible()
    if unavailable == "controller":
        expect(panel.locator("#resource-availability")).to_contain_text("not ready")
        expect(panel.get_by_role("button", name="Pause", exact=True)).to_be_disabled()
        expect(panel.get_by_role("button", name="Resume", exact=True)).to_be_disabled()
    else:
        expect(panel.locator("#resource-empty")).to_be_visible()
        expect(panel.locator("#resource-rows tr")).to_have_count(0)
    assert not live.processes.sandbox_operations


def test_observed_cloud_levels_and_direct_sentinel_links(page: Page, live_workspace) -> None:
    url, live = live_workspace
    live.processes.monitoring_mode = "runtime"
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#cloud-observed-state")).to_have_text("Runtime pipeline configured")
    expect(page.locator("#selected-cluster-name")).to_have_text("demo")
    for level, title, tone in (
        ("runtime", "Runtime pipeline configured", "on"),
        ("platform", "Platform monitoring", "planned"),
        ("off", "Off", "off"),
        ("unknown", "Unknown / incomplete", "neutral"),
    ):
        live.processes.monitoring_mode = level
        page.get_by_role("button", name="Inspect Azure monitoring", exact=True).click()
        expect(page.locator("#cloud-observed-state")).to_have_text(title)
        if level in ("runtime", "platform"):
            expect(
                page.get_by_role("link", name="Open Sentinel: test-monitoring")
            ).to_have_attribute(
                "href",
                re.compile(r"MainMenuBlade/0/subscriptionId/.*/workspaceName/test-monitoring$"),
            )
        else:
            assert page.get_by_role("link", name="Open Sentinel: test-monitoring").count() == 0
        page.locator(".topnav a[href='#dashboard']").click()
        expect(page.locator("[data-capability-id='sentinel']")).to_have_class(
            "configuration-item state-" + tone
        )
        page.goto(url + "/#insight/monitoring")
    page.get_by_role("button", name="Disconnect", exact=True).click()


def test_monitoring_inspection_is_automatic_and_does_not_block_navigation(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    live.processes.monitoring_mode = "runtime"
    pending = []
    page.route("**/api/live/connections/*/monitoring", lambda route: pending.append(route))
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#cloud-observed-state")).to_have_text("Inspecting Azure...")
    page.locator(".topnav a[href='#architecture']").click()
    expect(page.locator("#architecture-view")).to_be_visible()
    assert len(pending) == 1
    assert page.locator("#operations-toggle").get_attribute("data-state") != "running"
    pending.pop().continue_()
    expect(page.locator("#cloud-observed-state")).to_have_text("Runtime pipeline configured")
    expect(page).to_have_url(url + "/#architecture")
    page.locator(".topnav a[href='#dashboard']").click()
    expect(page.locator("[data-capability-id='sentinel']")).to_contain_text("Runtime log pipeline")


def test_automatic_monitoring_failure_is_unknown_not_off_or_a_foreground_job(
    page: Page, live_workspace
) -> None:
    url, _live = live_workspace
    page.route(
        "**/api/live/connections/*/monitoring",
        lambda route: route.fulfill(status=503, json={"detail": "Azure inspection unavailable"}),
    )
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#cloud-observed-state")).to_have_text("Unknown / discovery failed")
    assert page.locator("#operations-toggle").get_attribute("data-state") not in (
        "running",
        "error",
    )
    page.locator(".topnav a[href='#dashboard']").click()
    card = page.locator("[data-capability-id='sentinel']")
    expect(card).to_have_class("configuration-item state-neutral")
    expect(card).to_contain_text("Unknown / incomplete")
    card.click()
    expect(page.locator("#capability-content")).to_contain_text("Azure inspection unavailable")
    expect(page.locator("#capability-content")).not_to_contain_text("Not configured")


def test_automatic_monitoring_discards_a_response_after_disconnect(page: Page, live_workspace):
    url, _live = live_workspace
    pending = []
    page.route("**/api/live/connections/*/monitoring", lambda route: pending.append(route))
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#cloud-observed-state")).to_have_text("Inspecting Azure...")
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#live-disconnect")).to_be_hidden()
    with page.expect_response("**/monitoring"):
        pending.pop().fulfill(
            status=202,
            json={
                "id": "stale-inspection",
                "state": "succeeded",
                "result": {
                    "level": "runtime",
                    "observed_at": datetime.now(UTC).isoformat(),
                    "note": "Old cluster inspection",
                    "container_insights": True,
                    "managed_metrics": True,
                    "collector_ready": True,
                    "diagnostics": [],
                    "warnings": [],
                    "workspaces": [],
                    "runtime_routes": [],
                },
            },
        )
    page.locator(".topnav a[href='#dashboard']").click()
    expect(page.locator("[data-capability-id='sentinel']")).to_contain_text("Connect to inspect")
    expect(page.locator("#cloud-observed-state")).to_have_text("Not inspected")
    expect(page.locator("#cloud-observed-details")).not_to_contain_text("Old cluster inspection")


def test_scoped_network_policy_review_cancel_and_apply(page: Page, live_workspace) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.locator("#network-source-namespace").fill("payments")
    page.locator("#network-source-labels").fill("app=frontend")
    page.locator("#network-destination-namespace").fill("orders")
    page.locator("#network-destination-labels").fill("app=backend")
    page.locator("#network-pair-ports").fill("8080")
    page.get_by_role("button", name="Review network policy change", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("CiliumNetworkPolicy")
    expect(dialog).to_contain_text("does not restart")
    expect(dialog).to_contain_text("additive")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not live.processes.network_policies
    page.get_by_role("button", name="Review network policy change", exact=True).click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#network-bundle-status")).to_contain_text("Written to Kubernetes")
    assert len(live.processes.network_policies) == 2
    assert live.processes.policy_dry_runs == 4
    page.locator("#network-source-namespace").fill("kube-system")
    page.get_by_role("button", name="Review network policy change", exact=True).click()
    expect(page.locator("#network-bundle-error")).to_contain_text("platform namespaces")


def test_guest_syscall_viewer_shows_installed_policy_and_never_changes_capture(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.locator("#live-source").select_option("gvisor")
    expect(page.locator("#guest-policy-profile")).to_have_text("workload-observation")
    expect(page.locator("#guest-policy-name")).to_contain_text("guest-activity")
    expect(page.locator("#guest-profile, #guest-update")).to_have_count(0)
    expect(page.locator("#live-severity-field")).to_be_hidden()
    page.get_by_role("button", name="Start stream", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("all containers in the selected Pod")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#operations-stream-pane #live-records")).to_contain_text("writev(fd=1")
    expect(page.locator("#live-viewer #live-records")).to_have_count(0)
    expect(page.locator("#live-records")).to_contain_text("= 3 [exit]")
    expect(page.locator("#live-records")).not_to_contain_text("unmapped")
    expect(page.locator("#guest-status")).to_contain_text("workload-observation")
    connection = next(iter(live.connections.values()))
    stream_id = connection.stream.id
    page.get_by_role("button", name="Close operation console", exact=True).click()
    assert live.processes.following
    page.get_by_role("button", name="Open workload stream in Operations", exact=True).click()
    with page.expect_popup() as opened:
        page.get_by_role("button", name="Pop out operation console", exact=True).click()
    popup = opened.value
    expect(popup.locator("#live-records")).to_contain_text("writev(fd=1")
    popup.get_by_role("button", name="Pause stream view", exact=True).click()
    expect(popup.get_by_role("button", name="Resume stream view", exact=True)).to_be_enabled()
    popup.get_by_role("button", name="Resume stream view", exact=True).click()
    expect(page.locator("#guest-status")).to_contain_text("this viewer cannot change capture rules")
    assert connection.stream.id == stream_id
    discover(page)
    expect(popup.locator("#live-job-state")).to_contain_text("succeeded")
    expect(popup.locator("#live-job-output")).to_contain_text("Searching")
    popup.get_by_role("button", name="Workload stream", exact=True).click()
    expect(popup.locator("#live-records")).to_contain_text("writev(fd=1")
    assert connection.stream.id == stream_id
    connection.stream.task.get_loop().call_soon_threadsafe(
        connection.stream.emit,
        "control-error",
        "Installed capture policy changed; subscribe again.",
        {"message": "Installed capture policy changed; subscribe again."},
    )
    expect(page.locator("#guest-policy-state")).to_contain_text("Refresh the workload")
    expect(page.locator("#live-start")).to_be_disabled()
    popup.get_by_role("button", name="Stop stream", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    expect(popup.locator("#operations-stream-state")).to_have_text("stopped")
    with popup.expect_event("close"):
        popup.get_by_role("button", name="Dock operation console", exact=True).click(
            no_wait_after=True
        )
    expect(page.locator("#operations-stream-pane #live-records")).to_contain_text("writev(fd=1")
    for width in (1440, 390, 320):
        page.set_viewport_size({"width": width, "height": 900})
        bounds = page.locator("#live-records").bounding_box()
        assert bounds and bounds["height"] >= 70 and bounds["y"] + bounds["height"] <= 900
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("button", name="Clear stream view", exact=True).click()
    expect(page.locator("#live-records")).to_contain_text("No records received yet")
    assert not live.processes.following
    assert not any("restart" in args for args, _ in live.processes.calls)


def test_runtime_diagnostics_have_separate_controls_and_stop_when_opening_workload_monitoring(
    page: Page, live_workspace
) -> None:
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("#system-telemetry-settings [data-capability-id='gvisor-diagnostics']").click()
    expect(page.locator("#live-source-field")).to_be_hidden()
    expect(page.locator("#runtime-controls")).to_be_visible()
    expect(page.locator("#guest-controls")).to_be_hidden()
    expect(page.locator("#live-container-field")).to_be_hidden()
    expect(page.locator("#live-severity-field")).to_be_hidden()
    expect(page.locator("#live-source-note")).to_contain_text("Troubleshooting messages")
    expect(page.get_by_role("combobox", name="Runtime log level", exact=True)).to_be_visible()
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-confirm-dialog")).not_to_be_visible()
    expect(page.locator("#live-records")).to_contain_text("Synthetic Sentry debug")
    expect(page.locator("#runtime-status")).to_contain_text("queue drops 2")
    connection = next(iter(live.connections.values()))
    stream_id = connection.stream.id
    page.locator("#runtime-level").select_option("debug")
    page.locator("#runtime-update").click()
    expect(page.locator("#live-records")).to_contain_text("Native runtime verbosity set to debug")
    assert connection.stream.id == stream_id
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='gvisor-telemetry']").click()
    expect(page.locator("#page-title")).to_have_text("Workload syscalls")
    expect(page.locator("#live-source-field")).to_be_hidden()
    expect(page.locator("#runtime-controls")).to_be_hidden()
    expect(page.locator("#guest-controls")).to_be_visible()
    expect(page.locator("#live-records")).not_to_contain_text("Synthetic Sentry debug")
    assert not live.processes.following
    requests = [
        json.loads(argv[-1])
        for argv, _ in live.processes.calls
        if "/installer/telemetry_client.py" in argv
    ]
    member = next(
        value["member"]
        for value in requests
        if value["operation"] == "open" and value["source"] == "runtime"
    )
    assert any(value["operation"] == "release" and value["member"] == member for value in requests)
    assert not any("restart" in argv for argv, _ in live.processes.calls)


@pytest.mark.parametrize(
    ("capability", "title", "source"),
    [
        ("gvisor-telemetry", "Workload syscalls", "gvisor"),
        ("gvisor-diagnostics", "gVisor diagnostics", "gvisor-runtime"),
    ],
)
def test_gvisor_views_are_scoped_and_target_pod_uids_across_namespaces(
    page: Page, live_workspace, capability: str, title: str, source: str
):
    url, live = live_workspace
    duplicate = pod_value("demo-pod", "app", "kube-team")
    duplicate["metadata"]["uid"] = "other-namespace-uid"
    system = pod_value("cilium", "agent", "kube-system")
    runc = pod_value("ordinary", "app")
    runc["spec"]["runtimeClassName"] = "runc"
    for pod in (duplicate, system, runc):
        live.processes.created_pods[(pod["metadata"]["namespace"], pod["metadata"]["name"])] = pod
    page.goto(url + "/#capability/" + capability)
    connect(page)
    expect(page.locator("#page-title")).to_have_text(title)
    expect(page.locator("#live-viewer-title")).to_have_text(title)
    expect(page.locator("#live-source-field")).to_be_hidden()
    expect(page.locator("#live-source option")).to_have_text([title])
    expect(page.locator("#live-source")).to_have_value(source)
    expect(page.locator("#live-severity-field")).to_be_hidden()
    expect(page.locator("#live-pod option")).to_have_text(
        ["Select a gVisor Pod", "workloads/demo-pod", "kube-team/demo-pod"]
    )
    expect(page.locator("#live-namespace")).to_have_value("")
    expect(page.locator("#live-namespace option")).to_have_text(
        ["All namespaces", "kube-team", "workloads"]
    )
    for selector in (
        "#toolbox-panel",
        "#resource-browser",
        "#network-workbench",
        "#guest-deploy",
        "#live-container-field",
        "#capability-insight",
    ):
        expect(page.locator(selector)).to_be_hidden()
    expect(page.locator("#gvisor-target")).to_contain_text("app, prepare")
    page.locator("#live-pod").select_option("other-namespace-uid")
    expect(page.locator("#gvisor-target")).to_contain_text("kube-team/demo-pod")
    if source == "gvisor":
        page.locator("#live-start").click()
        start = page.locator("#live-confirm-dialog").get_by_role(
            "button", name="Confirm", exact=True
        )
    else:
        start = page.locator("#live-start")
    with page.expect_request("**/streams") as started:
        start.click()
    assert started.value.post_data_json["source"] == source
    assert started.value.post_data_json["namespace"] == "kube-team"
    assert started.value.post_data_json["pod_uid"] == "other-namespace-uid"
    expect(page.locator("#live-records")).to_contain_text(
        "writev(fd=1" if source == "gvisor" else "Synthetic Sentry debug"
    )
    page.locator("#live-namespace").select_option("workloads")
    expect(page.locator("#live-pod option")).to_have_text(
        ["Select a gVisor Pod", "workloads/demo-pod"]
    )
    expect(page.locator("#live-start")).to_be_disabled()
    assert not live.processes.following
    page.locator("#live-pod").select_option("demo-pod-uid")
    expect(page.locator("#live-start")).to_be_enabled()
    replacement = pod_value("demo-pod", "app", "kube-team")
    replacement["metadata"]["uid"] = "replacement-uid"
    live.processes.created_pods[("kube-team", "demo-pod")] = replacement
    page.locator("#live-namespace").select_option("")
    page.locator("#live-pod").select_option("replacement-uid")
    replacement["metadata"]["uid"] = "replaced-again-uid"
    page.locator("#live-targets-refresh").click()
    expect(page.locator("#live-pod")).to_have_value("")
    expect(page.locator("#live-start")).to_be_disabled()
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='workload-logs']").click()
    expect(page.locator("#capability-insight #live-viewer")).to_be_visible()
    expect(page.locator("#live-source")).to_have_value("logs")
    expect(page.locator("#live-source-field")).to_be_visible()
    expect(page.locator("#live-viewer-title")).to_have_text("Quick insight")


def test_empty_gvisor_telemetry_links_to_library_without_toolbox(page: Page, live_workspace):
    url, live = live_workspace
    live.processes.empty_workloads = True
    page.goto(url + "/#insight/gvisor")
    expect(page).to_have_url(url + "/#gvisor-telemetry/activity")
    connect(page)
    expect(page.locator("#live-start")).to_be_disabled()
    expect(page.locator("#gvisor-empty")).to_contain_text("No special test Pod is required")
    expect(page.locator("#toolbox-panel")).to_be_hidden()
    expect(page.locator("#guest-deploy")).to_be_hidden()
    page.locator("#gvisor-empty").get_by_role("link", name="Library", exact=True).click()
    expect(page.locator("#library-view")).to_be_visible()
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='gvisor-telemetry']").click()
    expect(page.locator("#capability-content #live-viewer")).to_be_visible()
    expect(page.locator("#live-source")).to_have_value("gvisor")
    assert not live.processes.created_pods


def test_workload_policy_is_required_without_legacy_capture_fallback(page: Page, live_workspace):
    url, live = live_workspace
    control = live.processes.telemetry_control

    def legacy(value):
        if value["operation"] == "describe":
            return live.processes.telemetry_response({"scope": "sandbox"})
        return control(value)

    live.processes.telemetry_control = legacy
    page.goto(url + "/#gvisor-telemetry")
    connect(page)
    expect(page.locator("#guest-policy-state")).to_contain_text("Upgrade the node telemetry agent")
    expect(page.locator("#live-start")).to_be_disabled()
    assert not live.processes.telemetry_members
    live.processes.telemetry_control = control
    page.locator("#live-targets-refresh").click()
    expect(page.locator("#guest-policy-profile")).to_have_text("workload-observation")
    expect(page.locator("#live-start")).to_be_enabled()
    assert not live.processes.telemetry_members


def test_reviewed_ubuntu_deploy_shell_and_capture(page: Page, live_workspace):
    url, live = live_workspace
    live.processes.empty_workloads = True
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#toolbox-panel")).to_have_attribute("open", "")
    page.get_by_role("button", name="Show Pod YAML", exact=True).click()
    expect(page.locator("#toolbox-spec")).to_have_attribute("open", "")
    page.get_by_role("button", name="Copy Pod YAML", exact=True).click()
    assert "runtimeClassName: gvisor" in page.evaluate("navigator.clipboard.readText()")
    page.get_by_role("button", name="Review & deploy toolbox", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Deploy Ubuntu development toolbox?")
    expect(dialog).to_contain_text("runtimeClassName: gvisor")
    expect(dialog).to_contain_text("No existing Pod/node is restarted")
    expect(dialog).to_contain_text("SERVER-SIDE DRY-RUN:")
    expect(dialog).to_contain_text("CA file mounts are snapshots")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not live.processes.created_pods
    page.get_by_role("button", name="Review & deploy toolbox", exact=True).click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#toolbox-status")).to_contain_text("Created workloads/sj-ubuntu-toolbox")
    expect(page.locator("#resource-pod-name")).to_have_text("workloads/sj-ubuntu-toolbox")
    expect(page.locator("#resource-container-detail")).to_contain_text("multitool-net")
    page.get_by_role("button", name="Copy bash exec command", exact=True).click()
    context = next(
        profile["context"]
        for profile in page.request.get(url + "/api/clusters").json()
        if profile["id"] == "dev"
    )
    expect(page.locator("#resource-shell-command")).to_contain_text("--context " + context)
    assert "-- /bin/bash" in page.evaluate("navigator.clipboard.readText()")
    page.get_by_role("button", name="Capture guest syscalls", exact=True).click()
    expect(dialog).to_contain_text("workloads/sj-ubuntu-toolbox")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#operations-stream-pane #live-records")).to_contain_text("writev(fd=1")
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    assert len(live.processes.created_pods) == 1
    assert not live.processes.following
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_library_ubuntu_basic_namespace_command_and_reviewed_deployment(page: Page, live_workspace):
    url, live = live_workspace
    live.processes.namespace_names.append("testing")
    page.goto(url + "/#library")
    expect(page.locator("#page-title")).to_have_text("Library")
    expect(page.get_by_role("link", name="Policies", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Library", exact=True)).to_have_attribute(
        "aria-current", "page"
    )
    library = page.locator("#library-view")
    expect(library.get_by_role("listitem")).to_have_count(2)
    expect(page.locator("#library-list").locator("form, select, pre")).to_have_count(0)
    deploy = page.locator('[data-entry-id="ubuntu-basic"]').get_by_role(
        "button", name="Deploy", exact=True
    )
    expect(deploy).to_be_enabled()
    setup = page.get_by_role("dialog", name="Deploy ubuntu-basic", exact=True)
    expect(setup).to_be_hidden()
    deploy.click()
    expect(page.locator("#library-ubuntu-target")).to_contain_text("No cluster is connected")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    expect(page.locator("#library-ubuntu-command")).to_be_empty()
    expect(page.locator("#library-ubuntu-copy-command")).to_be_disabled()
    expect(page.locator("#library-ubuntu-command-note")).to_contain_text(
        "No parameters need to be filled in manually"
    )
    page.locator("#library-ubuntu-connect").click()
    expect(setup).to_be_visible()
    expect(page.locator("#library-ubuntu-target")).to_contain_text("Cluster context:")
    expect(page.locator("#library-ubuntu-spec")).not_to_have_attribute("open", "")
    page.keyboard.press("Escape")
    expect(setup).to_be_hidden()
    expect(deploy).to_be_focused()
    deploy.click()
    expect(page.locator("#library-ubuntu-namespace option")).to_have_count(3)
    expect(page.locator("#library-ubuntu-command")).to_contain_text("--namespace workloads")
    page.locator("#library-ubuntu-namespace").select_option("testing")
    expect(page.locator("#library-ubuntu-command")).to_contain_text("--namespace testing")
    page.get_by_role("button", name="Preview YAML & command", exact=True).click()
    expect(page.locator("#library-ubuntu-yaml")).to_contain_text("namespace: testing")
    expect(page.locator("#library-ubuntu-command")).to_contain_text("--namespace testing create -f")
    expect(page.locator("#library-ubuntu-command")).to_contain_text(
        "/library/ubuntu-basic--deploy--1.yaml"
    )
    page.get_by_role("button", name="Copy deploy command", exact=True).click()
    copied = page.evaluate("navigator.clipboard.readText()")
    assert "KUBECONFIG=" in copied and "--context sj-aks-" in copied
    assert "<<" not in copied and "\n" not in copied
    assert not live.processes.created_pods

    pending = []
    review_path = "**/api/live/connections/*/toolbox/plan"
    page.route(review_path, lambda route: pending.append(route))
    with page.expect_request(review_path):
        page.get_by_role("button", name="Review & deploy ubuntu-basic", exact=True).click()
    expect(page.locator("#library-ubuntu-review")).to_have_text("Reviewing...")
    expect(page.locator("#library-ubuntu-review")).to_be_disabled()
    setup.get_by_role("button", name="Close", exact=True).click()
    with page.expect_response(review_path):
        pending.pop().continue_()
    expect(page.locator("#live-job-state")).to_contain_text("succeeded")
    expect(page.locator("#live-confirm-dialog")).to_be_hidden()
    assert not live.processes.created_pods
    page.unroute(review_path)
    deploy.click()

    page.get_by_role("button", name="Review & deploy ubuntu-basic", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Deploy ubuntu-basic?")
    expect(dialog).to_contain_text("namespace: testing")
    expect(dialog).to_contain_text("SERVER-SIDE DRY-RUN:")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert not live.processes.created_pods
    page.get_by_role("button", name="Review & deploy ubuntu-basic", exact=True).click()
    apply_path = "**/api/live/connections/*/toolbox/apply"
    page.route(apply_path, lambda route: pending.append(route))
    with page.expect_request(apply_path):
        dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#library-ubuntu-review")).to_have_text("Deploying...")
    expect(page.locator("#library-ubuntu-review")).to_be_disabled()
    with page.expect_response(apply_path):
        pending.pop().continue_()
    page.unroute(apply_path)
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Created testing/ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_have_text("Deploy another ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    page.locator("#library-ubuntu-namespace").select_option("workloads")
    expect(page.locator("#library-ubuntu-review")).to_have_text("Review & deploy ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    page.locator("#library-ubuntu-namespace").select_option("testing")
    expect(page.locator("#library-ubuntu-review")).to_have_text("Deploy another ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    assert len(live.processes.created_pods) == 1
    for width in (1440, 1024, 390):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert setup.evaluate("(dialog) => dialog.scrollWidth <= dialog.clientWidth")
    page.set_viewport_size({"width": 1440, "height": 1000})
    setup.get_by_role("button", name="Close", exact=True).click()
    expect(setup).to_be_hidden()
    deploy.click()
    expect(page.locator("#library-ubuntu-review")).to_have_text("Deploy another ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Created testing/ubuntu-basic")
    for _ in range(2):
        page.get_by_role("button", name="Deploy another ubuntu-basic", exact=True).click()
        expect(dialog).to_contain_text("generateName: ubuntu-basic-")
        expect(page.locator("#library-ubuntu-review")).to_have_text("Reviewing...")
        expect(page.locator("#library-ubuntu-review")).to_be_disabled()
        dialog.get_by_role("button", name="Confirm", exact=True).click()
        expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    names = [name for namespace, name in live.processes.created_pods if namespace == "testing"]
    assert len(set(names)) == 3 and all(name.startswith("ubuntu-basic-") for name in names)
    setup.get_by_role("button", name="Close", exact=True).click()
    choose_cluster(page, "other-local-context")
    expect(page.locator("#library-ubuntu-command")).to_be_empty()
    expect(page.locator("#library-ubuntu-yaml")).to_be_empty()
    expect(page.locator("#library-ubuntu-copy-command")).to_be_disabled()
    expect(page.locator("#library-ubuntu-review")).to_be_disabled()
    expect(deploy).to_be_enabled()
    deploy.click()
    expect(page.locator("#library-ubuntu-target")).to_contain_text("No cluster is connected")
    expect(page.locator("#library-ubuntu-command")).to_be_empty()


def test_toolbox_stale_form_and_cluster_switch_clear_reviews(page: Page, live_workspace):
    url, live = live_workspace
    open_cluster(page, url)
    connect(page)
    expect(page.locator("#toolbox-yaml")).to_contain_text("kind: Pod")
    page.locator("#toolbox-name").fill("changed-toolbox")
    expect(page.locator("#toolbox-yaml")).to_be_empty()
    expect(page.locator("#toolbox-copy")).to_be_disabled()
    live.processes.toolbox_failure = True
    page.get_by_role("button", name="Review & deploy toolbox", exact=True).click()
    expect(page.locator("#toolbox-error")).to_contain_text("admission denied")
    assert not live.processes.created_pods
    choose_cluster(page, "other-local-context")
    expect(page.locator("#toolbox-yaml")).to_be_empty()
    expect(page.locator("#toolbox-review")).to_be_disabled()


@pytest.mark.parametrize("has_workload_namespace", [False, True])
def test_library_namespace_creation_before_and_after_connecting(
    page: Page, live_workspace, has_workload_namespace: bool
):
    url, live = live_workspace
    if not has_workload_namespace:
        live.processes.namespace_names = ["kube-system", "kyverno"]
    page.goto(url + "/#library")
    page.locator('[data-entry-id="ubuntu-basic"]').get_by_role(
        "button", name="Deploy", exact=True
    ).click()
    namespace = page.locator("#library-ubuntu-namespace")
    expect(namespace.locator("option", has_text="Create new namespace")).to_have_count(1)
    namespace.select_option("__create_namespace__")
    expect(page.locator("#library-ubuntu-namespace-new")).to_be_visible()
    expect(page.locator("#library-ubuntu-namespace-create")).to_have_count(0)
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    expect(page.locator("#library-ubuntu-namespace-connection-note")).to_be_visible()
    name = page.locator("#library-ubuntu-namespace-name")
    name.fill("library-testing")
    page.locator("#library-ubuntu-connect").click()
    expect(namespace).to_have_value("__create_namespace__")
    expect(name).to_have_value("library-testing")
    expect(page.locator("#library-ubuntu-namespace-connection-note")).to_be_hidden()
    expect(page.locator("#library-ubuntu-namespace-new")).to_be_visible()
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    command = page.locator("#library-ubuntu-command")
    expect(command).to_contain_text("--namespace library-testing")
    expect(command).to_contain_text("--context sj-aks-")
    expect(command).not_to_contain_text("<CONTEXT>")
    expect(command).to_contain_text("namespace-library-testing--1.yaml")
    expect(command).to_contain_text(" && ")
    name.fill("INVALID-NAME")
    assert not name.evaluate("(input) => input.checkValidity()")
    name.fill("library-testing")
    deploy = page.get_by_role("button", name="Review & deploy ubuntu-basic", exact=True)
    deploy.click()
    confirm = page.locator("#live-confirm-dialog")
    expect(confirm).to_contain_text("Deploy ubuntu-basic?")
    expect(confirm).to_contain_text("pod-security.kubernetes.io/enforce: restricted")
    expect(confirm).to_contain_text("One confirmation creates the restricted namespace")
    expect(confirm).to_contain_text("Pod admission cannot be checked until the namespace exists")
    confirm.get_by_role("button", name="Cancel", exact=True).click()
    assert not live.processes.created_namespaces and not live.processes.created_pods
    deploy.click()
    confirm.get_by_role("button", name="Confirm", exact=True).click()
    expect(namespace).to_have_value("library-testing")
    expect(page.locator("#library-ubuntu-namespace-new")).to_be_hidden()
    expect(page.locator("#library-ubuntu-status")).to_contain_text(
        "Created library-testing/ubuntu-basic"
    )
    expect(command).to_contain_text("--namespace library-testing")
    expect(command).not_to_contain_text("<NAMESPACE>")
    assert set(live.processes.created_namespaces) == {"library-testing"}
    assert any(
        namespace == "library-testing" and name.startswith("ubuntu-basic-")
        for namespace, name in live.processes.created_pods
    )
    expect(page.locator("#library-ubuntu-review")).to_have_text("Deploy another ubuntu-basic")
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()


def test_combined_namespace_pod_failure_is_reported_and_can_retry_without_recreation(
    page: Page, live_workspace
):
    url, live = live_workspace
    page.goto(url + "/#library")
    page.locator('[data-entry-id="ubuntu-basic"]').get_by_role(
        "button", name="Deploy", exact=True
    ).click()
    page.locator("#library-ubuntu-connect").click()
    namespace = page.locator("#library-ubuntu-namespace")
    namespace.select_option("__create_namespace__")
    page.locator("#library-ubuntu-namespace-name").fill("retained")
    deploy = page.get_by_role("button", name="Review & deploy ubuntu-basic", exact=True)
    deploy.click()
    confirm = page.locator("#live-confirm-dialog")
    expect(confirm).to_be_visible()
    live.processes.toolbox_failure = True
    confirm.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#library-ubuntu-error")).to_contain_text(
        "Namespace retained was created and retained"
    )
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Namespace retained remains")
    expect(namespace).to_have_value("retained")
    assert not live.processes.created_pods
    assert len(live.processes.created_namespaces) == 1
    live.processes.toolbox_failure = False
    deploy.click()
    expect(confirm).to_contain_text("SERVER-SIDE DRY-RUN:")
    confirm.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Created retained/ubuntu-basic")
    assert len(live.processes.created_namespaces) == 1


@pytest.mark.parametrize("namespace", [None, "review-target"])
def test_library_review_connects_first_without_defaulting_the_namespace(
    page: Page, live_workspace, namespace: str | None
):
    url, live = live_workspace
    page.goto(url + "/#library")
    page.locator('[data-entry-id="ubuntu-basic"]').get_by_role(
        "button", name="Deploy", exact=True
    ).click()
    review = page.locator("#library-ubuntu-review")
    expect(review).to_be_enabled()
    expect(page.locator("#library-ubuntu-prerequisites")).to_contain_text(
        "connect the selected cluster"
    )
    if namespace:
        page.locator("#library-ubuntu-namespace").select_option("__create_namespace__")
        page.locator("#library-ubuntu-namespace-name").fill(namespace)
    review.click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    confirmation = page.locator("#live-confirm-dialog")
    if namespace:
        expect(confirmation).to_be_visible()
        expect(confirmation).to_contain_text("namespace: " + namespace)
        assert not live.processes.created_namespaces and not live.processes.created_pods
        confirmation.get_by_role("button", name="Confirm", exact=True).click()
        expect(page.locator("#library-ubuntu-status")).to_contain_text(
            f"Created {namespace}/ubuntu-basic"
        )
    else:
        expect(page.locator("#library-ubuntu-error")).to_contain_text(
            "Select an existing namespace"
        )
        expect(page.locator("#library-ubuntu-namespace")).to_have_value("")
        expect(confirmation).to_be_hidden()
        expect(review).to_be_enabled()
        assert not live.processes.created_namespaces and not live.processes.created_pods


def test_library_review_without_discovery_explains_how_to_select_a_cluster(
    page: Page, live_workspace
):
    url, live = live_workspace
    page.route(
        "**/api/live/azure/discovered",
        lambda route: route.fulfill(
            json={
                "clusters": [],
                "missing_contexts": [],
                "warnings": [],
                "checked_at": None,
                "expires_in": 0,
            }
        ),
    )
    page.goto(url + "/#library")
    page.locator('[data-entry-id="ubuntu-basic"]').get_by_role(
        "button", name="Deploy", exact=True
    ).click()
    page.locator("#library-ubuntu-review").click()
    expect(page.locator("#live-error")).to_contain_text("Get clusters")
    expect(page.locator("#live-confirm-dialog")).to_be_hidden()
    assert not live.connections
    assert not live.processes.created_namespaces and not live.processes.created_pods


def test_library_search_tags_file_editor_view_deploy_and_delete(page: Page, live_workspace):
    url, live = live_workspace
    page.goto(url + "/#library")
    library = page.locator("#library-view")
    example = library.get_by_role("listitem").filter(
        has=page.get_by_role("heading", name="ubuntu-basic", exact=True)
    )
    expect(example).to_contain_text("networking")
    example.get_by_role("button", name="View", exact=True).click()
    viewer = page.locator("#library-view-dialog")
    expect(viewer).to_be_visible()
    expect(page.locator("#library-view-yaml")).to_contain_text("runtimeClassName: gvisor")
    viewer.get_by_role("button", name="Copy YAML", exact=True).click()
    original = page.evaluate("navigator.clipboard.readText()")
    assert "kind: Pod" in original
    assert not live.connections
    viewer.get_by_role("button", name="Close", exact=True).click()

    page.get_by_role("button", name="Add workload file", exact=True).click()
    editor = page.locator("#library-editor-dialog")
    expect(editor).to_be_visible()
    text = original.replace("name: ubuntu-basic", "name: smoke-test", 1)
    page.locator("#library-file").set_input_files(
        {"name": "smoke-test.yaml", "mimeType": "application/yaml", "buffer": text.encode()}
    )
    expect(page.locator("#library-yaml")).to_have_value(text)
    page.locator("#library-name").fill("Smoke test")
    page.locator("#library-description").fill("A custom curl test")
    page.locator("#library-tags").fill("smoke, networking")
    page.get_by_role("button", name="Save workload file", exact=True).click()
    expect(editor).to_be_hidden()
    expect(library.get_by_role("listitem")).to_have_count(3)
    assert not live.processes.created_pods
    page.locator("#library-source-filter").select_option("custom")
    page.locator("#library-tag-filter").select_option("smoke")
    expect(library.get_by_role("listitem")).to_have_count(1)
    page.locator("#library-search").fill("no matching entry")
    expect(page.locator("#library-empty")).to_be_visible()
    page.locator("#library-search").fill("curl")
    custom = library.get_by_role("listitem")
    expect(custom).to_contain_text("Smoke test")
    custom.get_by_role("button", name="Edit", exact=True).click()
    page.locator("#library-description").fill("Edited curl test")
    page.get_by_role("button", name="Save workload file", exact=True).click()
    expect(custom).to_contain_text("Edited curl test")
    custom.get_by_role("button", name="Deploy", exact=True).click()
    setup = page.locator("#library-ubuntu-dialog")
    expect(page.locator("#library-ubuntu-target")).to_contain_text("No cluster is connected")
    page.locator("#library-ubuntu-connect").click()
    expect(page.locator("#library-ubuntu-review")).to_be_enabled()
    expect(page.locator("#library-ubuntu-command")).to_contain_text("--2.yaml")
    page.get_by_role("button", name="Review & deploy smoke-test", exact=True).click()
    confirmation = page.locator("#live-confirm-dialog")
    expect(confirmation).to_contain_text("Deploy Smoke test?")
    expect(confirmation).to_contain_text("name: smoke-test")
    confirmation.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Created workloads/smoke-test")
    created = next(key for key in live.processes.created_pods if key[0] == "workloads")
    assert created[1].startswith("smoke-test-")
    setup.get_by_role("button", name="Close", exact=True).click()
    custom.get_by_role("button", name="Delete", exact=True).click()
    deletion = page.locator("#library-delete-dialog")
    expect(deletion).to_contain_text("Running Pods")
    deletion.get_by_role("button", name="Cancel", exact=True).click()
    expect(custom).to_have_count(1)
    custom.get_by_role("button", name="Delete", exact=True).click()
    deletion.get_by_role("button", name="Delete file", exact=True).click()
    expect(page.locator("#library-empty")).to_be_visible()
    assert created in live.processes.created_pods
    page.reload()
    expect(library.get_by_role("listitem")).to_have_count(2)
    expect(library).to_contain_text("ubuntu-basic")


def test_library_swarm_bundle_requires_fresh_namespace_and_reports_creation(
    page: Page, live_workspace
):
    url, live = live_workspace
    entry = page.request.get(url + "/api/library/agent-swarm").json()
    value = {key: entry[key] for key in ("name", "description", "tags", "yaml", "revision")}
    value["yaml"] = value["yaml"].replace(
        "registry.example.invalid/straightjacket-agent-swarm:operator-build-required",
        "test.invalid/swarm@sha256:" + "1" * 64,
    )
    value["yaml"] = value["yaml"].replace("operator-select-real-model-before-deploy", "gpt-4o-mini")
    assert page.request.put(url + "/api/library/agent-swarm", data=value).status == 200
    page.goto(url + "/#library")
    page.locator('[data-entry-id="agent-swarm"]').get_by_role(
        "button", name="Deploy", exact=True
    ).click()
    expect(page.locator("#library-ubuntu-copy-command")).to_be_disabled()
    page.locator("#library-ubuntu-connect").click()
    expect(page.locator("#library-ubuntu-namespace")).to_have_value("__create_namespace__")
    page.locator("#library-ubuntu-namespace-name").fill("swarm-example")
    expect(page.locator("#library-ubuntu-command")).to_contain_text("--namespace swarm-example")
    expect(page.locator("#library-ubuntu-copy-command")).to_be_enabled()
    page.get_by_role("button", name="Review & deploy agent-swarm", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("15 reviewed resources")
    expect(dialog).to_contain_text("CiliumNetworkPolicy")
    expect(dialog).not_to_contain_text("{namespace}")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#library-ubuntu-status")).to_contain_text("Created 15 resources")
    expect(page.locator("#library-ubuntu-error")).to_be_empty()
    expect(page.locator("#library-ubuntu-namespace-name")).to_have_value("")
    expect(page.locator("#library-ubuntu-copy-command")).to_be_disabled()
    assert len(live.processes.created_pods) == 13


def test_network_architecture_keeps_credentials_outside_workloads(page: Page, live_workspace):
    url, _ = live_workspace
    page.goto(url + "/#architecture/network/credential-gateway")
    detail = page.locator("#architecture-detail")
    expect(detail).to_contain_text("outside gVisor workload sandboxes")
    expect(detail).to_contain_text("DynamicResolver is not enabled")
    expect(detail.get_by_role("link", name="Swarm example", exact=True)).to_have_count(0)
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 1000})
        expect(page.get_by_role("link", name="Agent swarm", exact=True)).to_have_count(0)
        expect(page.get_by_role("link", name="Networking", exact=True)).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.goto(url + "/#architecture/network/credential-secret")
    expect(detail).to_contain_text("Secret is never mounted in workload Pods")
    expect(detail).to_contain_text("creates and rotates")
    page.goto(url + "/#architecture/network/credential-upstream")
    expect(detail).to_contain_text("one exact hostname on HTTPS/443")


def test_transparent_credential_editor_uses_core_review_and_original_url(
    page: Page, live_workspace, monkeypatch
):
    from straightjacket_companion.credential_gateway import CredentialGateway

    calls = []

    async def core(_self, connection, arguments):
        calls.append(arguments)
        if arguments == ["status", "--transparent"]:
            return {"ready": True, "secret_values_read": False}
        if arguments[0] == "configure":
            assert "--transparent" in arguments
            assert arguments[arguments.index("--header") + 1] == "X-Service-Token"
            return {
                "clusterUID": connection.cluster_uid,
                "server": connection.server,
                "route": {"transparent": True},
                "snapshot": {"pods": {"worker": {"uid": "worker-uid"}}},
                "documents": [
                    {
                        "apiVersion": "cilium.io/v2",
                        "kind": "CiliumClusterwideNetworkPolicy",
                        "metadata": {"name": "sj-credential-transparent-default"},
                        "spec": {"endpointSelector": {"matchLabels": {"app": "worker"}}},
                    }
                ],
            }
        assert arguments[0] == "apply-reviewed"
        reviewed = json.loads(Path(arguments[2]).read_text())
        assert reviewed["route"]["transparent"] is True
        return {
            "applied": ["CiliumClusterwideNetworkPolicy//sj-credential-transparent-default"],
            "secret_values_read": False,
            "enforcement_verified": False,
        }

    monkeypatch.setattr(CredentialGateway, "core", core)
    url, _ = live_workspace
    page.goto(url + "/#capability/credential-gateway")
    page.locator("#setting-injection_mode").select_option("transparent")
    expect(page.locator("#setting-tls_secret")).to_be_enabled()
    page.locator("#setting-upstream_host").fill("service.example.org")
    page.locator("#setting-header").fill("X-Service-Token")
    page.get_by_role("button", name="Inspect credential injection readiness", exact=True).click()
    expect(page.locator("#credential-gateway-status")).to_contain_text("safe Hubble redaction")
    page.get_by_role("button", name="Review & apply credential route", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Apply transparent credential injection?")
    expect(dialog).to_contain_text("Applications keep their original HTTPS URL")
    expect(dialog).to_contain_text("https://service.example.org")
    expect(dialog).to_contain_text("CiliumClusterwideNetworkPolicy")
    expect(dialog).not_to_contain_text("HTTPRouteFilter")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(
        page.get_by_role("button", name="Review & apply credential route", exact=True)
    ).to_be_enabled()
    expect(page.locator("#live-job-state")).to_contain_text("succeeded")
    expect(page.locator("#capability-form-error")).to_be_empty()
    assert any(args[0] == "apply-reviewed" for args in calls)


def test_credential_gateway_editor_reviews_nonsecret_fixed_route(page: Page, live_workspace):
    url, live = live_workspace
    page.goto(url + "/#capability/credential-gateway")
    expect(
        page.get_by_role("heading", name="External HTTP credentials", exact=True)
    ).to_be_visible()
    expect(page.locator("#setting-caller_namespace")).to_have_value("swarm-example")
    expect(page.locator("#setting-methods")).to_have_value("POST")
    page.locator("#setting-injection_mode").select_option("gateway")
    page.get_by_role("button", name="Inspect credential injection readiness", exact=True).click()
    expect(page.locator("#credential-gateway-status")).to_contain_text("Controller ready")
    expect(page.locator("#credential-gateway-status")).to_contain_text("No Secret values")
    page.locator("#setting-path_prefix").fill("/v1/chat/completions")
    page.get_by_role("button", name="Review & apply credential route", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("Apply external credential-injection route?")
    expect(dialog).to_contain_text("POST /v1/chat/completions")
    expect(dialog).to_contain_text("https://api.openai.com")
    expect(dialog).to_contain_text("Secret values stay outside the browser")
    expect(dialog).to_contain_text("api.openai.com")
    expect(dialog).not_to_contain_text("credential-secret-uid")
    expect(dialog).not_to_contain_text("sk-")
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#capability-form-error")).to_be_empty()
    expect(page.locator("#live-job-state")).to_contain_text("succeeded")
    for _ in range(100):
        if len(live.processes.credential_resources) == 5:
            break
        page.wait_for_timeout(50)
    assert len(live.processes.credential_resources) == 5
