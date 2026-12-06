import re
import threading
import time
from contextlib import contextmanager

import pytest
import uvicorn
from conftest import FakeEngine
from playwright.sync_api import expect, sync_playwright
from test_processing import STATUS, TELEMETRY

from straightjacket_engine_console.app import create_app

pytestmark = pytest.mark.browser


@contextmanager
def serve(engine):
    server = uvicorn.Server(
        uvicorn.Config(create_app(engine), host="127.0.0.1", port=0, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


@pytest.fixture
def workspace(tmp_path):
    engine = FakeEngine(tmp_path)
    with serve(engine) as url:
        yield url, engine


@pytest.fixture
def page():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        try:
            yield page
            assert not errors
        finally:
            browser.close()


def test_console_has_one_engine_and_refuses_a_replacement(page, workspace):
    url, engine = workspace
    engine.observed_uid = "wrong-engine"
    page.goto(url)
    expect(page.locator("#console-error")).to_contain_text("identity changed")
    expect(page.locator("#engine-state")).to_contain_text("unavailable")
    assert not engine.connections
    assert page.locator("#cluster-picker").count() == 0
    page.locator("#grafana-connect").click()
    expect(page.locator("#processing-open-setup")).to_be_visible()
    expect(page.locator("#processing-open-setup")).to_contain_text("workload companion")
    engine.observed_uid = str(engine.settings.engine_cluster_uid)
    page.locator("#processing-open-connect-selected").click()
    expect(page.locator("#processing-open-access")).to_be_visible()
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    page.get_by_role("button", name="Cancel", exact=True).click()
    page.get_by_role("button", name="Switch companion", exact=True).click()
    expect(
        page.get_by_role("menuitem", name="Straightjacket Companion", exact=True)
    ).to_have_attribute("href", "http://127.0.0.1:8000")


@pytest.mark.parametrize("width", [1440, 768, 390, 320])
def test_processing_navbar_matches_workload_style_without_sharing_connection(
    page, workspace, width
):
    url, engine = workspace
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(url)
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    connections = set(engine.connections)
    expect(page.locator("#engine-connect")).to_be_hidden()
    expect(page.get_by_role("button", name="Disconnect engine", exact=True)).to_be_visible()
    assert page.locator("header img").count() == 0
    assert page.locator(".topbar-inner").bounding_box()["height"] == 64
    assert page.locator("header > a").count() == 0
    trigger = page.get_by_role("button", name="Switch companion", exact=True)
    menu = page.get_by_role("menu", name="Companion apps")
    trigger.focus()
    page.keyboard.press("ArrowDown")
    link = menu.get_by_role("menuitem", name="Straightjacket Companion", exact=True)
    expect(link).to_be_focused()
    expect(trigger).to_have_attribute("aria-expanded", "true")
    expect(link).to_have_attribute("href", "http://127.0.0.1:8000")
    expect(link).to_have_attribute("target", "_blank")
    expect(link).to_have_attribute("rel", "noopener noreferrer")
    assert link.bounding_box()["height"] == 36
    page.keyboard.press("Escape")
    expect(menu).to_be_hidden()
    expect(trigger).to_be_focused()
    trigger.click()
    page.locator(".intro").click()
    expect(menu).to_be_hidden()
    trigger.click()
    page.keyboard.press("Tab")
    expect(menu).to_be_hidden()
    trigger.click()
    requests = []
    page.on("request", lambda request: requests.append(request))
    page.context.route(
        "http://127.0.0.1:8000/**",
        lambda route: route.fulfill(
            content_type="text/html", body="<h1>Straightjacket Companion</h1>"
        ),
    )
    with page.expect_popup() as popup:
        link.click()
    expect(popup.value.get_by_role("heading")).to_have_text("Straightjacket Companion")
    assert popup.value.evaluate("window.opener === null")
    popup.value.close()
    expect(menu).to_be_hidden()
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    assert set(engine.connections) == connections
    assert not any(request.method in ("POST", "DELETE") for request in requests)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("button", name="Disconnect engine", exact=True).click()
    expect(page.get_by_role("button", name="Retry engine connection", exact=True)).to_be_visible()


def test_missing_calico_is_visible_even_with_an_engine_connection(page, workspace):
    url, engine = workspace
    engine.network_ready = False
    page.goto(url)
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    expect(page.locator("#network-readiness")).to_contain_text("Network platform degraded")
    expect(page.locator("#network-readiness")).to_contain_text("calico-system/calico-node")
    expect(page.locator("#network-readiness")).to_contain_text(
        "do not prove working network isolation"
    )


@pytest.mark.parametrize("width", [1440, 390])
def test_counts_are_engine_only_and_separate_recorded_data_from_replay(page, workspace, width):
    url, _ = workspace
    page.set_viewport_size({"width": width, "height": 1000})
    calls = []

    def counts(route):
        calls.append(route.request.post_data_json)
        row = {**TELEMETRY["sources"][0], "latest_acceptance": "2020-01-01T00:00:00Z"}
        route.fulfill(
            json={
                **STATUS,
                "context": "test-engine",
                "observed_at": "2026-01-01T00:00:00Z",
                "sources": [row, {**row, "mode": "replay", "accepted": 1000, "projected": 1000}],
            }
        )

    page.route("**/api/connections/*/processing", counts)
    page.goto(url)
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    expect(page.locator("#selected-cluster-name")).to_have_text("Test processing engine")
    page.locator("#processing-read").click()
    expect(page.locator("#processing-state")).to_contain_text("First allow")
    assert not calls
    page.locator("#processing-ack").check()
    page.locator("#processing-auto").uncheck()
    page.locator("#processing-read").click()
    card = page.locator('[data-processing-source="activity"]')
    expect(card).to_contain_text("12 received")
    expect(card).to_contain_text("10 ready to query")
    expect(card).to_contain_text("No recent events")
    expect(page.locator("#processing-sources article")).to_have_count(8)
    page.locator("#processing-mode").select_option("replay")
    expect(card).to_contain_text("1,000 received")
    page.locator("#engine-disconnect").click()
    expect(page.locator("#processing-results")).to_be_hidden()
    assert calls == [{"acknowledge_loopback": True}]
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


@pytest.mark.parametrize("width", [1440, 390])
def test_dashboard_acknowledgements_popups_and_connection_owned_cleanup(page, workspace, width):
    url, _ = workspace
    page.set_viewport_size({"width": width, "height": 1000})
    active, calls = {}, []

    def interfaces(route):
        request = route.request
        service = request.url.split("?")[0].rsplit("/", 1)[-1]
        calls.append(request.method)
        if request.method == "POST":
            assert request.post_data_json == {
                "acknowledge_loopback": True,
                "acknowledge_admin": service == "flink",
            }
            active[service] = {
                "id": service + "-test",
                "service": service,
                "state": "connected",
                "url": ("https" if service == "grafana" else "http") + "://127.0.0.1:51234/",
                "expires_at": "2099-01-01T00:00:00Z",
                "public_ca": "fixture public CA" if service == "grafana" else None,
            }
            route.fulfill(json=active[service])
        elif request.method == "DELETE":
            assert "tunnel=" + service + "-test" in request.url
            active.pop(service, None)
            route.fulfill(status=204)
        else:
            route.fulfill(json=list(active.values()))

    page.route("**/processing/interfaces**", interfaces)
    page.context.route(
        re.compile(r"https?://127\.0\.0\.1:51234/.*"),
        lambda route: route.fulfill(content_type="text/html", body="<h1>Test dashboard</h1>"),
    )
    page.goto(url)
    expect(page.locator("#engine-state")).to_have_text("Processing engine connected")
    page.locator("#flink-connect").click()
    expect(page.locator("#processing-open-confirm")).to_be_disabled()
    assert not calls
    page.locator("#processing-open-admin").check()
    with page.expect_popup() as popup:
        page.locator("#processing-open-confirm").click()
    expect(popup.value.get_by_role("heading")).to_have_text("Test dashboard")
    assert popup.value.evaluate("window.opener === null")
    popup.value.close()
    page.locator("#grafana-connect").click()
    page.evaluate("window.open = () => null")
    page.locator("#processing-open-confirm").click()
    expect(page.locator("#interfaces-state")).to_contain_text("browser blocked")
    expect(page.locator("#grafana-open")).to_have_attribute("target", "_blank")
    page.locator('[data-interface="grafana"] summary').click()
    expect(page.locator("#grafana-ca")).to_have_attribute("href", re.compile("^blob:"))
    with page.expect_response(
        lambda response: response.request.method == "DELETE" and "/grafana?" in response.url
    ):
        page.locator("#engine-disconnect").click()
    expect(page.locator("#grafana-open")).to_be_hidden()
    expect(page.locator("#flink-open")).to_be_hidden()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
