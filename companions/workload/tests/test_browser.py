import json
import re
import shlex
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from conftest import REPOSITORY
from fastapi import FastAPI
from live_fakes import SUBSCRIPTIONS, fake_live
from playwright.sync_api import Page, Route, expect, sync_playwright
from straightjacket_profiles.dns import effective_domains
from test_api import manifest
from test_live import completed, new_tab

from straightjacket_companion.app import create_app

pytestmark = pytest.mark.browser


@contextmanager
def serve(app: FastAPI) -> Iterator[str]:
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="error",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[str]:
    live = fake_live(tmp_path)
    with serve(create_app(tmp_path / "browser.db", REPOSITORY, live=live)) as url:
        with httpx.Client(base_url=url) as client:
            prepare_discovered(client, live)
        yield url


@pytest.fixture
def page() -> Iterator[Page]:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1440, "height": 1000},
            permissions=["clipboard-read", "clipboard-write"],
        )
        page = context.new_page()
        errors: list[str] = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        try:
            yield page
            assert not errors
        finally:
            browser.close()


def choose_cluster(page: Page, name: str) -> None:
    page.get_by_role("button", name="Select cluster", exact=True).click()
    page.get_by_role("searchbox", name="Search clusters", exact=True).fill(name)
    page.get_by_role("option", name=name, exact=True).click()
    expect(page.locator("#selected-cluster-name")).to_have_text(name)


def view_profile(page: Page, name: str = "development") -> None:
    card = page.locator("article[data-profile-id]").filter(
        has=page.get_by_role("heading", name=name, exact=True)
    )
    card.get_by_role("button", name="View profile", exact=True).click()
    expect(page.locator("#profile-details")).to_be_visible()


def prepare_discovered(client, live, primary="straightjacket-dev") -> None:
    live.processes.cluster_names = {
        SUBSCRIPTIONS[0]: primary,
        SUBSCRIPTIONS[1]: "other-local-context",
    }
    client.headers["Origin"] = str(client.base_url).rstrip("/")
    new_tab(client)
    result = completed(client, client.post("/api/live/azure/discover"))["result"]
    for cluster in result["clusters"]:
        context = "sj-aks-" + cluster["key"]
        value = {
            "name": "straightjacket-dev" if cluster["name"] == primary else cluster["name"],
            "context": context,
        }
        if cluster["name"] == primary:
            assert client.put("/api/clusters/dev", json=value).is_success
        else:
            assert client.post("/api/clusters", json=value).is_success
        imported = completed(
            client,
            client.post(
                "/api/live/azure/import", json={"cluster": cluster["key"], "confirmed": True}
            ),
        )
        assert imported["state"] == "succeeded", imported
    live.processes.calls.clear()


def test_cluster_picker_excludes_legacy_workspaces_and_unrelated_contexts(
    page: Page, workspace: str
) -> None:
    assert page.request.post(
        workspace + "/api/clusters",
        data={"name": "Deleted AKS workspace", "context": "obsolete-local-context"},
    ).ok
    page.goto(workspace)
    page.get_by_role("button", name="Select cluster", exact=True).click()
    expect(page.get_by_role("option")).to_have_count(2)
    assert page.get_by_role("option").evaluate_all(
        "(options) => options.map(option => option.getAttribute('aria-label'))"
    ) == ["straightjacket-dev", "other-local-context"]
    assert page.get_by_text("Saved cluster workspaces", exact=True).count() == 0
    assert page.get_by_text("Import a local context", exact=True).count() == 0
    page.keyboard.press("Escape")
    page.reload()
    choose_cluster(page, "other-local-context")
    expect(page.locator("header #live-inspect")).to_be_enabled()
    inspected = []
    page.on(
        "request",
        lambda request: (
            inspected.append(request.url) if request.url.endswith("/api/live/inspect") else None
        ),
    )
    page.route(
        "**/api/live/azure/discovered",
        lambda route: route.fulfill(
            json={
                "clusters": [],
                "warnings": [],
                "missing_contexts": [],
                "checked_at": None,
                "expires_in": 0,
            }
        ),
    )
    page.goto(workspace + "/?rediscovery-required#insight/nodes")
    expect(page.locator("#live-view")).to_be_visible()
    expect(page.locator("#selected-cluster-name")).to_have_text("Select a cluster")
    expect(page.locator("header #live-inspect")).to_be_disabled()
    assert not inspected
    page.get_by_role("button", name="Select cluster", exact=True).click()
    picker = page.get_by_role("dialog", name="Choose cluster", exact=True)
    expect(picker.locator("#cluster-no-results")).to_have_text("No discovered clusters")
    assert picker.get_by_text("Connection details", exact=True).count() == 0
    assert picker.get_by_text("Not connected.", exact=True).count() == 0
    page.keyboard.press("Escape")
    page.locator("[data-view='profiles']").click()
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    page.get_by_role("button", name="gVisor", exact=True).click()
    page.get_by_role("link", name="gVisor settings & copy-only commands").click()
    page.get_by_role("tab", name="Commands", exact=True).click()
    expect(page.locator("#command-error")).to_contain_text("Get clusters")
    expect(page.locator("#product-commands")).to_be_empty()


def test_cached_cluster_selection_survives_expiry_and_hard_refresh(
    page: Page, workspace: str
) -> None:
    snapshot = page.request.get(workspace + "/api/live/azure/discovered").json()
    snapshot["expires_in"] = 0.1
    page.route("**/api/live/azure/discovered", lambda route: route.fulfill(json=snapshot))
    page.goto(workspace)
    choose_cluster(page, "other-local-context")
    expect(page.locator("#selected-cluster-status")).to_contain_text("Saved cluster")
    page.reload()
    expect(page.locator("#selected-cluster-name")).to_have_text("other-local-context")
    expect(page.locator("#selected-cluster-status")).to_contain_text("Saved cluster")
    expect(page.locator("header #live-inspect")).to_be_enabled()
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    expect(page.locator("#selected-cluster-name")).to_have_text("other-local-context")


def test_responsive_navigation_menu(page: Page, workspace: str) -> None:
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(workspace)
    expect(page.locator("#dashboard-content")).to_be_visible()
    footer = page.get_by_role("contentinfo")
    expect(footer).to_have_text("Straightjacket · Apache License 2.0", use_inner_text=True)
    license_path = footer.get_by_role("link", name="Apache License 2.0").get_attribute("href")
    license_response = page.request.get(workspace + license_path)
    assert license_response.ok and "Version 2.0, January 2004" in license_response.text()
    page.wait_for_function(
        """() => {
            const logo = document.querySelector(".brand-logo");
            return logo.complete && logo.naturalWidth > 0;
        }"""
    )
    expect(page.locator(".brand-logo")).to_have_attribute("src", "/static/logos/straightjacket.svg")
    toggle = page.get_by_role("button", name="Toggle navigation", exact=True)
    navigation = page.get_by_role("navigation", name="Primary navigation")
    expect(page.locator("#workspace-label, #workspace-mode")).to_have_count(0)
    expect(navigation).to_be_hidden()
    toggle.click()
    expect(toggle).to_have_attribute("aria-expanded", "true")
    expect(navigation.get_by_role("link", name="Dashboard", exact=True)).to_be_focused()
    navigation.get_by_role("link", name="Policies", exact=True).click()
    expect(page.locator("#policies-view")).to_be_visible()
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(navigation).to_be_hidden()
    toggle.click()
    expect(navigation.get_by_role("link", name="Policies", exact=True)).to_have_attribute(
        "aria-current", "page"
    )
    page.keyboard.press("Escape")
    expect(toggle).to_be_focused()
    expect(navigation).to_be_hidden()
    toggle.click()
    page.get_by_role("button", name="Select cluster", exact=True).click()
    expect(navigation).to_be_hidden()
    expect(page.get_by_role("searchbox", name="Search clusters", exact=True)).to_be_focused()
    page.keyboard.press("Escape")
    toggle.click()
    page.locator("#search").focus()
    expect(navigation).to_be_hidden()
    toggle.click()
    page.set_viewport_size({"width": 1440, "height": 1000})
    expect(toggle).to_be_hidden()
    expect(navigation).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    expect(navigation).to_be_hidden()


def test_dashboard_local_sizing_search_and_responsive_layout(page: Page, workspace: str) -> None:
    page.goto(workspace)
    expect(page.locator("#dashboard-content")).to_be_visible()
    assert page.locator("#technology-list").count() == 0
    assert page.locator("#workload-networking-settings [data-capability-id]").count() == 4
    domain_mark = page.locator("[data-capability-id='dns'] img")
    expect(domain_mark).to_have_attribute("src", "/static/logos/cilium.svg")
    expect(domain_mark).to_have_attribute("alt", "")
    expect(domain_mark).to_have_attribute("aria-hidden", "true")
    page.wait_for_function(
        """() => [...document.querySelectorAll('[data-capability-id] img')]
        .every(image => image.complete && image.naturalWidth > 0)"""
    )
    assert domain_mark.evaluate("image => image.width <= 16 && image.height <= 16")
    expect(page.locator("[data-capability-id='tls']")).to_have_class("configuration-item state-on")
    expect(page.locator("[data-capability-id='sentinel']")).to_have_class(
        "configuration-item state-neutral"
    )
    for removed in ("Gateway routing", "Default-deny networking", "Secrets Store CSI Driver"):
        assert page.locator("#dashboard-content").get_by_text(removed, exact=True).count() == 0
    expect(page.locator("#dashboard-content > details > summary h2")).to_have_text(
        ["Workload", "System"]
    )
    expect(page.locator("#workload-dashboard .configuration-section summary h3")).to_have_text(
        ["Telemetry", "Networking", "Security", "Management"]
    )
    expect(page.locator("#system-dashboard .configuration-section summary h3")).to_have_text(
        ["Telemetry", "Security"]
    )
    assert page.locator("#dashboard-content > [id]").evaluate_all(
        "(sections) => sections.map(section => section.id)"
    ) == ["node-overview", "workload-dashboard", "system-dashboard"]
    expect(page.locator("#node-overview")).to_be_visible()
    expect(
        page.locator("#workload-management-settings [data-capability-id='gvisor-pause']")
    ).to_be_visible()
    expect(
        page.locator("#workload-security-settings [data-capability-id='kyverno']")
    ).to_be_visible()
    expect(page.locator("#running-node-count")).to_have_text("Unknown")
    expect(page.locator("#system-node-count")).to_have_text("2")
    expect(page.locator("#workload-node-count")).to_have_text("1")
    expect(page.locator("#allowed-domain-summary")).to_have_text(
        "4 baseline lists · 0 profile additions"
    )
    page.get_by_role("button", name="Edit local sizing", exact=True).click()
    page.locator("#node-initial").fill("2")
    page.locator("#node-max").fill("4")
    page.locator("#node-min").fill("5")
    page.get_by_role("button", name="Save local sizing", exact=True).click()
    expect(page.locator("#node-sizing-error")).to_contain_text("minimum must not exceed")
    expect(page.locator("#workload-node-count")).to_have_text("1")
    page.locator("#node-min").fill("1")
    page.get_by_role("button", name="Save local sizing", exact=True).click()
    expect(page.locator("#workload-node-count")).to_have_text("2")
    expect(page.locator("#workload-max-count")).to_have_text("4")
    expect(page.locator("#system-node-count")).to_have_text("2")
    expect(page.locator("#node-sizing-form")).to_be_hidden()
    page.reload()
    expect(page.locator("#workload-max-count")).to_have_text("4")
    choose_cluster(page, "other-local-context")
    expect(page.locator("#workload-node-count")).to_have_text("1")
    expect(page.locator("#workload-max-count")).to_have_text("2")
    page.get_by_role("button", name="Select cluster", exact=True).click()
    page.locator("#cluster-search").fill("no-such-cluster")
    expect(page.locator("#cluster-no-results")).to_be_visible()
    page.locator("#cluster-search").press("Escape")
    expect(page.locator("#cluster-picker-trigger")).to_be_focused()
    page.locator("#cluster-picker-trigger").click()
    page.locator("#cluster-search").fill("straightjacket")
    page.locator("#cluster-search").press("ArrowDown")
    page.keyboard.press("Enter")
    expect(page.locator("#selected-cluster-name")).to_have_text("straightjacket-dev")
    expect(page.locator("#workload-max-count")).to_have_text("4")
    for width in (1440, 1280, 1024, 768, 390, 320):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        workload = page.locator("#workload-dashboard").bounding_box()
        system = page.locator("#system-dashboard").bounding_box()
        assert workload and system
        assert abs(workload["x"] - system["x"]) <= 1
        assert abs(workload["width"] - system["width"]) <= 1
        assert workload["y"] + workload["height"] <= system["y"]
        expect(page.get_by_role("button", name="Select cluster", exact=True)).to_be_visible()
        page.get_by_role("button", name="Select cluster", exact=True).click()
        bounds = page.locator("#cluster-picker").bounding_box()
        assert bounds and bounds["x"] >= 0 and bounds["x"] + bounds["width"] <= width
        page.keyboard.press("Escape")
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.locator("[data-capability-id='dns']").click()
    expect(page.locator("#dns-additional-domains")).to_be_visible()
    expect(page.locator("#capability-insight")).to_be_hidden()


@pytest.mark.parametrize("width", [1440, 390])
def test_dashboard_sections_collapse_independently(page: Page, workspace: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(workspace)
    workload = page.locator("#workload-dashboard > summary")
    system = page.locator("#system-dashboard > summary")
    workload.click()
    expect(page.locator("#workload-telemetry-settings")).to_be_hidden()
    expect(page.locator("#system-telemetry-settings")).to_be_visible()
    expect(page.locator("#node-overview")).to_be_visible()
    system.focus()
    page.keyboard.press("Space")
    expect(page.locator("#system-telemetry-settings")).to_be_hidden()
    expect(page.locator("#node-overview")).to_be_visible()
    workload.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#workload-telemetry-settings")).to_be_visible()
    expect(page.locator("#system-telemetry-settings")).to_be_hidden()
    system.click()
    expect(page.locator("#system-telemetry-settings")).to_be_visible()
    page.locator("[data-capability-id='gvisor-telemetry']").click()
    expect(page.locator("#page-title")).to_have_text("Workload syscalls")


def test_missing_catalog_controls_do_not_hide_the_dashboard(page: Page, workspace: str) -> None:
    snapshot = page.request.get(f"{workspace}/api/clusters/dev/overview").json()
    for control in ("cilium", "forensics"):
        del snapshot["configurations"][control]
    page.route(
        "**/api/clusters/dev/overview",
        lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(snapshot)
        ),
    )
    page.goto(workspace)
    expect(page.locator("#dashboard-content")).to_be_visible()
    expect(page.locator("#system-node-count")).to_have_text("2")
    expect(page.locator("#dashboard-error")).to_contain_text("older catalog")
    expect(page.locator("#dashboard-error")).to_contain_text("Network policies, Forensics")
    expect(page.locator("[data-capability-id='network-policies']")).to_be_disabled()
    expect(page.locator("[data-capability-id='forensics']")).to_be_disabled()
    page.locator("[data-capability-id='dns']").click()
    expect(page.locator("#dns-enabled")).to_be_visible()


def test_saved_baseline_dns_status_and_effective_allowlist_do_not_require_edits(
    page: Page, workspace: str
) -> None:
    profile = page.request.get(workspace + "/api/policy-profiles").json()[0]
    expected, _ = effective_domains(
        [domain for snapshot in profile["resolved_domain_lists"] for domain in snapshot["domains"]]
    )
    page.goto(workspace + "/#capability/dns")
    expect(page.locator("#dns-effective-domains")).to_have_text("\n".join(expected))
    expect(page.locator("#dns-preview-summary")).to_contain_text("10 effective patterns")
    expect(page.locator("#dns-preview-summary")).not_to_contain_text("not applied")
    expect(page.locator("#dns-status")).to_have_text("On")
    expect(page.locator("#dns-save")).to_be_disabled()
    editor = page.locator("#dns-additional-domains")
    editor.fill("*.team.example")
    expect(page.locator("#dns-effective-domains")).to_contain_text("*.team.example")
    expect(page.locator("#dns-status")).to_have_text("On · unsaved")
    expect(page.locator("#dns-save")).to_be_enabled()
    editor.fill("")
    expect(page.locator("#dns-effective-domains")).to_have_text("\n".join(expected))
    expect(page.locator("#dns-status")).to_have_text("On")
    expect(page.locator("#dns-save")).to_be_disabled()
    assert page.request.get(workspace + "/api/policy-profiles").json()[0] == profile
    page.get_by_role("link", name="Dashboard", exact=True).click()
    card = page.locator("[data-capability-id='dns']")
    expect(card.locator(".capability-status")).to_have_text("On")
    expect(card.locator(".setting-origin")).to_have_text("development · 0.0.1 · baseline")
    expect(card).not_to_contain_text("draft")


def test_compact_dns_picker_preserves_selection_previews_and_version_pins(
    page: Page, workspace: str
) -> None:
    original = page.request.get(workspace + "/api/domain-lists/azure").json()
    assert page.request.put(
        workspace + "/api/domain-lists/azure",
        data={
            "name": original["name"],
            "domains": [*original["domains"], "api.new-azure.example"],
            "revision": original["version"],
        },
    ).ok
    page.goto(workspace + "/#capability/dns")
    picker = page.locator("#dns-baseline-picker")
    summary = picker.locator("> summary")
    effective = page.locator("#dns-effective-domains")
    expect(effective).to_contain_text("api.new-azure.example")
    before = effective.inner_text()
    expect(picker).not_to_have_attribute("open", "")
    expect(page.locator("#dns-selected-count")).to_have_text("4 selected")
    expect(page.locator("#dns-selected-lists")).to_have_text(
        "Azure · Fireworks · OpenAI · OpenRouter"
    )
    assert picker.bounding_box()["height"] < 80
    summary.focus()
    page.keyboard.press("Enter")
    expect(picker.get_by_role("checkbox")).to_have_count(6)
    expect(effective).to_have_text(before)
    azure = picker.locator(".dns-baseline-row").filter(
        has=page.get_by_role("checkbox", name="Azure", exact=True)
    )
    assert azure.bounding_box()["height"] < 60
    azure.get_by_role("combobox", name="Version for Azure", exact=True).select_option("1")
    expect(effective).not_to_contain_text("api.new-azure.example")
    preview = azure.get_by_role("button", name="Preview Azure domains", exact=True)
    preview.click()
    expect(preview).to_have_attribute("aria-expanded", "true")
    expect(azure.locator("pre")).to_contain_text("*.azurewebsites.net")
    expect(azure.locator("pre")).not_to_contain_text("api.new-azure.example")
    picker.get_by_role("checkbox", name="AWS", exact=True).check()
    expect(page.locator("#dns-selected-count")).to_have_text("5 selected")
    expect(effective).to_contain_text("*.amazonaws.com")
    picker.get_by_role("checkbox", name="OpenAI", exact=True).uncheck()
    expect(page.locator("#dns-selected-count")).to_have_text("4 selected")
    expect(effective).not_to_contain_text("api.openai.com")
    for width in (390, 320, 768, 1440):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    summary.focus()
    page.keyboard.press("Enter")
    expect(picker).not_to_have_attribute("open", "")
    page.locator("#dns-save").click()
    expect(page.locator("#message")).to_contain_text("No cluster policy changed")
    expect(page.locator("#dns-baseline-picker")).not_to_have_attribute("open", "")
    saved = page.request.get(workspace + "/api/policy-profiles").json()[0]
    references = {item["id"]: item["version"] for item in saved["dns"]["baselines"]}
    assert references == {"azure": 1, "aws": None, "fireworks": None, "openrouter": None}


def test_domain_lists_compose_with_recursive_additions_and_save_profile_versions(
    page: Page, workspace: str
) -> None:
    page.goto(f"{workspace}/#capability/dns")
    editor = page.locator("#dns-additional-domains")
    expect(editor).to_be_visible()
    expect(page.locator("#capability-insight")).to_be_hidden()
    page.locator("#dns-baseline-picker > summary").click()
    for identifier in ("azure", "aws", "google-cloud", "openai", "openrouter"):
        page.locator("#dns-list-" + identifier).check()
    editor.fill("*.test.com\n*.hello.test.com\ntest.com")
    expect(page.locator("#dns-effective-domains")).to_contain_text("api.openai.com")
    expect(page.locator("#dns-redundant")).to_contain_text("*.hello.test.com covered by *.test.com")
    page.locator("#dns-test-domain").fill("api.hello.test.com")
    page.get_by_role("button", name="Test DNS match", exact=True).click()
    expect(page.locator("#dns-test-result")).to_contain_text("Allowed by DNS filter: *.test.com")
    page.locator("#dns-save").click()
    expect(page.locator("#message")).to_contain_text("No cluster policy changed")
    page.reload()
    expect(editor).to_have_value("*.test.com\n*.hello.test.com\ntest.com")
    expect(page.locator("#dns-list-azure")).to_be_checked()
    profile = page.request.get(workspace + "/api/policy-profiles").json()[0]
    assert profile["version"] == 2
    assert {"matchPattern": "**.test.com"} in profile["dns_rules"]
    assert (
        "*.test.com"
        not in page.request.get(workspace + "/api/domain-lists/azure").json()["domains"]
    )
    page.locator("#dns-enabled").uncheck()
    expect(page.locator("#dns-effective-domains")).to_contain_text("All DNS names allowed")
    expect(page.locator("#dns-preview-summary")).to_contain_text(
        "DNS filtering off · all DNS names allowed"
    )
    page.locator("#dns-save").click()
    expect(page.locator("#message")).to_contain_text("No cluster policy changed")
    page.reload()
    expect(page.locator("#dns-enabled")).not_to_be_checked()
    page.locator("[data-view='policies']").click()
    expect(page.get_by_role("link", name="DNS allowlisting", exact=True)).to_have_count(0)
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='dns']").click()
    expect(page.locator("#dns-enabled")).to_be_visible()


def test_policy_library_domain_lists_card_saves_profile_only_additions(
    page: Page, workspace: str
) -> None:
    shared = page.request.get(workspace + "/api/domain-lists").json()
    page.goto(workspace + "/#profiles")
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    card = page.get_by_role("button", name="Domain lists", exact=True)
    expect(card).to_contain_text("4 baseline lists · 0 custom additions")
    expect(page.locator("#domain-baseline-library")).not_to_contain_text("Lab baseline")
    card.click()
    expect(page.locator("#page-title")).to_have_text("Domain lists")
    expect(page.get_by_role("link", name="Profiles", exact=True)).to_have_attribute(
        "aria-current", "page"
    )
    expect(page.locator("#capability-back")).to_contain_text("Back to Profiles")
    for identifier in ("openai", "openrouter", "azure", "fireworks"):
        expect(page.locator("#dns-list-" + identifier)).to_be_checked()
    expect(page.locator("#dns-list-lab")).to_have_count(0)
    additions = page.locator("#dns-additional-domains")
    additions.fill("*.team.example\napi.partner.example")
    expect(page.locator("#dns-effective-domains")).to_contain_text("*.team.example")
    page.locator("#dns-save").click()
    expect(page.locator("#message")).to_contain_text("No cluster policy changed")
    profile = page.request.get(workspace + "/api/policy-profiles").json()[0]
    assert profile["version"] == 2
    assert profile["dns"]["additional_domains"] == ["*.team.example", "api.partner.example"]
    assert page.request.get(workspace + "/api/domain-lists").json() == shared
    page.reload()
    expect(additions).to_have_value("*.team.example\napi.partner.example")
    page.locator("#capability-back").click()
    expect(page.locator("#page-title")).to_have_text("Profiles")
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    expect(card).to_contain_text("4 baseline lists · 2 custom additions")
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='dns']").click()
    expect(page.locator("#page-title")).to_have_text("DNS allowlisting")
    expect(page.locator("#capability-back")).to_contain_text("Back to Dashboard")
    expect(additions).to_have_value("*.team.example\napi.partner.example")


def test_shared_domain_lists_can_be_inspected_edited_and_created(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#policies")
    azure = page.locator("#domain-baseline-library > details").filter(
        has=page.get_by_text("Azure", exact=True)
    )
    expect(azure.locator("summary")).to_contain_text("0.0.1 (latest)")
    assert azure.bounding_box()["height"] < 64
    library = page.locator("#domain-baseline-library")
    expect(library).not_to_contain_text("Example application")
    expect(library).not_to_contain_text("Example partner")
    azure.locator("summary").click()
    expect(azure).to_contain_text("*.azure.com")
    expect(library.get_by_role("link")).to_have_count(0)
    aws = library.locator("> details").filter(has=page.get_by_text("AWS", exact=True))
    assert aws.bounding_box()["height"] < 64
    azure.get_by_role("button", name="Edit Azure domain list", exact=True).click()
    page.locator("#domain-list-domains").fill("management.azure.com\n*.team.azure.example")
    page.get_by_role("button", name="Publish domain list", exact=True).click()
    expect(page.locator("#domain-list-dialog")).to_be_hidden()
    expect(azure.locator("summary")).to_contain_text("0.0.2 (latest)")
    azure.locator("summary").click()
    expect(azure).to_contain_text("*.team.azure.example")
    azure.get_by_role("combobox", name="View version of Azure", exact=True).select_option("1")
    expect(azure).to_contain_text("*.azurewebsites.net")
    expect(azure).not_to_contain_text("*.team.azure.example")
    expect(azure.locator("summary")).to_contain_text("0.0.1")
    expect(azure.locator("summary")).not_to_contain_text("latest")
    azure.get_by_role("button", name="Edit Azure domain list", exact=True).click()
    expect(page.locator("#domain-list-title")).to_have_text("Publish Azure 0.0.3")
    page.get_by_role("dialog").get_by_role("button", name="Cancel", exact=True).click()
    page.get_by_role("button", name="+ New baseline list", exact=True).click()
    page.locator("#domain-list-name").fill("Team endpoints")
    page.locator("#domain-list-description").fill("Reviewed application DNS names.")
    page.locator("#domain-list-domains").fill("*.team.example")
    page.get_by_role("button", name="Publish domain list", exact=True).click()
    expect(page.locator("#domain-list-dialog")).to_be_hidden()
    expect(page.locator("#domain-baseline-library")).to_contain_text("Team endpoints")
    expect(page.get_by_role("link", name="DNS allowlisting", exact=True)).to_have_count(0)
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='dns']").click()
    page.locator("#dns-baseline-picker > summary").click()
    expect(page.get_by_role("checkbox", name="Team endpoints", exact=True)).to_be_visible()


def test_domain_list_version_preview_discards_stale_results_and_reports_errors(
    page: Page, workspace: str
) -> None:
    original = page.request.get(workspace + "/api/domain-lists/azure").json()
    published = page.request.put(
        workspace + "/api/domain-lists/azure",
        data={
            "name": original["name"],
            "domains": ["*.latest.azure.example"],
            "revision": original["version"],
        },
    )
    assert published.ok
    latest = published.json()
    page.goto(workspace + "/#policies")
    azure = page.locator("#domain-baseline-library > details").filter(
        has=page.get_by_text("Azure", exact=True)
    )
    azure.locator("summary").click()
    version = azure.get_by_role("combobox", name="View version of Azure", exact=True)
    pending = []

    def hold(route):
        pending.append(route)
        azure.evaluate(
            "(element, count) => element.dataset.pendingVersions = String(count)", len(pending)
        )

    pattern = "**/api/domain-lists/azure?version=*"
    page.route(pattern, hold)
    version.select_option("1")
    expect(azure).to_have_attribute("data-pending-versions", "1")
    version.select_option("2")
    expect(azure).to_have_attribute("data-pending-versions", "2")
    pending[1].fulfill(status=200, content_type="application/json", body=json.dumps(latest))
    expect(azure.locator("pre")).to_contain_text("*.latest.azure.example")
    with page.expect_response("**/api/domain-lists/azure?version=1") as response:
        pending[0].fulfill(status=200, content_type="application/json", body=json.dumps(original))
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(azure.locator("summary")).to_contain_text("0.0.2 (latest)")
    expect(azure.locator("pre")).not_to_contain_text("*.azurewebsites.net")
    expect(azure.locator("pre")).to_contain_text("*.latest.azure.example")
    page.unroute(pattern, hold)
    page.route(
        pattern,
        lambda route: route.fulfill(
            status=503,
            content_type="application/json",
            body=json.dumps({"detail": "Historical list unavailable."}),
        ),
    )
    version.select_option("1")
    expect(azure.get_by_role("alert")).to_have_text("Historical list unavailable.")
    expect(azure.locator("pre")).to_have_count(0)
    expect(azure.locator("summary")).not_to_contain_text("latest")


def test_dns_preview_discards_late_results(page: Page, workspace: str) -> None:
    page.goto(workspace + "/#capability/dns")
    editor = page.locator("#dns-additional-domains")
    expect(editor).to_be_visible()
    pending = []

    def hold(route):
        pending.append(route)
        editor.evaluate(
            "(element, count) => element.dataset.pendingPreviews = String(count)", len(pending)
        )

    page.route("**/api/networking/dns-preview", hold)
    with page.expect_request("**/api/networking/dns-preview"):
        editor.fill("*.first.example")
    expect(page.locator("#dns-preview-summary")).to_have_text("Updating preview...")
    with page.expect_request("**/api/networking/dns-preview"):
        editor.fill("*.second.example")
    expect(editor).to_have_attribute("data-pending-previews", "2")
    assert len(pending) == 2
    for route in reversed(pending):
        response = page.request.post(
            workspace + "/api/networking/dns-preview", data=route.request.post_data_json
        )
        route.fulfill(status=response.status, json=response.json())
    expect(page.locator("#dns-effective-domains")).to_contain_text("*.second.example")
    expect(page.locator("#dns-effective-domains")).not_to_contain_text("*.first.example")
    page.unroute("**/api/networking/dns-preview", hold)
    page.route(
        "**/api/networking/dns-preview",
        lambda route: route.fulfill(status=503, json={"detail": "Domain lists unavailable."}),
    )
    editor.fill("*.third.example")
    expect(page.locator("#dns-preview-summary")).to_have_text("Preview unavailable.")
    expect(page.locator("#dns-effective-domains")).to_have_text(
        "Unable to display the effective allowlist."
    )
    expect(page.locator("#dns-error")).to_have_text("Domain lists unavailable.")
    expect(page.locator("#dns-save")).to_be_disabled()
    expect(page.get_by_role("button", name="Test DNS match", exact=True)).to_be_disabled()
    editor.fill("")
    expect(page.locator("#dns-preview-summary")).to_contain_text("10 effective patterns")
    expect(page.locator("#dns-status")).to_have_text("On")
    expect(page.locator("#dns-error")).to_be_empty()
    expect(page.get_by_role("button", name="Test DNS match", exact=True)).to_be_enabled()


@pytest.mark.parametrize("legacy", ["port-filtering", "ip-filtering", "firewall-rules"])
def test_legacy_network_links_open_native_policies_without_discarding_saved_drafts(
    page: Page, workspace: str, legacy: str
) -> None:
    path = f"{workspace}/api/clusters/dev/products/{legacy}"
    before = page.request.get(path).json()
    assert page.request.put(
        path,
        data={
            "yaml": before["configuration"]["yaml"],
            "notes": "Retain the previous local proposal.",
            "revision": 0,
        },
    ).ok
    saved = page.request.get(path).json()
    page.goto(f"{workspace}/#capability/{legacy}")
    expect(page.locator("#policy-scope-filter")).to_have_value("profile")
    expect(page.get_by_role("button", name="Cilium", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    expect(page.locator("#profiles-view #profile-details")).to_be_visible()
    expect(page.locator("#setting-tcp_ports")).to_have_count(0)
    assert page.request.get(path).json() == saved


def test_dashboard_network_policies_uses_the_selected_profiles_native_cilium_editor(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#policies")
    page.locator("#policy-scope-filter").select_option("library")
    page.locator("[data-view='technologies']").click()
    for legacy in ("port-filtering", "ip-filtering", "firewall-rules"):
        expect(page.locator(f"[data-capability-id='{legacy}']")).to_have_count(0)
    page.locator("[data-capability-id='network-policies']").click()
    expect(page.locator("#policy-scope-filter")).to_have_value("profile")
    expect(page.get_by_role("button", name="Cilium", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    expect(page.get_by_role("link", name="View network flows", exact=True)).to_have_attribute(
        "href", "#insight/flows"
    )
    row = page.locator("#policy-list tr").filter(has_text="sj-profile-external-port-deny")
    row.get_by_role("button", name="Review / edit", exact=True).click()
    editor = page.locator("#profile-policy-yaml")
    expect(editor).to_have_value(re.compile(r"[\s\S]*egressDeny[\s\S]*toEntities[\s\S]*"))
    editor.fill(editor.input_value() + "\n# Reviewed native Cilium rule.\n")
    page.get_by_role("button", name="Save profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    profile = page.request.get(workspace + "/api/policy-profiles").json()[0]
    assert profile["revision"] == 2
    assert any("Reviewed native Cilium rule." in text for text in profile["policies"])


def test_architecture_explorer_and_admission_access(page: Page, workspace: str) -> None:
    page.goto(workspace)
    assert page.locator(".topnav [data-product='kyverno']").count() == 0
    page.locator(".topnav [data-view='architecture']").click()
    expect(page.get_by_role("link", name="Dashboard", exact=True)).to_be_visible()
    assert page.locator(".topnav [data-view='live'], .topnav [data-product]").count() == 0
    expect(page.locator("#architecture-view")).to_be_visible()
    expect(page.locator("#architecture-view")).to_contain_text("Reference only")
    expect(page.locator("#architecture-diagram")).to_have_count(0)
    expect(page.get_by_text("Reference topologies", exact=True)).to_have_count(0)
    expect(page.get_by_text("Diagram review: corrections and missing boundaries")).to_have_count(0)
    expect(page.get_by_role("heading", name="External egress", exact=True)).to_have_count(0)
    page.reload()
    expect(page.locator("#page-title")).to_have_text("Architecture")
    page.get_by_role("link", name="1. Context").click()
    diagram = page.locator(".architecture-svg")
    user = diagram.get_by_role("button", name="User", exact=True)
    expect(user.locator("image")).to_have_attribute("href", "/static/logos/user.svg")
    user.click()
    expect(page.locator("#architecture-detail-heading")).to_have_text("User")
    lab = diagram.get_by_role("button", name="Straightjacket", exact=True)
    lab.hover()
    expect(page.get_by_role("tooltip")).to_contain_text("default-deny")
    lab.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#architecture-detail")).to_contain_text(
        "explicit platform-owned system list"
    )
    expect(diagram.get_by_role("button", name="Straightjacket", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    page.locator("#architecture-detail").get_by_role("link", name=re.compile("Explore")).click()
    expect(page.locator("#architecture-heading")).to_have_text(
        "Deployment boundaries and capability ownership"
    )
    diagram.get_by_role("button", name="Workload pool", exact=True).click()
    page.locator("#architecture-detail").get_by_role("link", name=re.compile("Explore")).click()
    expect(page.locator("#architecture-heading")).to_have_text(
        "Sandbox runtime & shared interfaces"
    )
    agent = diagram.get_by_role("button", name="Shared telemetry agent", exact=True)
    agent.focus()
    page.keyboard.press("Space")
    expect(page.locator("#architecture-detail")).to_contain_text("without a public port")
    expect(page.locator("#architecture-detail")).to_contain_text("memory replay")
    expect(page.locator("#architecture-detail")).to_contain_text("not yet lossless")
    page.reload()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Shared telemetry agent")
    page.locator("#architecture-detail").get_by_role(
        "link", name="gVisor diagnostics (System)"
    ).click()
    expect(page).to_have_url(workspace + "/#capability/gvisor-diagnostics")
    expect(page.locator("#live-source")).to_have_value("gvisor-runtime")
    expect(page.locator("#page-title")).to_have_text("gVisor diagnostics")
    page.go_back()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Shared telemetry agent")
    page.locator("[data-view='technologies']").click()
    page.locator("[data-capability-id='kyverno']").click()
    page.get_by_role("button", name="Review shared admission policies", exact=True).click()
    expect(page.locator("#profiles-view #profile-details")).to_be_visible()
    expect(page.get_by_role("button", name="Kyverno", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )


def test_architecture_credential_gateway_is_generic_and_has_independent_clients(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/network/credential-gateway")
    detail = page.locator("#architecture-detail")
    expect(detail).to_contain_text("sj credentials configure")
    expect(detail).to_contain_text("Neither client requests the Secret object")
    expect(detail).to_contain_text("separate from Cilium's TLS-inspection")
    expect(detail).to_contain_text("not live routing or enforcement proof")
    diagram = page.locator(".architecture-svg")
    expect(page.get_by_role("link", name="Agent swarm", exact=True)).to_have_count(0)
    expect(diagram).not_to_contain_text("AutoGen")
    expect(diagram).not_to_contain_text("OpenAI")
    expect(diagram.locator("[data-architecture-node='credential-secret']")).to_be_visible()
    expect(diagram.locator("[data-architecture-node='credential-upstream']")).to_be_visible()
    expect(diagram).to_contain_text("Secret reference / header value")
    expect(diagram).to_contain_text("inject header / verified HTTPS")
    expect(diagram).to_contain_text("route configuration / Kubernetes API")
    expect(diagram.locator("[data-architecture-node='clients']")).to_be_visible()
    detail.get_by_role("button", name="Close", exact=False).click()
    clipped = diagram.locator(".architecture-node").evaluate_all(
        """nodes => nodes.flatMap(node => {
            const card = node.querySelector('.architecture-card').getBBox();
            return [...node.querySelectorAll('text')].filter(text => {
                const box = text.getBBox();
                return box.x < -1 || box.x + box.width > card.width + 1
                    || box.y + box.height > card.height + 1;
            }).map(text => text.textContent);
        })"""
    )
    assert not clipped
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(workspace + "/#architecture/network/credential-gateway")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.locator("#architecture-detail").get_by_role("link", name="Credential injection").click()
    expect(page).to_have_url(workspace + "/#capability/credential-gateway")
    page.goto(workspace + "/#architecture/network/envoy")
    page.locator("#architecture-detail").get_by_role(
        "link", name="Credential injection gateway"
    ).click()
    expect(page).to_have_url(workspace + "/#architecture/network/credential-gateway")
    page.goto(workspace + "/#architecture/examples/swarm-agents")
    expect(page.locator("#architecture-heading")).to_have_text(
        "Deployment boundaries and capability ownership"
    )
    expect(page.locator("#architecture-detail")).to_be_hidden()


def test_architecture_mandatory_inspection_and_distributed_subscribers(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/network/http-collector")
    detail = page.locator("#architecture-detail")
    detail.get_by_role("link", name="Compare the blocking gate").click()
    expect(detail).to_contain_text("CRI-verified")
    detail.get_by_role("link", name="Restricted signal topics").click()
    expect(detail).to_contain_text("sj.http.v1")
    expect(detail).to_contain_text("sj.signals.v1")
    page.set_viewport_size({"width": 390, "height": 844})
    detail.get_by_role("link", name="Kafka subscribers").click()
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    expect(detail).to_contain_text("No Kubernetes access is required")
    expect(detail.get_by_role("link", name="Create a subscriber")).to_have_attribute(
        "href", re.compile(r"subscribers\.html$")
    )
    expect(detail.get_by_role("button")).to_have_count(1)


def test_architecture_component_views_and_mobile_layout(page: Page, workspace: str) -> None:
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(workspace + "/#architecture/network/cilium")
    expect(page.locator("#architecture-detail")).to_contain_text("eBPF is not inside Sentry")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    expect(page.get_by_role("link", name="3. Components")).to_have_attribute("aria-current", "step")
    page.get_by_role("link", name="Shared Azure deny rules").click()
    expect(page.locator("#architecture-detail")).to_contain_text("workload-subnet NSG")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    page.get_by_role("link", name="Admission & PKI", exact=True).click()
    page.locator(".architecture-svg").get_by_role("button", name="Public workload trust").click()
    expect(page.locator("#architecture-detail")).to_contain_text("Node OS trust is unchanged")
    expect(page.locator("#architecture-detail")).to_contain_text("six conventional Linux")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("link", name="Runtime & telemetry", exact=True).click()
    page.locator(".architecture-svg").get_by_role("button", name="Sandbox controller").click()
    expect(page.locator("#architecture-detail")).to_contain_text("Pause is indefinite")
    expect(page.locator("#architecture-detail")).to_contain_text("Replacement-Pod restore")
    page.goto(workspace + "/#architecture/trust/not-a-component")
    expect(page.locator("#architecture-detail")).to_be_hidden()


@pytest.mark.parametrize("width", [1440, 390])
def test_architecture_managed_inspection_keeps_signer_and_workload_trust_separate(
    page: Page, workspace: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(workspace + "/#architecture/inspection/inspection-controller")
    expect(page.locator("#architecture-heading")).to_have_text(
        "Optional managed inspection certificates"
    )
    expect(page.locator("#architecture-detail")).to_contain_text("not a custom proxy")
    expect(page.locator("#architecture-detail")).to_contain_text("independently of the companion")
    expect(page.locator("#architecture-detail")).to_contain_text(
        "Full-body capture currently rejects managed-profile HTTPS policies"
    )
    expect(page.locator(".architecture-svg")).to_contain_text(
        "Hubble HTTP metadata remains available"
    )
    expect(page.get_by_role("link", name="Managed TLS", exact=True)).to_have_attribute(
        "aria-current", "page"
    )
    trust = page.locator(".architecture-svg").get_by_role("button", name="Public workload trust")
    trust.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#architecture-detail")).to_contain_text("No update-ca-certificates")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.locator(".architecture-svg").get_by_role("button", name="Inspection signing vault").click()
    expect(page.locator("#architecture-detail")).to_contain_text("isolate signing authority")


def test_architecture_platform_retains_colour_and_nested_detail(page: Page, workspace: str) -> None:
    page.goto(workspace + "/#architecture")
    diagram = page.locator(".architecture-svg")
    expect(page.get_by_role("link", name="2. Platform")).to_have_attribute("aria-current", "step")
    for label in [
        "Workload Linux node(s)",
        "System Linux node(s)",
        "Custom DaemonSets",
        "Platform DaemonSets / node agents",
        "Container A",
        "Container B",
        "Container C",
        "Container D",
        "cilium-envoy",
        "cilium-agent",
        "export-stdout",
        "Secrets Store CSI",
        "Host Linux kernel / eBPF - outside the gVisor guest",
        "NOT IMPLEMENTED",
        "Data Processing",
        "Envoy credential gateway",
    ]:
        expect(diagram.get_by_text(label, exact=True)).to_be_visible()
    expect(diagram.locator(".architecture-pod-box")).to_have_count(2)
    expect(diagram.locator(".architecture-sentry-box")).to_have_count(2)
    fills = diagram.locator(".architecture-boundary").evaluate_all(
        "(nodes) => nodes.map(n => getComputedStyle(n).fill)"
    )
    assert len(set(fills)) == 5
    clipped = diagram.locator(".architecture-node").evaluate_all(
        """nodes => nodes.flatMap(node => {
            const card = node.querySelector(".architecture-card").getBBox();
            return [...node.querySelectorAll("text")].filter(text => {
                const box = text.getBBox();
                return box.x < 0 || box.y < 0 || box.x + box.width > card.width
                    || box.y + box.height > card.height;
            }).map(text => text.textContent);
        })"""
    )
    assert not clipped
    pod = diagram.get_by_role("button", name="Workload Pod sandbox", exact=True)
    initial_colour = pod.locator(".architecture-card").evaluate(
        "(node) => getComputedStyle(node).fill"
    )
    pod.click()
    expect(page.locator("#architecture-detail")).to_contain_text("one Pod share its network")
    assert (
        pod.locator(".architecture-card").evaluate("(node) => getComputedStyle(node).fill")
        == initial_colour
    )
    width = diagram.bounding_box()["width"]
    canvas = page.locator(".architecture-canvas")
    canvas.focus()
    page.keyboard.press("+")
    zoomed_width = diagram.bounding_box()["width"]
    assert zoomed_width > width
    diagram.get_by_role("button", name="Another Pod sandbox", exact=True).click()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Another Pod sandbox")
    assert diagram.bounding_box()["width"] == zoomed_width
    page.get_by_role("button", name="Fit diagram", exact=True).click()
    assert (
        diagram.bounding_box()["width"]
        <= page.locator(".architecture-canvas").bounding_box()["width"]
    )
    page.set_viewport_size({"width": 390, "height": 844})
    page.reload()
    expect(diagram.locator(".architecture-pod-box")).to_have_count(2)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


@pytest.mark.parametrize("width", [1440, 390])
def test_architecture_optional_correlation_is_separate_and_has_no_execution_controls(
    page: Page, workspace: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(workspace + "/#architecture/context/processing")
    expect(page.locator("#architecture-detail")).to_contain_text("not live inventory")
    expect(page.locator("#architecture-detail")).to_contain_text(
        "data-processing-straightjacket-dev"
    )
    expect(page.locator("#architecture-detail")).to_contain_text("not renamed in place")
    expect(page.locator("#architecture-detail")).to_contain_text("one-node system baseline")
    expect(page.locator("#architecture-detail")).to_contain_text("interrupts platform controllers")
    expect(page.locator("#architecture-detail")).to_contain_text("Separate AKS cluster")
    expect(page.locator("#architecture-detail")).to_contain_text(
        "Workload and processing pools independently autoscale 1-2"
    )
    expect(page.locator("#architecture-detail")).to_contain_text(
        "independent Pulumi infrastructure/state"
    )
    page.locator("#architecture-detail").get_by_role("link", name=re.compile("^Explore ")).click()
    expect(page).to_have_url(workspace + "/#architecture/correlation")
    expect(page.locator("#architecture-heading")).to_have_text("Data Processing")
    expect(page.get_by_role("link", name="Data Processing", exact=True)).to_have_attribute(
        "aria-current", "page"
    )
    diagram = page.locator(".architecture-svg")
    expect(
        diagram.locator(".architecture-boundary-label").filter(has_text="Data Processing")
    ).to_be_visible()
    for label in [
        "Lab: 1 system + 1-2 workload nodes.",
        "Engine: 1 system + 1-2 processing nodes.",
        "Separate credentials and lifecycle.",
        "Initial total: 4 VMs, before surge.",
        "node export logs",
        "container logs",
    ]:
        expect(diagram.get_by_text(label, exact=True)).to_be_visible()
    coordinator = diagram.get_by_role("button", name="Incident coordinator", exact=True)
    expect(coordinator).to_have_attribute("data-tone", "future")
    expect(page.get_by_text("Optional / reference", exact=True)).to_be_visible()
    coordinator.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#architecture-detail")).to_contain_text("controller-owned hold")
    expect(page.locator("#architecture-detail")).to_contain_text("Other incident/manual holds")
    page.reload()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Incident coordinator")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    page.get_by_role("button", name="Close component details").click()
    diagram.get_by_role("button", name="ClickHouse Server", exact=True).click()
    expect(page.locator("#architecture-detail")).to_contain_text("Apache-2.0")
    expect(page.locator("#architecture-detail")).to_contain_text("No commercial ClickHouse")
    expect(page.locator("#architecture-detail").get_by_role("button")).to_have_count(1)
    page.get_by_role("button", name="Close component details").click()
    diagram.get_by_role("button", name="Judge workers", exact=True).click()
    expect(page.locator("#architecture-detail")).to_contain_text("Microsoft Foundry")
    expect(page.locator("#architecture-detail")).to_contain_text("future optional adapter")
    expect(page.locator("#architecture-detail")).to_contain_text("no verdict automatically resumes")
    page.get_by_role("button", name="Close component details").click()
    diagram.get_by_role("button", name="Source bridges", exact=True).click()
    expect(page.locator("#architecture-detail")).to_contain_text("same-user Unix socket")
    expect(page.locator("#architecture-detail")).to_contain_text("gVisor Session SDK")
    expect(page.locator("#architecture-detail")).to_contain_text("Tetragon exporters")
    clipped = diagram.locator(".architecture-node").evaluate_all(
        """nodes => nodes.flatMap(node => {
            const card = node.querySelector(".architecture-card").getBBox();
            return [...node.querySelectorAll("text")].filter(text => {
                const box = text.getBBox();
                return box.x < 0 || box.y < 0 || box.x + box.width > card.width
                    || box.y + box.height > card.height;
            }).map(text => text.textContent);
        })"""
    )
    assert not clipped
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("link", name="2. Platform").click()
    diagram.get_by_role("button", name="Workload pool", exact=True).click()
    expect(page.locator("#architecture-detail")).to_contain_text(
        "independently of the optional processing pool"
    )
    expect(page.locator("#architecture-detail")).to_contain_text(
        "Pulumi preserves the autoscaler's live count"
    )
    page.get_by_role("button", name="Close component details").click()
    processing = diagram.get_by_role("button", name="Data Processing", exact=True)
    expect(processing.get_by_text("Data Processing", exact=True)).to_be_visible()
    expect(processing).not_to_contain_text("OPT-IN")
    processing.click()
    expect(page.locator("#architecture-detail")).to_contain_text(
        "not service HA or verified sizing"
    )
    expect(page.locator("#architecture-detail")).to_contain_text(
        "scale-in must respect durable state"
    )
    link = page.locator("#architecture-detail").get_by_role(
        "link", name="Processing companion", exact=True
    )
    expect(link).to_have_attribute("href", "http://127.0.0.1:8001")
    expect(link).to_have_attribute("target", "_blank")


@pytest.mark.parametrize("width", [1440, 390])
def test_processing_link_is_external_and_does_not_change_workload_connection(
    page: Page, workspace: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(workspace + "/#signals")
    expect(page).to_have_url(workspace + "/#dashboard")
    expect(page.locator("#links-view")).to_have_count(0)
    assert page.locator("#signals-view").count() == 0
    assert page.locator("#processing-read").count() == 0
    selected = page.locator("#selected-cluster-name").inner_text()
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    page.context.route(
        "http://127.0.0.1:8001/**",
        lambda route: route.fulfill(content_type="text/html", body="<h1>Processing companion</h1>"),
    )
    with page.expect_popup() as popup:
        page.get_by_role("button", name="Switch companion", exact=True).click()
        page.get_by_role("menuitem", name="Processing Companion", exact=True).click()
    expect(popup.value.get_by_role("heading")).to_have_text("Processing companion")
    assert popup.value.evaluate("window.opener === null")
    popup.value.close()
    expect(page.locator("#selected-cluster-name")).to_have_text(selected)
    assert not any(
        "/api/live/inspect" in request or "/processing" in request for request in requests
    )
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_tools_page_is_retired_but_connection_setup_remains_explicit(
    page: Page, workspace: str
) -> None:
    saved_links = page.request.get(workspace + "/api/links").json()
    page.route(
        "**/api/live/tools",
        lambda route: route.fulfill(
            json=[{"id": "kubectl", "binary": "kubectl", "version": "1.36.0", "installed": True}]
        ),
    )
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    page.goto(workspace + "/#links")
    expect(page).to_have_url(workspace + "/#dashboard")
    expect(page.get_by_role("link", name="Tools", exact=True)).to_have_count(0)
    expect(page.locator("#links-view, #reference-products, #link-dialog")).to_have_count(0)
    page.get_by_role("button", name="Select cluster", exact=True).click()
    page.get_by_role("button", name="Connection setup", exact=True).click()
    dialog = page.locator("#cli-tools-dialog")
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text("kubectl")
    assert not any("/tools/install" in request for request in requests)
    dialog.get_by_role("button", name="Close", exact=True).click()
    expect(dialog).to_be_hidden()
    assert page.request.get(workspace + "/api/links").json() == saved_links


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_companion_dropdown_opens_processing_without_switching_clusters(
    page: Page, workspace: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(workspace)
    expect(page.locator("#selected-cluster-name")).to_have_text("straightjacket-dev")
    selected = page.locator("#selected-cluster-name").inner_text()
    trigger = page.get_by_role("button", name="Switch companion", exact=True)
    menu = page.get_by_role("menu", name="Companion apps")
    expect(trigger).to_be_visible()
    expect(menu).to_be_hidden()
    assert page.locator('#primary-navigation a[href="http://127.0.0.1:8001"]').count() == 0
    trigger.focus()
    page.keyboard.press("ArrowDown")
    link = menu.get_by_role("menuitem", name="Processing Companion", exact=True)
    expect(link).to_be_focused()
    expect(trigger).to_have_attribute("aria-expanded", "true")
    expect(link).to_have_attribute("href", "http://127.0.0.1:8001")
    expect(link).to_have_attribute("target", "_blank")
    expect(link).to_have_attribute("rel", "noopener noreferrer")
    page.keyboard.press("Escape")
    expect(menu).to_be_hidden()
    expect(trigger).to_be_focused()
    trigger.click()
    page.get_by_role("heading", name="Dashboard", exact=True).click()
    expect(menu).to_be_hidden()
    trigger.click()
    page.keyboard.press("Tab")
    expect(menu).to_be_hidden()
    trigger.click()
    page.get_by_role("button", name="Select cluster", exact=True).click()
    expect(menu).to_be_hidden()
    page.keyboard.press("Escape")
    trigger.click()
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    page.context.route(
        "http://127.0.0.1:8001/**",
        lambda route: route.fulfill(content_type="text/html", body="<h1>Processing Companion</h1>"),
    )
    with page.expect_popup() as popup:
        link.click()
    expect(popup.value.get_by_role("heading")).to_have_text("Processing Companion")
    assert popup.value.evaluate("window.opener === null")
    popup.value.close()
    expect(menu).to_be_hidden()
    expect(page.locator("#selected-cluster-name")).to_have_text(selected)
    expect(page).to_have_url(workspace + "/")
    assert not any("/api/live/inspect" in url or "/connections" in url for url in requests)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_architecture_wheel_zoom_and_drag_pan_preserve_the_pointer(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/platform")
    canvas = page.locator(".architecture-canvas")
    diagram = page.locator(".architecture-svg")
    expect(page.get_by_role("button", name="Zoom in", exact=True)).to_have_count(0)
    canvas.scroll_into_view_if_needed()
    frame = canvas.bounding_box()
    x, y = frame["x"] + frame["width"] * 0.45, frame["y"] + frame["height"] * 0.4
    before = diagram.bounding_box()
    scroll = page.evaluate("window.scrollY")
    page.mouse.move(x, y)
    page.mouse.wheel(0, -320)
    page.wait_for_function(
        "() => document.querySelector('.architecture-svg').getBoundingClientRect().width > "
        + str(before["width"])
    )
    after = diagram.bounding_box()
    assert (x - before["x"]) / before["width"] == pytest.approx(
        (x - after["x"]) / after["width"], abs=0.001
    )
    assert (y - before["y"]) / before["height"] == pytest.approx(
        (y - after["y"]) / after["height"], abs=0.001
    )
    assert canvas.bounding_box()["height"] == frame["height"]
    assert page.evaluate("window.scrollY") == scroll
    agent = diagram.get_by_role("button", name="Cilium + host eBPF", exact=True)
    box = agent.bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.mouse.down()
    page.mouse.move(
        box["x"] + box["width"] / 2 - 90,
        box["y"] + box["height"] / 2 + 70,
        steps=8,
    )
    page.mouse.up()
    moved = diagram.bounding_box()
    assert moved["x"] == pytest.approx(after["x"] - 90, abs=1)
    assert moved["y"] == pytest.approx(after["y"] + 70, abs=1)
    expect(page).to_have_url(workspace + "/#architecture/platform")
    expect(page.locator("#architecture-detail")).to_be_hidden()
    expect(page.get_by_role("tooltip")).to_be_hidden()
    canvas.focus()
    page.keyboard.press("Home")
    fitted = diagram.bounding_box()
    assert fitted["width"] <= canvas.bounding_box()["width"]
    assert fitted["height"] <= canvas.bounding_box()["height"]
    page.keyboard.press("+")
    assert diagram.bounding_box()["width"] > fitted["width"]
    zoomed = diagram.bounding_box()
    page.keyboard.press("ArrowRight")
    assert diagram.bounding_box()["x"] == pytest.approx(zoomed["x"] - 40, abs=1)
    page.keyboard.press("-")
    assert diagram.bounding_box()["width"] < zoomed["width"]


def test_architecture_tooltip_and_inspector_are_visible_at_the_diagram(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/platform")
    diagram = page.locator(".architecture-svg")
    envoy = diagram.get_by_role("button", name="Cilium Envoy", exact=True)
    envoy.hover()
    tooltip = page.get_by_role("tooltip")
    expect(tooltip).to_contain_text("Inspects selected HTTP/TLS flows")
    expect(tooltip).to_be_in_viewport()
    expect(envoy).to_have_attribute("aria-describedby", "architecture-tooltip")
    tooltip.hover()
    expect(tooltip).to_be_visible()
    page.keyboard.press("Escape")
    expect(tooltip).to_be_hidden()
    envoy.click()
    inspector = page.get_by_role("dialog", name="Cilium Envoy", exact=True)
    expect(inspector).to_be_visible()
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    expect(inspector).to_contain_text("not a custom implementation or workload sidecar")
    expect(inspector).to_contain_text("Connections in this view")
    expect(tooltip).to_be_hidden()
    inspector.get_by_role("link", name="Cilium endpoint enforcement", exact=True).click()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Cilium endpoint enforcement")
    page.get_by_role("button", name="Close component details").click()
    expect(page.locator("#architecture-detail")).to_be_hidden()
    endpoint = diagram.get_by_role("button", name="Cilium endpoint enforcement", exact=True)
    expect(endpoint).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#architecture-detail")).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator("#architecture-detail")).to_be_hidden()


def test_architecture_subcomponents_have_independent_hover_and_selection(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/platform")
    diagram = page.locator(".architecture-svg")
    for name, target, summary in [
        ("Container A / Pod 1", "pod-container-a", "own image/root filesystem"),
        ("Container B / Pod 1", "pod-container-b", "shared Sentry"),
        ("Container C / Pod 2", "peer-container-c", "shared Pod network namespace"),
        ("Container D / Pod 2", "peer-container-d", "shared Sentry"),
        ("Sentry / Pod 1", "pod-sentry", "Handles guest syscalls in user space"),
        ("Sentry / Pod 2", "peer-sentry", "host eBPF does not see equivalent guest activity"),
        ("Gofer(s) / Pod 1", "pod-gofer", "outside Sentry's sandbox"),
        ("Gofer(s) / Pod 2", "peer-gofer", "configured container filesystem"),
        ("cilium-envoy / Cilium Envoy", "envoy-cilium-envoy", "explicitly redirected by Cilium"),
        (
            "cilium-agent / Cilium + host eBPF",
            "cilium-cilium-agent",
            "programs the host eBPF datapath",
        ),
        ("tetragon / Tetragon", "tetragon-tetragon", "produces Tetragon events"),
        ("export-stdout / Tetragon", "tetragon-export-stdout", "exported JSON events"),
    ]:
        part = diagram.get_by_role("button", name=name, exact=True)
        part.hover()
        expect(page.get_by_role("tooltip")).to_contain_text(summary)
        expect(page.get_by_role("tooltip").locator("strong")).to_have_text(name)
        part.click()
        expect(page.locator("#architecture-detail-heading")).to_have_text(name)
        expect(page).to_have_url(workspace + "/#architecture/platform/" + target)
        expect(part).to_have_attribute("aria-pressed", "true")
        expect(diagram.locator('.architecture-node[aria-pressed="true"]')).to_have_count(0)
    expect(diagram.locator('[role="button"] [role="button"]')).to_have_count(0)
    expect(page.locator("#architecture-detail")).to_contain_text("not the eBPF policy loader")


def test_architecture_runtime_parts_keep_deep_links_keyboard_and_drag(
    page: Page, workspace: str
) -> None:
    page.goto(workspace + "/#architecture/platform/peer-sentry")
    expect(page.locator("#architecture-detail-heading")).to_have_text("Sentry / Pod 2")
    page.reload()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Sentry / Pod 2")
    page.get_by_role("button", name="Close component details").click()
    sentry = page.locator(".architecture-svg").get_by_role("button", name="Sentry / Pod 2")
    expect(sentry).to_be_focused()
    page.keyboard.press("Space")
    expect(page.locator("#architecture-detail-heading")).to_have_text("Sentry / Pod 2")
    page.locator("#architecture-detail").get_by_role("link", name="Gofer(s) / Pod 2").click()
    expect(page.locator("#architecture-detail-heading")).to_have_text("Gofer(s) / Pod 2")
    expect(page.locator("#architecture-detail")).to_contain_text("not every file operation")
    expect(page.locator("#architecture-detail")).to_contain_text("not a live check")
    docs = page.get_by_role("link", name="gVisor Gofer and Directfs", exact=True)
    expect(docs).to_have_attribute("target", "_blank")
    expect(docs).to_have_attribute("rel", "noopener noreferrer")
    page.get_by_role("button", name="Close component details").click()
    part = page.locator(".architecture-svg").get_by_role("button", name="Container C / Pod 2")
    part.focus()
    expect(page.get_by_role("tooltip")).to_contain_text("shared Sentry")
    bounds = part.bounding_box()
    x, y = bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2
    before = page.locator(".architecture-svg").bounding_box()
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x - 40, y + 30, steps=6)
    page.mouse.up()
    after = page.locator(".architecture-svg").bounding_box()
    assert after["x"] == pytest.approx(before["x"] - 40, abs=1)
    assert after["y"] == pytest.approx(before["y"] + 30, abs=1)
    expect(page.locator("#architecture-detail")).to_be_hidden()
    expect(page).to_have_url(workspace + "/#architecture/platform")
    page.goto(workspace + "/#architecture/runtime/gofer")
    expect(page.locator("#architecture-detail-heading")).to_have_text("Gofer")
    expect(page.locator("#architecture-detail")).to_contain_text("Directfs")
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(workspace + "/#architecture/platform/peer-container-d")
    expect(page.locator("#architecture-detail-heading")).to_have_text("Container D / Pod 2")
    expect(page.locator("#architecture-detail-heading")).to_be_in_viewport()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_architecture_vault_lookup_is_explicit_bound_and_failure_visible(
    page: Page, workspace: str
) -> None:
    calls = []

    def vault(route: Route) -> None:
        calls.append(route.request.url)
        route.fulfill(
            json={
                "resources": [
                    {
                        "reference": "straightjacket-system/lab-proxy-tls",
                        "vault": "architecture-test-vault",
                        "url": "https://portal.azure.com/#resource/subscriptions/test/resourceGroups/lab/"
                        "providers/Microsoft.KeyVault/vaults/architecture-test-vault",
                    }
                ],
            }
        )

    page.route("**/api/live/connections/*/certificates", vault)
    page.goto(workspace + "/#architecture/context/vault")
    expect(page.locator("#architecture-detail")).to_contain_text(
        "never certificate or Secret values"
    )
    assert not calls
    page.get_by_role("button", name="Locate selected cluster's Key Vault").click()
    resource = page.locator(".architecture-resource")
    expect(resource.get_by_role("link")).to_have_text(
        "Open architecture-test-vault in Azure portal"
    )
    expect(resource.get_by_role("link")).to_have_attribute("target", "_blank")
    expect(resource.get_by_role("link")).to_have_attribute("rel", "noopener noreferrer")
    expect(resource).to_contain_text("https://portal.azure.com/#resource/")
    assert len(calls) == 1
    page.locator("#live-disconnect").click()
    expect(resource.get_by_role("link")).to_have_count(0)
    page.get_by_role("button", name="Locate selected cluster's Key Vault").click()
    expect(resource.get_by_role("link")).to_have_count(1)
    choose_cluster(page, "other-local-context")
    expect(resource.get_by_role("link")).to_have_count(0)
    page.route(
        "**/api/live/connections/*/certificates",
        lambda route: route.fulfill(
            status=403, json={"detail": "Key Vault metadata access denied"}
        ),
    )
    page.get_by_role("button", name="Locate selected cluster's Key Vault").click()
    expect(page.locator(".architecture-resource [role='alert']")).to_have_text(
        "Key Vault metadata access denied"
    )
    expect(page.get_by_role("button", name="Locate selected cluster's Key Vault")).to_be_enabled()


def test_architecture_discards_vault_lookup_after_selection_changes(
    page: Page, workspace: str
) -> None:
    pending = []
    page.route(
        "**/api/live/connections/*/certificates",
        lambda route: pending.append(route),
    )
    page.goto(workspace + "/#architecture/trust/vault")
    with page.expect_request("**/api/live/connections/*/certificates"):
        page.get_by_role("button", name="Locate selected cluster's Key Vault").click()
    expect(page.locator(".architecture-resource")).to_contain_text("Locating Key Vault")
    page.locator(".architecture-svg").get_by_role("button", name="Local CFSSL", exact=True).click()
    assert len(pending) == 1
    with page.expect_response("**/api/live/connections/*/certificates"):
        pending[0].fulfill(
            json={
                "resources": [
                    {
                        "vault": "stale-vault",
                        "url": "https://portal.azure.com/#resource/stale-vault",
                    }
                ]
            }
        )
    expect(page.locator("#architecture-detail-heading")).to_have_text("Local CFSSL")
    expect(page.locator("#architecture-detail")).not_to_contain_text("stale-vault")
    page.locator(".architecture-svg").get_by_role("button", name="Azure Key Vault").click()
    expect(page.locator(".architecture-resource")).to_be_empty()


def test_browser_policy_and_technology_workflows(
    page: Page, workspace: str, tmp_path: Path
) -> None:
    contexts = {
        profile["name"]: profile["context"]
        for profile in page.request.get(workspace + "/api/clusters").json()
    }
    page.goto(workspace)
    page.locator("[data-view='profiles']").click()
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    page.get_by_role("button", name="gVisor", exact=True).click()
    page.get_by_role("link", name="gVisor settings & copy-only commands").click()
    expect(page.locator("#product-title")).to_have_text("gVisor workload sandbox")
    page.locator("#skip-to-content").focus()
    page.keyboard.press("Enter")
    expect(page.locator("#main-content")).to_be_focused()
    assert page.url.endswith("#product/gvisor")
    expect(page.locator("#product-policies-panel")).to_be_visible()
    expect(page.locator("#product-policies .related-policy").first).to_be_visible()
    page.get_by_role("tab", name="Commands", exact=True).click()
    expect(page.locator("#command-context")).to_contain_text(contexts["straightjacket-dev"])
    unavailable = page.locator(".command-recipe").filter(
        has=page.get_by_text("gVisor guest runtime-event streaming", exact=True)
    )
    expect(unavailable).to_be_visible()
    assert unavailable.get_by_role("button").count() == 0
    choose_cluster(page, "other-local-context")
    expect(page.locator("#command-context")).to_contain_text(contexts["other-local-context"])
    page.locator("#command-namespace").fill("payments")
    page.locator("#command-pod-name").fill("net-check")
    expect(page.locator("#product-commands")).to_be_empty()
    page.get_by_role("button", name="Update commands", exact=True).click()
    expect(page.locator("#command-context")).to_contain_text("namespace payments")
    proof = page.locator(".command-recipe").filter(
        has=page.get_by_text("Prove gVisor execution", exact=True)
    )
    proof.get_by_role("button", name="Copy command").click()
    assert page.evaluate("navigator.clipboard.readText()") == shlex.join(
        [
            "mise",
            "-C",
            str(REPOSITORY / "companions/workload"),
            "-E",
            "live",
            "exec",
            "--",
            "kubectl",
            "--context",
            contexts["other-local-context"],
            "--kubeconfig",
            str(
                tmp_path
                / "live"
                / (contexts["other-local-context"].removeprefix("sj-aks-") + ".yaml")
            ),
            "-n",
            "payments",
            "exec",
            "net-check",
            "--",
            "uname",
            "-r",
        ]
    )
    choose_cluster(page, "straightjacket-dev")
    expect(page.locator("#command-context")).to_contain_text(contexts["straightjacket-dev"])
    page.get_by_role("tab", name="Configuration", exact=True).click()
    page.locator("#product-config-notes").fill("Only this cluster profile")
    page.get_by_role("button", name="Save local configuration").click()
    expect(page.locator("#product-config-origin")).to_contain_text("local override")
    page.reload()
    page.get_by_role("tab", name="Configuration", exact=True).click()
    expect(page.locator("#product-config-notes")).to_have_value("Only this cluster profile")
    choose_cluster(page, "other-local-context")
    expect(page.locator("#product-config-notes")).to_have_value("")
    choose_cluster(page, "straightjacket-dev")
    expect(page.locator("#product-config-notes")).to_have_value("Only this cluster profile")
    page.locator("[data-view='policies']").click()
    page.locator("#policy-scope-filter").select_option("library")
    expect(page.get_by_role("button", name="All technologies", exact=True)).to_have_count(0)
    page.locator("#new-policy").click()
    page.locator("#policy-yaml").fill(manifest("browser-policy"))
    page.locator("#policy-notes").fill("<script>throw new Error('unsafe')</script>")
    page.get_by_role("button", name="Save to catalog", exact=True).click()
    expect(page.locator("#policy-dialog")).to_be_hidden()
    page.locator("#search").fill("browser-policy")
    row = page.locator("#policy-list tr").filter(has_text="browser-policy")
    row.get_by_role("button", name="Review notes").click()
    assert page.locator("#policy-notes").input_value().startswith("<script>")
    page.locator("#policy-stage").select_option("reviewed")
    page.get_by_role("button", name="Save to catalog", exact=True).click()
    expect(page.locator("#policy-dialog")).to_be_hidden()
    expect(page.locator("#policy-list").get_by_text("reviewed", exact=True)).to_be_visible()
    row.get_by_role("button", name="Review notes").click()
    with page.expect_download() as download:
        page.locator("#export-policy").click()
    assert download.value.suggested_filename == "browser-policy.yaml"
    page.locator("[data-close='policy-dialog']").click()
    page.goto(workspace + "/#product/gvisor")
    page.locator("#review-product").click()
    page.locator("#technology-stage").select_option("blocked")
    page.locator("#technology-notes").fill("Browser review recorded.")
    page.get_by_role("button", name="Save review notes").click()
    expect(page.locator("#technology-dialog")).to_be_hidden()
    products = page.request.get(workspace + "/api/technologies").json()
    assert (
        next(item for item in products if item["id"] == "gvisor")["notes"]
        == "Browser review recorded."
    )
    expect(page.locator("[data-view='links']")).to_have_count(0)


def test_workload_controls_remain_local_and_unimplemented_actions_stay_disabled(
    page: Page, workspace: str
) -> None:
    page.goto(workspace)
    page.locator("[data-capability-id='tls']").click()
    expect(page.locator("#capability-content")).to_contain_text("straightjacket-system/lab-root-ca")
    expect(page.locator("#capability-content")).to_contain_text(
        "no certificates, private keys or Key Vault values are read"
    )
    page.locator("#setting-enabled").select_option("false")
    page.get_by_role("button", name="Save local draft", exact=True).click()
    expect(page.locator("#message")).to_contain_text("Nothing was applied or started")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("[data-capability-id='tls']")).to_have_class("configuration-item state-off")
    choose_cluster(page, "other-local-context")
    expect(page.locator("[data-capability-id='tls']")).to_have_class("configuration-item state-on")
    page.locator("[data-capability-id='pcapng']").click()
    expect(page.get_by_role("button", name="Open raw packet stream", exact=True)).to_be_visible()
    expect(page.locator("#capability-content")).to_contain_text("companion does not own collection")
    expect(page.locator("#live-source")).to_have_value("packets")
    page.locator("[data-view='technologies']").click()
    page.locator("[data-capability-id='forensics']").click()
    for action in ("Collect SBOM", "Take filesystem snapshot", "Dump memory"):
        expect(page.get_by_role("button", name=action, exact=True)).to_be_disabled()
    expect(page.get_by_role("link", name="Open supported sandbox snapshots")).to_have_attribute(
        "href", "#capability/gvisor-snapshot"
    )
    assert page.locator("#setting-include_memory_dump").count() == 0
    expect(page.locator("#capability-content")).to_contain_text("not implemented")
    page.locator("[data-view='technologies']").click()
    page.locator("[data-capability-id='workload-resources']").click()
    expect(page.get_by_role("link", name="Open workload Library")).to_have_attribute(
        "href", "#library"
    )
    expect(page.locator("#capability-content")).to_contain_text("server-side dry-run")
    assert page.locator("#setting-cpu_request").count() == 0
    assert page.request.get(f"{workspace}/api/health").json()["streaming"] is False


def test_profiles_and_functional_telemetry_navigation(page: Page, workspace: str) -> None:
    page.goto(workspace)
    page.locator("[data-view='profiles']").click()
    expect(page.get_by_role("heading", name="Profiles", level=1)).to_be_visible()
    expect(page.get_by_role("region", name="Baseline", exact=True)).to_contain_text("development")
    expect(page.get_by_role("region", name="Custom profiles", exact=True)).to_be_visible()
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("[data-capability-id='hubble']").click()
    expect(page.get_by_role("link", name="Open external Hubble UI", exact=True)).to_have_attribute(
        "href", "http://127.0.0.1:12000/"
    )
    assert page.locator("iframe").count() == 0
    expect(page.locator("#capability-content")).to_contain_text(
        "An external Hubble URL is not profile-aware"
    )
    page.locator("[data-view='technologies']").click()
    expect(
        page.locator("#system-telemetry-settings [data-capability-id='gvisor-diagnostics']")
    ).to_contain_text("gVisor diagnostics")
    expect(
        page.locator("#workload-telemetry-settings [data-capability-id='gvisor-diagnostics']")
    ).to_have_count(0)
    page.locator("#workload-telemetry-settings [data-capability-id='gvisor-telemetry']").click()
    expect(page).to_have_url(workspace + "/#gvisor-telemetry")
    expect(page.locator("#page-title")).to_have_text("Workload syscalls")
    expect(page.locator("#capability-content #live-viewer")).to_be_visible()
    expect(page.locator("#capability-insight")).to_be_hidden()
    expect(page.locator("#live-source-field")).to_be_hidden()
    expect(page.locator("#runtime-controls")).to_be_hidden()
    expect(page.locator("#live-viewer-controls-note")).to_contain_text(
        "does not block syscalls or automatically pause workloads"
    )
    page.get_by_text("Collection details", exact=True).click()
    expect(page.locator("#capability-content")).to_contain_text("one downstream consumer")
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("#system-telemetry-settings [data-capability-id='gvisor-diagnostics']").click()
    expect(page.locator("#page-title")).to_have_text("gVisor diagnostics")
    expect(page.locator("#live-source")).to_have_value("gvisor-runtime")
    expect(page.locator("#live-source-field")).to_be_hidden()
    expect(page.locator("#runtime-controls")).to_be_visible()
    expect(page.locator("#guest-controls")).to_be_hidden()
    page.get_by_role("link", name="Dashboard", exact=True).click()
    page.locator("#system-security-settings [data-capability-id='host-policies']").click()
    expect(page.locator("#profiles-view #profile-details")).to_be_visible()
    expect(page.get_by_role("button", name="Tetragon", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )


@pytest.mark.parametrize("legacy", ["gvisor-telemetry/runtime", "insight/gvisor-runtime"])
def test_legacy_runtime_links_open_system_diagnostics(
    page: Page, workspace: str, legacy: str
) -> None:
    page.goto(workspace + "/#" + legacy)
    expect(page).to_have_url(workspace + "/#capability/gvisor-diagnostics")
    expect(page.locator("#page-title")).to_have_text("gVisor diagnostics")
    expect(page.locator("#live-source")).to_have_value("gvisor-runtime")
    expect(page.locator("#live-source-field")).to_be_hidden()


@pytest.mark.parametrize(
    ("domain", "capability", "title", "source", "scope"),
    [
        (
            "workload",
            "tls-traffic",
            "TLS-decrypted HTTP traffic",
            "http",
            "not arbitrary TLS-protocol",
        ),
        ("workload", "dns-events", "DNS telemetry", "dns", "not Envoy"),
        ("system", "tetragon-events", "Node/host events", "tetragon", "host-kernel activity"),
        ("system", "kubernetes-events", "Kubernetes Events", "events", "not application logs"),
        ("system", "workload-metrics", "Node metrics", "metrics", "current node CPU/memory"),
    ],
)
def test_telemetry_cards_name_real_sources_and_open_matching_viewers(
    page: Page, workspace: str, domain: str, capability: str, title: str, source: str, scope: str
) -> None:
    page.goto(workspace)
    telemetry = page.locator(f"#{domain}-telemetry-settings")
    expect(telemetry.locator("[data-capability-id]")).to_have_count(
        6 if domain == "workload" else 5
    )
    expect(telemetry).not_to_contain_text("Application traces")
    expect(telemetry).not_to_contain_text("Real-time processing")
    expect(
        page.locator("#workload-telemetry-settings [data-capability-id='pcapng']")
    ).to_contain_text("Independent controller")
    expect(
        page.locator("#workload-networking-settings [data-capability-id='pcapng']")
    ).to_have_count(0)
    telemetry.locator(f"[data-capability-id='{capability}']").click()
    expect(page.locator("#page-title")).to_have_text(title)
    expect(page.locator("#capability-content")).to_contain_text(scope)
    expect(page.locator("#live-source")).to_have_value(source)
    if capability == "tls-traffic":
        expect(
            page.get_by_role("button", name="Capture complete HTTP to files", exact=True)
        ).to_be_visible()
    assert page.request.get(workspace + "/api/health").json()["streaming"] is False


def test_late_dashboard_response_cannot_replace_the_selected_profile(
    page: Page, workspace: str
) -> None:
    assert page.request.put(
        f"{workspace}/api/clusters/dev/node-sizing",
        data={"initial_nodes": 2, "min_nodes": 1, "max_nodes": 4, "revision": 0},
    ).ok
    old_snapshot = page.request.get(f"{workspace}/api/clusters/dev/overview").json()
    pending: list[Route] = []
    page.route("**/api/clusters/dev/overview", lambda route: pending.append(route))
    with page.expect_request("**/api/clusters/dev/overview"):
        page.goto(workspace)
    expect(page.locator("#dashboard-loading")).to_be_visible()
    choose_cluster(page, "other-local-context")
    expect(page.locator("#dashboard-content")).to_be_visible()
    assert pending
    with page.expect_response("**/api/clusters/dev/overview") as response:
        pending[0].fulfill(
            status=200, content_type="application/json", body=json.dumps(old_snapshot)
        )
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(page.locator("#selected-cluster-name")).to_have_text("other-local-context")
    expect(page.locator("#workload-node-count")).to_have_text("1")
    expect(page.locator("#workload-max-count")).to_have_text("2")


def test_late_control_response_cannot_replace_another_control(page: Page, workspace: str) -> None:
    old_detail = page.request.get(f"{workspace}/api/clusters/dev/products/dns").json()
    pending: list[Route] = []
    page.route("**/api/clusters/dev/products/dns", lambda route: pending.append(route))
    page.goto(f"{workspace}/#capability/dns")
    expect(page.locator("#capability-loading")).to_be_visible()
    page.locator("[data-view='technologies']").click()
    page.locator("[data-capability-id='pcapng']").click()
    expect(page.get_by_role("button", name="Open raw packet stream", exact=True)).to_be_visible()
    assert pending
    with page.expect_response("**/api/clusters/dev/products/dns") as response:
        pending[0].fulfill(status=200, content_type="application/json", body=json.dumps(old_detail))
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(page.locator("#page-title")).to_have_text("Network packets")
    expect(page.get_by_role("button", name="Open raw packet stream", exact=True)).to_be_visible()
    assert page.locator("#dns-enabled").count() == 0
