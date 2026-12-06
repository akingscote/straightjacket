import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import yaml
from conftest import REPOSITORY
from live_fakes import fake_live, pod_value
from playwright.sync_api import Page, expect
from straightjacket_profiles.policies import stamp
from test_browser import choose_cluster, prepare_discovered, serve, view_profile
from test_browser import page as page
from test_profiles import enable_profiles, network

from straightjacket_companion.app import create_app
from straightjacket_companion.live import Live
from straightjacket_companion.profile_loader import ProfileLoader

pytestmark = pytest.mark.browser


def test_profile_catalog_opens_baseline_and_custom_details_only_on_request(
    page: Page, profile_workspace
):
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    saved = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Custom sandbox",
            "source": baseline["id"],
            "revision": baseline["revision"],
            "policies": baseline["policies"],
        },
    ).json()
    page.goto(url + "/#profiles")
    expect(page.get_by_role("heading", name="Baseline", exact=True)).to_be_visible()
    expect(page.get_by_role("heading", name="Development baseline", exact=True)).to_have_count(0)
    expect(page.locator("#profile-details")).to_be_hidden()
    view_profile(page)
    expect(page.locator("#policy-profile-select")).to_have_value(baseline["id"])
    page.get_by_role("button", name="Close profile", exact=True).click()
    expect(page.locator("#profile-details")).to_be_hidden()
    expect(
        page.locator("#baseline-policy-profiles").get_by_role(
            "button", name="View profile", exact=True
        )
    ).to_be_focused()
    view_profile(page, "Custom sandbox")
    expect(page.locator("#policy-profile-select")).to_have_value(saved["id"])
    page.reload()
    expect(page.locator("#profile-details")).to_be_hidden()
    expect(page.locator("#custom-policy-profiles")).to_contain_text("Custom sandbox")
    assert live.processes.profile_writes == 0


def test_profile_analysis_explains_a_conflict_and_opens_its_policy_without_writing(
    page: Page, profile_workspace
):
    url, live = profile_workspace
    before = page.request.get(url + "/api/policy-profiles").json()[0]
    page.goto(url + "/#profiles")
    view_profile(page)
    report = page.locator("[data-summary='analysis']")
    expect(report).to_have_attribute("data-analysis-state", "conflicting")
    expect(report).to_contain_text("No matching cluster-DNS grant for akingscote.co.uk")
    expect(page.locator("[data-summary='overview']")).not_to_contain_text("Web traffic: only")
    report.get_by_role(
        "button", name="Review non-system-dns-https-allowlist", exact=True
    ).first.click()
    expect(page.get_by_role("button", name="Advanced", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    expect(page.locator("#profile-policy-editor")).to_be_visible()
    expect(page.locator("#profile-policy-yaml")).to_have_value(
        next(
            text
            for text in before["policies"]
            if yaml.safe_load(text)["metadata"]["name"] == "non-system-dns-https-allowlist"
        )
    )
    page.locator("#profile-policy-editor").get_by_role("button", name="Close", exact=True).click()
    assert live.processes.profile_writes == 0
    assert (
        page.request.get(url + "/api/policy-profiles").json()[0]["revision"] == before["revision"]
    )


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_simple_profile_rollup_is_default_scoped_and_read_only(
    page: Page, profile_workspace, width
):
    url, live = profile_workspace
    before = page.request.get(url + "/api/policy-profiles").json()[0]
    saved = page.request.put(
        url + "/api/policy-profiles/" + before["id"],
        data={
            "name": before["name"],
            "source": before["id"],
            "revision": before["revision"],
            "policies": before["policies"],
            "dns": {**before["dns"], "additional_domains": ["akingscote.co.uk"]},
        },
    )
    assert saved.status == 200
    before = saved.json()
    writes = []
    page.on(
        "request", lambda request: writes.append(request.url) if request.method != "GET" else None
    )
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(url + "/#profiles")
    view_profile(page)
    writes.clear()
    expect(page.get_by_role("button", name="Simple", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    expect(page.locator("#profile-advanced")).to_be_hidden()
    expect(page.locator("[data-summary='analysis']")).to_have_attribute(
        "data-analysis-state", "supported"
    )
    overview = page.locator("[data-summary='overview']")
    expect(overview).to_contain_text("Not all outbound traffic is allowed.")
    expect(overview).to_contain_text("Web traffic: only akingscote.co.uk.")
    expect(overview).to_contain_text("HTTP (TCP 80)")
    expect(overview).to_contain_text("Inspected HTTPS (TCP 443)")
    expect(page.get_by_text("Connection destinations", exact=True)).to_have_count(0)
    expect(page.locator("[data-summary='domains']")).to_contain_text("does not grant access")
    more = page.locator("[data-summary='domains'] > .profile-summary-list").first
    toggle = more.get_by_role("button")
    collapsed_label = toggle.inner_text()
    assert collapsed_label.startswith("Show ") and collapsed_label.endswith(" more")
    remaining = more.locator("ul").last.locator("li")
    expect(remaining.first).to_be_hidden()
    toggle.click()
    expect(toggle).to_have_text("Show less")
    expect(toggle).to_have_attribute("aria-expanded", "true")
    expect(remaining.first).to_be_visible()
    assert (
        toggle.bounding_box()["y"]
        >= remaining.last.bounding_box()["y"] + remaining.last.bounding_box()["height"]
    )
    toggle.press("Enter")
    expect(toggle).to_have_text(collapsed_label)
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(remaining.first).to_be_hidden()
    expect(page.locator("[data-summary='ports']")).to_contain_text(
        "HTTPS to akingscote.co.uk on TCP 443"
    )
    expect(page.locator("[data-summary='ports']")).to_contain_text("All workload namespaces")
    expect(page.locator("[data-summary='ports']")).to_contain_text("Excludes body-capture Pods")
    expect(page.locator("[data-summary='ips']")).to_contain_text("No separate IP-address allowlist")
    expect(page.locator("[data-summary='blocks']")).to_contain_text("TCP 1-79")
    syscall = page.locator("[data-summary='syscalls']")
    expect(syscall).to_contain_text("entry and exit")
    expect(syscall).to_contain_text("separately from this profile")
    expect(syscall).to_contain_text("not buffer contents")
    expect(page.locator("[data-summary='host']")).to_contain_text("observe only")
    page.get_by_role("button", name="Advanced", exact=True).click()
    expect(page.locator("#profile-simple")).to_be_hidden()
    expect(page.locator("#profile-monitoring-panel")).to_be_visible()
    expect(page.locator("#profile-advanced #policy-list tr")).to_have_count(len(before["entries"]))
    page.get_by_role("button", name="Cilium", exact=True).click()
    page.get_by_role("button", name="Simple", exact=True).click()
    expect(page.locator("[data-summary='host']")).to_be_visible()
    expect(page.locator("[data-summary='syscalls']")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not writes and live.processes.profile_writes == 0
    assert (
        page.request.get(url + "/api/policy-profiles").json()[0]["revision"] == before["revision"]
    )


def test_simple_summary_rejects_stale_profile_results_and_reports_read_failures(
    page: Page, profile_workspace
):
    url, _live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    response = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "App scope",
            "source": baseline["id"],
            "revision": baseline["revision"],
            "policies": baseline["policies"] + [yaml.safe_dump(network("summary-app"))],
        },
    )
    assert response.status == 201
    custom = response.json()
    pending = []
    page.route("**/api/policy-profiles/development/summary?*", lambda route: pending.append(route))
    page.goto(url + "/#profiles")
    view_profile(page)
    expect(page.locator("#profile-summary-state")).to_have_text("Checking profile...")
    page.locator("#policy-profile-select").select_option(custom["id"])
    expect(page.locator("[data-summary='ports']")).to_contain_text("app=summary-app")
    expect(page.locator("[data-summary='overview']")).not_to_contain_text("Web traffic: only")
    expect(page.locator("[data-summary='overview']")).to_contain_text("validation findings")
    with page.expect_response("**/development/summary?*"):
        pending.pop().continue_()
    expect(page.locator("[data-summary='ports']")).to_contain_text("app=summary-app")
    page.unroute("**/api/policy-profiles/development/summary?*")
    page.route(
        "**/api/policy-profiles/*/summary?*",
        lambda route: route.fulfill(
            status=503,
            json={"detail": "Summary unavailable"},
        ),
    )
    page.locator("#policy-profile-select").select_option(baseline["id"])
    expect(page.locator("#profile-summary-error")).to_have_text("Summary unavailable")
    expect(page.locator("#profile-summary-cards")).to_be_empty()
    page.get_by_role("button", name="Advanced", exact=True).click()
    expect(page.locator("#policy-list tr")).to_have_count(len(baseline["entries"]))


@pytest.mark.parametrize("width", [1440, 390])
def test_development_monitoring_coverage_is_visible_without_claiming_collection(
    page: Page, profile_workspace, width: int
) -> None:
    url, _live = profile_workspace
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(url + "/#profiles")
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    panel = page.locator("#profile-monitoring-panel")
    expect(panel).to_be_visible()
    expect(page.locator("#profile-monitoring-list tr")).to_have_count(8)
    expect(panel).to_contain_text("does not start collectors")
    expect(panel).to_contain_text("File-open + TCP observation policy included")
    expect(panel).to_contain_text("installed capture policy")
    expect(panel.get_by_role("link", name="Guest syscalls", exact=True)).to_have_attribute(
        "href", "#gvisor-telemetry"
    )
    expect(panel.get_by_role("link", name="Check engine receipts", exact=False)).to_have_attribute(
        "href", "http://127.0.0.1:8001"
    )
    page.get_by_role("button", name="Tetragon", exact=True).click()
    expect(
        page.locator("#policy-list tr").filter(has_text="sj-profile-node-observation")
    ).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


@pytest.fixture
def profile_workspace(tmp_path: Path) -> Iterator[tuple[str, Live]]:
    live = fake_live(tmp_path)
    with serve(create_app(tmp_path / "profiles.db", REPOSITORY, live=live)) as url:
        with httpx.Client(base_url=url) as client:
            prepare_discovered(client, live)
            enable_profiles(client, live)
        yield url, live


def test_tetragon_policies_are_host_scoped_even_in_workload_namespaces(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    document = {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicyNamespaced",
        "metadata": {"name": "sj-profile-host-files", "namespace": "workloads"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "example"}},
            "kprobes": [
                {
                    "call": "security_file_permission",
                    "syscall": False,
                    "args": [{"index": 0, "type": "file"}],
                }
            ],
        },
    }
    response = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Host observations",
            "source": baseline["id"],
            "revision": baseline["revision"],
            "policies": baseline["policies"] + [yaml.safe_dump(document)],
        },
    )
    assert response.status == 201
    profile = response.json()
    page.goto(url + "/#profiles")
    view_profile(page, "Host observations")
    page.get_by_role("button", name="Advanced", exact=True).click()
    card = page.get_by_role("button", name="Tetragon", exact=True)
    expect(card).to_contain_text("node/host policies")
    card.click()
    details = page.locator("#policy-technology-details")
    expect(details).to_contain_text("not application syscalls inside gVisor")
    expect(details).to_contain_text("host enforcement can affect whole sandboxes")
    expect(details.get_by_role("link", name="View gVisor guest syscalls")).to_have_attribute(
        "href", "#insight/gvisor"
    )
    for width in (390, 320, 1440):
        page.set_viewport_size({"width": width, "height": 1000})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        expect(card).to_be_visible()
    row = page.locator("#policy-list tr").filter(has_text="sj-profile-host-files")
    expect(row).to_contain_text("Node/host · Namespace: workloads")
    row.get_by_role("button", name="Review / edit", exact=True).click()
    expect(page.locator("#profile-policy-note")).to_contain_text("Node/host policies")
    expect(page.locator("#profile-policy-note")).to_contain_text(
        "Namespace filters scope host events"
    )
    assert yaml.safe_load(page.locator("#profile-policy-yaml").input_value()) == document
    page.keyboard.press("Escape")
    page.locator("#policy-scope-filter").select_option("library")
    example = (
        page.locator("#policy-list tr")
        .filter(has=page.get_by_text("file-monitoring-filtered", exact=True))
        .filter(has=page.get_by_text("TracingPolicy", exact=True))
    )
    expect(example).to_contain_text("Node/host · Cluster-wide")
    example.get_by_role("button", name="Review / edit", exact=True).click()
    expect(page.locator("#profile-policy-note")).to_contain_text("Node/host policies")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="Cilium", exact=True).click()
    expect(details).not_to_contain_text("Node/host policies")
    page.locator("#policy-list tr").filter(has_text="non-system-default-deny").get_by_role(
        "button", name="Review / edit", exact=True
    ).click()
    expect(page.locator("#profile-policy-note")).not_to_contain_text("Node/host policies")
    page.keyboard.press("Escape")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("[data-capability-id='tetragon-events']")).to_contain_text(
        "Node/host events"
    )
    page.locator("[data-capability-id='tetragon-events']").click()
    expect(page.locator("#capability-content")).to_contain_text(
        "do not expose application syscalls inside gVisor"
    )
    page.get_by_role("button", name="Open live node/host events", exact=True).click()
    expect(page.locator("#live-source")).to_have_value("tetragon")
    expect(page.locator("#live-source-note")).to_contain_text("Node/host-kernel events")
    expect(page.locator("#live-source-note")).to_contain_text(
        "not application syscalls inside gVisor"
    )
    saved = page.request.get(url + "/api/policy-profiles").json()
    assert next(item for item in saved if item["id"] == profile["id"])["revision"] == 1
    assert live.processes.profile_writes == 0


def test_development_edit_publishes_and_save_as_preserves_workspace_selection(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    page.goto(url + "/#profiles")
    baseline_section = page.get_by_role("region", name="Baseline", exact=True)
    custom_section = page.get_by_role("region", name="Custom profiles", exact=True)
    expect(baseline_section.locator("article")).to_have_count(1)
    expect(baseline_section.get_by_role("heading", name="development", exact=True)).to_be_visible()
    expect(custom_section).to_contain_text("No custom profiles yet")
    assert page.get_by_text("Cluster workspaces & connection mappings", exact=True).count() == 0
    baseline_section.get_by_role("button", name="View profile", exact=True).click()
    expect(page).to_have_url(url + "/#profiles")
    expect(page.locator("#profiles-view #profile-details")).to_be_visible()
    expect(page.locator("#policies-view")).to_be_hidden()
    page.get_by_role("button", name="Advanced", exact=True).click()
    expect(page.locator("#policy-profile-state")).to_contain_text("development:latest")
    baseline = page.locator("#policy-profile-select").input_value()
    for brand in ("Cilium", "Tetragon", "gVisor", "Kyverno"):
        expect(page.get_by_role("button", name=brand, exact=True).locator("img")).to_be_visible()
    page.get_by_role("button", name="Cilium", exact=True).click()
    row = page.locator("#policy-list tr").filter(has_text="non-system-default-deny")
    row.get_by_role("button", name="Review / edit").click()
    editor = page.locator("#profile-policy-yaml")
    editor.fill(editor.input_value() + "\n# Application profile draft\n")
    page.get_by_role("button", name="Save profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(page.locator("#policy-profile-state")).to_contain_text("latest (0.0.2)")
    expect(page.locator("#profile-name-dialog")).to_be_hidden()
    profiles = page.request.get(url + "/api/policy-profiles").json()
    assert len(profiles) == 1 and profiles[0]["version"] == 2
    page.locator("[data-view='profiles']").click()
    baseline_section.get_by_role("button", name="Save as", exact=True).click()
    page.locator("#profile-friendly-name").fill("Application safeguards")
    page.get_by_role("button", name="Save new profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(page.locator("#policy-profile-state")).to_contain_text("Application safeguards")
    expect(page.locator("#profile-details")).to_be_hidden()
    custom = page.locator("#policy-profile-select").input_value()
    assert custom != baseline and live.processes.profile_writes == 0
    profiles = page.request.get(url + "/api/policy-profiles").json()
    assert "Application profile draft" in profiles[0]["policies"][0]
    choose_cluster(page, "other-local-context")
    expect(page.locator("#policy-profile-select")).to_have_value(baseline)
    choose_cluster(page, "straightjacket-dev")
    expect(page.locator("#policy-profile-select")).to_have_value(custom)
    page.reload()
    expect(page.locator("#policy-profile-select")).to_have_value(custom)
    page.locator("[data-view='profiles']").click()
    custom_card = custom_section.locator("article").filter(has_text="Application safeguards")
    custom_card.get_by_role("button", name="Save as", exact=True).click()
    page.locator("#profile-friendly-name").fill("Another application")
    page.get_by_role("button", name="Save new profile", exact=True).click()
    page.locator("[data-view='profiles']").click()
    expect(custom_section).to_contain_text("Another application")
    copies = page.request.get(url + "/api/policy-profiles").json()
    assert (
        "Application profile draft"
        in next(profile for profile in copies if profile["name"] == "Another application")[
            "policies"
        ][0]
    )
    assert len(page.request.get(url + "/api/policy-profiles").json()) == 3
    page.get_by_role("button", name="+ New custom profile", exact=True).click()
    page.locator("#profile-friendly-name").fill("Development copy")
    page.get_by_role("button", name="Save new profile", exact=True).click()
    expect(page.locator("#policy-profile-state")).to_contain_text("Development copy")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    expect(page.locator("#dashboard-profile-origin")).to_be_visible()
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    expect(page.locator("#dashboard-profile-origin")).to_be_hidden()
    expect(page.locator("#dashboard-profile-draft")).to_contain_text("Development copy")
    profile_link = page.locator("#dashboard-profile-open")
    expect(profile_link).to_contain_text("Active profile:")
    expect(page.locator("#dashboard-profile-version")).to_have_text("latest (0.0.2)")
    assert profile_link.bounding_box()["height"] < 40
    profile_link.click()
    expect(page.get_by_role("heading", name="Profiles", level=1, exact=True)).to_be_visible()
    expect(page.locator("#page-description")).to_have_text(
        "A profile is a bundle of specific policies across Straightjacket."
    )
    assert page.url.endswith("#profiles")
    assert live.processes.profile_writes == 0


def test_profile_load_review_cancel_confirm_and_owned_removal(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    page.goto(url + "/#profiles")
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#live-disconnect")).to_be_visible()
    page.get_by_role("button", name="+ New custom profile", exact=True).click()
    page.locator("#profile-friendly-name").fill("Application traffic")
    page.get_by_role("button", name="Save new profile", exact=True).click()
    expect(page.locator("#policy-profile-state")).to_contain_text("Application traffic")
    expect(page.locator("#profile-details")).to_be_hidden()
    view_profile(page, "Application traffic")
    page.get_by_role("button", name="+ New policy", exact=True).click()
    page.get_by_role("button", name="Save profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    row = page.locator("#policy-list tr").filter(has_text="sj-profile-example")
    expect(row).to_have_class("policy-row-drift")
    page.get_by_role("button", name="Review & apply profile", exact=True).click()
    dialog = page.locator("#live-confirm-dialog")
    expect(dialog).to_contain_text("CREATE CiliumNetworkPolicy/workloads/sj-profile-example")
    expect(dialog).to_contain_text("All other platform safeguards")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    assert live.processes.profile_writes == 0
    page.get_by_role("button", name="Review & apply profile", exact=True).click()
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#policy-profile-state")).to_contain_text("Active on the selected cluster")
    expect(row).to_have_class("policy-row-match")
    expect(row.locator(".policy-version")).to_have_text("0.0.1 (latest)")
    expect(page.locator("#live-job-result")).to_contain_text("enforcement is not runtime-verified")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("Application traffic")
    expect(page.locator("#dashboard-profile-version")).to_have_text("latest (0.0.2)")
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "true")
    expect(page.locator("#dashboard-profile-draft")).to_be_hidden()
    page.get_by_role("link", name="Profiles", exact=True).click()
    card = page.locator("#custom-policy-profiles article").filter(has_text="Application traffic")
    expect(card).to_have_class("card profile-active")
    expect(card.locator(".badge.profile-active")).to_have_text("Active · 0.0.2")
    expect(page.locator("#profiles-profile-version")).to_have_text("latest (0.0.2)")
    page.locator("[data-view='policies']").click()
    row.get_by_role("button", name="Review / edit").click()
    page.get_by_role("button", name="Remove from profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(page.locator("#policy-profile-state")).to_contain_text("Not applied at this version")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("Application traffic")
    expect(page.locator("#dashboard-profile-version")).to_have_text("0.0.2")
    expect(page.locator("#dashboard-profile-update")).to_be_visible()
    expect(page.locator("#dashboard-profile-state")).to_contain_text("Update available: 0.0.3")
    expect(page.locator("#dashboard-profile-draft")).to_contain_text("latest (0.0.3)")
    page.get_by_role("link", name="Profiles", exact=True).click()
    expect(card).to_have_class("card profile-active")
    expect(card.locator(".badge.profile-active")).to_have_text("Active · 0.0.2")
    expect(card).to_contain_text("latest (0.0.3)")
    expect(card.get_by_text("Update available", exact=True)).to_be_visible()
    expect(page.locator("#profiles-profile-version")).to_have_text("0.0.2")
    page.locator("[data-view='profiles']").click()
    assert live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]
    page.get_by_role("button", name="Review & apply profile", exact=True).click()
    expect(dialog).to_contain_text("DELETE CiliumNetworkPolicy/workloads/sj-profile-example")
    pending = []
    page.route("**/api/live/connections/*/profiles/active", lambda route: pending.append(route))
    dialog.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.locator("#live-job-result")).to_contain_text(
        "Deleted: CiliumNetworkPolicy/workloads/sj-profile-example"
    )
    expect(page.locator("#policy-profile-state")).to_contain_text("Last applied version")
    assert not live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#live-connection-state")).to_have_text("Not connected.")
    assert pending
    for request in pending:
        request.continue_()
    expect(page.locator("#profile-load")).to_be_enabled()
    expect(page.get_by_role("button", name="Connect selected cluster", exact=True)).to_be_visible()
    assert not live.connections
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(0)
    expect(page.locator("#policy-list .policy-row-drift")).to_have_count(0)
    page.locator("[data-view='technologies']").click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    expect(page.locator("#dashboard-profile-origin")).to_be_visible()
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "false")
    expect(card).not_to_have_class("card profile-active")
    expect(page.locator("#dashboard-profile-detail")).to_contain_text(
        "Last loaded: Application traffic"
    )


def test_independent_policy_versions_preview_pin_and_publish_without_moving_other_profiles(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    original = network("versioned")
    first = page.request.post(
        url + "/api/policy-catalog",
        data={"yaml": yaml.safe_dump(original), "revision": 0},
    ).json()
    custom = []
    for name in ("Versioned application", "Pinned application"):
        response = page.request.post(
            url + "/api/policy-profiles",
            data={
                "name": name,
                "source": baseline["id"],
                "revision": baseline["revision"],
                "bindings": [
                    *[
                        {"id": item["id"], "version": item["version"]}
                        for item in baseline["bindings"]
                    ],
                    {"id": first["id"], "version": "0.0.1"},
                ],
            },
        )
        assert response.status == 201, response.text()
        custom.append(response.json())
    installed = stamp(original, custom[0]["bindings"][-1])
    installed["metadata"].update(uid="versioned-policy-uid", resourceVersion="10")
    live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"].append(installed)
    original["metadata"]["annotations"] = {"example.test/release": "two"}
    newer = page.request.post(
        url + "/api/policy-catalog",
        data={"yaml": yaml.safe_dump(original), "revision": first["revision"]},
    ).json()
    assert newer["version"] == "0.0.2"
    page.goto(url + "/#profiles")
    view_profile(page, custom[0]["name"])
    page.get_by_role("button", name="Advanced", exact=True).click()
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    row = page.locator("#policy-list tr").filter(has_text="sj-profile-versioned")
    expect(row).to_have_class("policy-row-match")
    expect(row.locator(".policy-version")).to_have_text("0.0.1")
    expect(row).to_contain_text("Latest: 0.0.2")
    assert "implemented" not in row.inner_text() and "different" not in row.inner_text()
    row.get_by_role("button", name="Review / edit", exact=True).click()
    pending = []

    def hold(route):
        pending.append(route)
        page.locator("body").evaluate(
            "(element, count) => element.dataset.policyPreviews = String(count)", len(pending)
        )

    pattern = "**/api/policy-catalog/*?version=*"
    page.route(pattern, hold)
    choices = page.locator("#profile-policy-version-select")
    choices.select_option("latest")
    expect(page.locator("body")).to_have_attribute("data-policy-previews", "1")
    choices.select_option("0.0.1")
    expect(page.locator("body")).to_have_attribute("data-policy-previews", "2")
    with page.expect_response(pending[1].request.url):
        pending[1].continue_()
    expect(page.locator("#profile-policy-version")).to_contain_text("Selected 0.0.1")
    with page.expect_response(pending[0].request.url) as response:
        pending[0].continue_()
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(choices).to_have_value("0.0.1")
    expect(page.locator("#profile-policy-version")).to_contain_text("Selected 0.0.1")
    assert "example.test/release" not in page.locator("#profile-policy-yaml").input_value()
    page.unroute(pattern, hold)
    choices.select_option("latest")
    expect(page.locator("#profile-policy-version")).to_contain_text("Selected 0.0.2")
    page.get_by_role("button", name="Save profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(row).to_have_class("policy-row-drift")
    expect(row.locator(".policy-version")).to_have_text("0.0.2 (latest)")
    row.get_by_role("button", name="Review / edit", exact=True).click()
    page.locator("#profile-policy-bump").select_option("minor")
    editor = page.locator("#profile-policy-yaml")
    changed = yaml.safe_load(editor.input_value())
    changed["metadata"]["annotations"]["example.test/release"] = "minor"
    editor.fill(yaml.safe_dump(changed))
    page.get_by_role("button", name="Save profile", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(row.locator(".policy-version")).to_have_text("0.1.0 (latest)")
    page.locator("#policy-profile-select").select_option(custom[1]["id"])
    expect(row).to_have_class("policy-row-match")
    expect(row.locator(".policy-version")).to_have_text("0.0.1")
    page.locator("#policy-scope-filter").select_option("library")
    row.get_by_role("button", name="Review / edit", exact=True).click()
    page.locator("#profile-policy-bump").select_option("major")
    changed = yaml.safe_load(editor.input_value())
    changed["metadata"]["annotations"]["example.test/release"] = "major"
    editor.fill(yaml.safe_dump(changed))
    page.get_by_role("button", name="Publish release", exact=True).click()
    expect(page.locator("#profile-policy-editor")).to_be_hidden()
    expect(row.locator(".policy-version")).to_have_text("1.0.0 (latest)")
    profiles = {item["id"]: item for item in page.request.get(url + "/api/policy-profiles").json()}
    assert profiles[custom[0]["id"]]["bindings"][-1]["version"] == "0.1.0"
    assert profiles[custom[0]["id"]]["revision"] == 3
    assert profiles[custom[1]["id"]]["bindings"][-1]["version"] == "0.0.1"
    assert profiles[custom[1]["id"]]["revision"] == 1
    assert live.processes.profile_writes == 0


def test_policy_checks_automatically_report_unknowns_and_ignore_old_connection_results(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    live.processes.profile_read_failure = "ciliumclusterwidenetworkpolicies"
    page.goto(url + "/#profiles")
    view_profile(page)
    page.get_by_role("button", name="Advanced", exact=True).click()
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#policy-check-error")).to_contain_text("permission denied")
    unknown = page.locator("#policy-list tr").filter(has_text="non-system-default-deny")
    expect(unknown).to_have_class("")
    expect(page.locator("#policy-list .policy-row-drift")).to_have_count(0)
    live.processes.profile_read_failure = ""
    page.get_by_role("button", name="Refresh policy status", exact=True).click()
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(len(baseline["entries"]))
    connection = next(iter(live.connections.values()))
    observed = page.request.get(
        url + f"/api/live/connections/{connection.id}/profiles/development/status",
        headers={"X-Companion-Tab": connection.owner},
    ).json()
    for item in observed["policies"]:
        item["state"] = "different"
    pending = []

    def hold_first(route):
        if pending:
            route.continue_()
        else:
            pending.append(route)
            page.locator("body").evaluate("element => element.dataset.policyCheckHeld = 'true'")

    pattern = "**/api/live/connections/*/profiles/*/status"
    page.route(pattern, hold_first)
    page.get_by_role("button", name="Refresh policy status", exact=True).click()
    expect(page.locator("body")).to_have_attribute("data-policy-check-held", "true")
    expect(page.locator("#policy-check-state")).to_have_text("Checking cluster policies...")
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(0)
    page.get_by_role("button", name="Disconnect", exact=True).click()
    expect(page.locator("#policy-check-state")).to_contain_text("Connect a cluster")
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(0)
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(len(baseline["entries"]))
    with page.expect_response(pending[0].request.url) as response:
        pending[0].fulfill(json=observed)
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(len(baseline["entries"]))
    expect(page.locator("#policy-list .policy-row-drift")).to_have_count(0)
    expect(page.locator("#policy-check-error")).to_have_text("")
    page.unroute(pattern, hold_first)
    page.route(
        pattern,
        lambda route: route.fulfill(json={**observed, "revision": baseline["revision"] + 1}),
    )
    page.get_by_role("button", name="Refresh policy status", exact=True).click()
    expect(page.locator("#policy-check-error")).to_contain_text("profile changed while checking")
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(0)
    expect(page.locator("#policy-list .policy-row-drift")).to_have_count(0)
    page.unroute(pattern)
    page.route(
        pattern,
        lambda route: route.fulfill(
            status=503, json={"detail": "Policy check service unavailable"}
        ),
    )
    page.get_by_role("button", name="Refresh policy status", exact=True).click()
    expect(page.locator("#policy-check-error")).to_have_text("Policy check service unavailable")
    expect(page.locator("#policy-list .policy-row-match")).to_have_count(0)
    expect(page.locator("#policy-list .policy-row-drift")).to_have_count(0)
    assert live.processes.profile_writes == 0


def test_profiles_compare_added_removed_and_changed_yaml_without_loading(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    comment = '# <script>alert("not markup")</script>'
    response = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Comparison draft",
            "source": baseline["id"],
            "revision": 1,
            "policies": [baseline["policies"][0] + "\n" + comment + "\n"]
            + baseline["policies"][2:]
            + [yaml.safe_dump(network("browser-diff"))],
        },
    )
    assert response.ok
    custom = response.json()
    page.goto(url + "/#profiles")
    expect(page.locator("#profile-compare-before")).to_have_value(baseline["id"])
    expect(page.locator("#profile-compare-after")).to_have_value(custom["id"])
    page.get_by_role("button", name="Compare profiles", exact=True).click()
    expect(page.locator("#profile-compare-summary")).to_contain_text(
        "1 added · 1 removed · 1 changed"
    )
    results = page.locator("#profile-compare-results")
    expect(results.locator("details")).to_have_count(3)
    expect(results.locator(".profile-diff-added").filter(has_text=comment)).to_be_visible()
    expect(results.locator("script")).to_have_count(0)
    expect(results).to_contain_text("sj-profile-browser-diff")
    assert (
        page.request.get(url + "/api/clusters/dev/policy-profile").json()["selected"]
        == (baseline["id"])
    )
    assert live.processes.profile_writes == 0 and not live.connections
    page.locator("#profile-compare-after").select_option(baseline["id"])
    expect(results.locator("details")).to_have_count(0)
    page.get_by_role("button", name="Compare profiles", exact=True).click()
    expect(page.locator("#profile-compare-summary")).to_contain_text("No differences.")
    page.locator("[data-view='technologies']").click()
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    title = page.locator("#page-title").bounding_box()
    badge = page.locator("#dashboard-profile-open").bounding_box()
    assert badge["x"] > title["x"] + title["width"] + 100
    page.set_viewport_size({"width": 390, "height": 844})
    expect(page.locator("#dashboard-profile-open")).to_be_visible()
    assert page.evaluate(
        "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
    )


def test_profile_comparison_discards_pending_results_and_reports_errors(
    page: Page, profile_workspace
) -> None:
    url, _ = profile_workspace
    page.goto(url + "/#profiles")
    expect(page.locator("#profile-compare")).to_be_enabled()
    pending = []
    page.route("**/api/policy-profiles/compare?*", lambda route: pending.append(route))
    page.get_by_role("button", name="Compare profiles", exact=True).click()
    expect(page.locator("#profile-compare-summary")).to_have_text("Comparing profiles...")
    expect(page.locator("#profile-compare")).to_be_disabled()
    assert pending
    page.locator("#profile-compare-before").dispatch_event("change")
    with page.expect_response("**/api/policy-profiles/compare?*"):
        pending[0].continue_()
    expect(page.locator("#profile-compare-summary")).to_have_text(
        "Choose two saved profiles to compare."
    )
    page.unroute("**/api/policy-profiles/compare?*")
    page.route(
        "**/api/policy-profiles/compare?*",
        lambda route: route.fulfill(status=503, json={"detail": "Comparison unavailable"}),
    )
    page.get_by_role("button", name="Compare profiles", exact=True).click()
    expect(page.locator("#profile-compare-error")).to_have_text("Comparison unavailable")
    expect(page.locator("#profile-compare-summary")).to_have_text("Comparison failed.")
    expect(page.locator("#profile-compare")).to_be_enabled()


def test_late_profile_drilldown_does_not_override_navigation_away_and_back(
    page: Page, profile_workspace
) -> None:
    url, _ = profile_workspace
    page.goto(url + "/#profiles")
    expect(page.locator("#baseline-policy-profiles article")).to_have_count(1)
    pending = []

    def hold(route):
        pending.append(route)
        page.locator("body").evaluate("element => element.dataset.profileRequestHeld = 'true'")

    page.route("**/api/policy-profiles", hold, times=1)
    page.locator("#baseline-policy-profiles").get_by_role(
        "button", name="View profile", exact=True
    ).click()
    expect(page.locator("body")).to_have_attribute("data-profile-request-held", "true")
    page.get_by_role("link", name="Dashboard", exact=True).click()
    expect(page.locator("#page-title")).to_have_text("Dashboard")
    page.get_by_role("link", name="Profiles", exact=True).click()
    expect(page.locator("#page-title")).to_have_text("Profiles")
    with page.expect_response("**/api/policy-profiles") as response:
        pending[0].continue_()
    response.value.finished()
    page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
    expect(page.locator("#page-title")).to_have_text("Profiles")
    expect(page.locator("#page-description")).to_have_text(
        "A profile is a bundle of specific policies across Straightjacket."
    )
    expect(page.locator("#profile-details")).to_be_hidden()


def test_custom_profile_delete_confirms_and_refreshes_selection_and_comparison(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    saved = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Disposable draft",
            "source": baseline["id"],
            "revision": 1,
            "policies": baseline["policies"],
        },
    ).json()
    page.request.put(url + "/api/clusters/dev/policy-profile", data={"profile": saved["id"]})
    page.goto(url + "/#profiles")
    expect(page.locator("#policy-profile-select")).to_have_value(saved["id"])
    expect(page.locator("#baseline-policy-profiles button.danger")).to_have_count(0)
    remove = page.get_by_role("button", name="Delete profile Disposable draft", exact=True)
    remove.click()
    dialog = page.get_by_role("dialog", name="Delete profile?", exact=True)
    expect(dialog).to_contain_text("Disposable draft")
    expect(dialog).to_contain_text("not policies on a cluster")
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    expect(dialog).to_be_hidden()
    expect(remove).to_be_visible()
    remove.click()
    dialog.get_by_role("button", name="Delete profile", exact=True).click()
    expect(dialog).to_be_hidden()
    expect(remove).to_have_count(0)
    expect(page.locator("#custom-profiles-empty")).to_be_visible()
    expect(page.locator("#policy-profile-select")).to_have_value(baseline["id"])
    for selector in ("#profile-compare-before", "#profile-compare-after"):
        expect(page.locator(selector + " option")).to_have_count(1)
        expect(page.locator(selector)).to_have_value(baseline["id"])
    page.reload()
    expect(page.locator("#custom-profiles-empty")).to_be_visible()
    assert len(page.request.get(url + "/api/policy-profiles").json()) == 1
    assert live.processes.profile_writes == 0 and not live.connections


def test_profile_delete_reports_revision_conflict_without_dismissing_confirmation(
    page: Page, profile_workspace
) -> None:
    url, _ = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    saved = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Changing draft",
            "source": baseline["id"],
            "revision": 1,
            "policies": baseline["policies"],
        },
    ).json()
    page.goto(url + "/#profiles")
    page.get_by_role("button", name="Delete profile Changing draft", exact=True).click()
    assert page.request.put(
        url + "/api/policy-profiles/" + saved["id"],
        data={
            "name": saved["name"],
            "source": saved["id"],
            "revision": saved["revision"],
            "policies": saved["policies"][:-1],
        },
    ).ok
    page.locator("#profile-delete-confirm").click()
    expect(page.locator("#profile-delete-error")).to_contain_text(
        "The profile changed. Reload before deleting."
    )
    expect(page.locator("#profile-delete-dialog")).to_be_visible()
    expect(page.locator("#profile-delete-confirm")).to_be_enabled()
    assert len(page.request.get(url + "/api/policy-profiles").json()) == 2
    page.locator("#profile-delete-cancel").click()
    expect(page.locator("#profile-delete-dialog")).to_be_hidden()


def test_custom_profiles_export_and_import_without_cluster_changes(
    page: Page, profile_workspace, tmp_path: Path
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    saved = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Exportable bundle",
            "source": baseline["id"],
            "revision": 1,
            "policies": baseline["policies"],
        },
    ).json()
    page.goto(url + "/#profiles")
    with page.expect_download() as downloading:
        page.get_by_role("button", name="Export profile Exportable bundle", exact=True).click()
    path = tmp_path / "profile-export.json"
    downloading.value.save_as(path)
    exported = json.loads(path.read_text())
    assert exported["bundle"]["id"] == saved["id"]
    page.get_by_role("button", name="Import profile", exact=True).click()
    page.locator("#profile-import-name").fill("Imported bundle")
    page.locator("#profile-import-file").set_input_files(path)
    page.locator("#profile-import-confirm").click()
    expect(page.locator("#profile-import-dialog")).to_be_hidden()
    expect(page.locator("#custom-policy-profiles")).to_contain_text("Imported bundle")
    assert len(page.request.get(url + "/api/policy-profiles").json()) == 3
    exported["bundle"]["name"] = "Tampered bundle"
    path.write_text(json.dumps(exported))
    page.get_by_role("button", name="Import profile", exact=True).click()
    page.locator("#profile-import-name").fill("Invalid bundle")
    page.locator("#profile-import-file").set_input_files(path)
    page.locator("#profile-import-confirm").click()
    expect(page.locator("#profile-import-error")).to_contain_text("checksum mismatch")
    expect(page.locator("#profile-import-dialog")).to_be_visible()
    expect(page.locator("#profile-import-confirm")).to_be_enabled()
    assert len(page.request.get(url + "/api/policy-profiles").json()) == 3
    assert live.processes.profile_writes == 0 and live.processes.profile_record is None


def test_active_profile_version_is_distinct_from_the_selected_editing_profile(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    baseline = page.request.get(url + "/api/policy-profiles").json()[0]
    record = ProfileLoader.marker(baseline, None)
    record["metadata"].update(uid="profile-record", resourceVersion="1")
    live.processes.profile_record = record
    custom = page.request.post(
        url + "/api/policy-profiles",
        data={
            "name": "Editing only",
            "source": baseline["id"],
            "revision": 1,
            "policies": baseline["policies"],
        },
    ).json()
    page.request.put(url + "/api/clusters/dev/policy-profile", data={"profile": custom["id"]})
    page.goto(url)
    expect(page.locator("#dashboard-profile-version")).to_have_text("latest (0.0.1)")
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "false")
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#dashboard-profile-label")).to_have_text("Active profile:")
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "true")
    expect(page.locator("#dashboard-profile-version")).to_have_text("latest (0.0.1)")
    page.locator("#dashboard-profile-open").click()
    expect(page.locator("#profiles-profile-name")).to_have_text("development")
    expect(page.locator("#profiles-profile-version")).to_have_text("latest (0.0.1)")
    expect(page.locator("#dashboard-profile-state")).to_have_text("Active")
    baseline_card = page.locator("#baseline-policy-profiles article")
    custom_card = page.locator("#custom-policy-profiles article")
    expect(baseline_card).to_have_class("card profile-active")
    expect(baseline_card.locator(".badge.profile-active")).to_have_text("Active · 0.0.1")
    expect(baseline_card).not_to_contain_text("Editing")
    expect(custom_card).not_to_have_class("card profile-active")
    expect(custom_card.get_by_text("Editing", exact=True)).to_be_visible()
    expect(custom_card.locator(".badge.profile-active")).to_have_count(0)
    choose_cluster(page, "other-local-context")
    expect(page.locator("#profiles-profile-label")).to_have_text("Default profile:")
    expect(page.locator("#profiles-view .profile-active")).to_have_count(0)
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "false")
    assert live.processes.profile_writes == 0


@pytest.mark.parametrize("recorded", [False, True])
def test_dashboard_default_does_not_hide_failed_cluster_verification(
    page: Page, profile_workspace, recorded: bool
) -> None:
    url, live = profile_workspace
    if recorded:
        baseline = page.request.get(url + "/api/policy-profiles").json()[0]
        record = ProfileLoader.marker(baseline, None)
        record["metadata"].update(uid="profile-record", resourceVersion="1")
        live.processes.profile_record = record
    live.processes.profile_read_failure = "ciliumclusterwidenetworkpolicies"
    page.goto(url)
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#dashboard-profile-state")).to_have_text(
        "Configuration unknown" if recorded else "Unknown"
    )
    expect(page.locator("#dashboard-profile-name")).to_have_text("development")
    expect(page.locator("#dashboard-profile-version")).to_have_text("latest (0.0.1)")
    expect(page.locator("#dashboard-profile-open")).to_have_attribute("data-active", "false")
    if not recorded:
        expect(page.locator("#dashboard-profile-origin")).to_be_visible()
    page.locator("#dashboard-profile-open").click()
    page.get_by_text("Cluster profile status", exact=False).click()
    expect(page.locator("#dashboard-profile-detail")).to_contain_text(
        "Recorded deployment: development 0.0.1"
        if recorded
        else "Using development as the app default."
    )
    expect(page.locator("#profiles-view .profile-active")).to_have_count(0)
    expect(page.locator("#dashboard-profile-error")).not_to_have_text("")
    assert live.processes.profile_writes == 0


def test_dashboard_inline_single_pod_logs_pool_drilldown_and_runtime_controls(
    page: Page, profile_workspace
) -> None:
    url, live = profile_workspace
    extra = pod_value("second-pod", "web")
    live.processes.created_pods[("workloads", "second-pod")] = extra
    page.goto(url)
    expect(page.locator("#page-title")).to_have_text("Dashboard")
    expect(page.locator("#selected-cluster-status")).to_contain_text("Azure Running")
    for label in ("Pods & logs", "Network policies", "Deploy toolbox"):
        assert page.get_by_role("link", name=label, exact=True).count() == 0
    assert page.get_by_text("Observed cluster status", exact=True).count() == 0
    assert page.get_by_text("Recipe context", exact=False).count() == 0
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("header #live-disconnect")).to_be_visible()
    assert page.locator("main #cluster-access").count() == 0
    expect(page.locator("#selected-cluster-status")).to_have_text("Connected now")
    page.locator("[data-capability-id='workload-logs']").click()
    expect(page.locator("#capability-insight #live-viewer")).to_be_visible()
    expect(page.locator("#live-source")).to_have_value("logs")
    expect(page.locator("#live-namespace option")).to_have_text(["workloads"])
    expect(page.locator("#live-container option")).to_have_text(["app"])
    assert "All Pods" not in page.locator("#live-pod").inner_text()
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-records")).to_contain_text("synthetic container")
    page.locator("#live-pod").select_option("second-pod")
    expect(page.locator("#live-source-state")).to_have_text("stopped")
    expect(page.locator("#live-container")).to_have_value("web")
    expect(page.locator("#live-command")).to_contain_text("second-pod")
    assert not live.processes.following
    page.get_by_role("button", name="Start stream", exact=True).click()
    expect(page.locator("#live-source-state")).to_have_text("streaming")
    page.get_by_role("link", name="Back to Dashboard").click()
    expect(page.locator("#dashboard-content")).to_be_visible()
    assert not live.processes.following
    page.get_by_role("link", name="Workload pool").click()
    expect(page.locator("#pool-nodes")).to_contain_text("workload-one")
    expect(page.locator("#pool-nodes")).not_to_contain_text("system-one")
    page.get_by_role("link", name="Back to Dashboard").click()
    for control, title in (
        ("gvisor-pause", "Pause / resume"),
        ("gvisor-snapshot", "Snapshot"),
    ):
        page.locator(f"[data-capability-id='{control}']").click()
        expect(page.locator("#capability-content #resource-browser")).to_be_visible()
        expect(page.locator("#resource-title")).to_have_text("Workload pods")
        expect(page.locator("#resource-rows tr")).to_have_count(2)
        expect(page.locator("#page-title")).to_have_text(title)
        expect(page.locator("#capability-insight")).to_be_hidden()
        page.locator("#capability-back").click()
    page.get_by_role("button", name="Disconnect", exact=True).click()
