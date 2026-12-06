from datetime import UTC, datetime

import pytest
from playwright.sync_api import Page, expect
from test_browser import choose_cluster
from test_browser import page as page
from test_browser import workspace as workspace

pytestmark = pytest.mark.browser


def test_protected_holders_are_visible_and_lifecycle_bypass_controls_are_disabled(
    page: Page,
    workspace: str,
) -> None:
    page.route(
        "**/sandbox/availability",
        lambda route: route.fulfill(
            json={
                "available": True,
                "message": "",
                "coordination_protocol": 1,
            }
        ),
    )
    observation = {
        "namespace": "workloads",
        "pod_uid": "demo-pod-uid",
        "node": "workload-one",
        "state": "paused",
        "observed_at": datetime.now(UTC).isoformat(),
        "coordination_protocol": 1,
        "ownership_unknown": False,
        "resume_allowed": False,
        "snapshot_allowed": False,
        "message": "Protected holds must be released by their authenticated owners.",
        "holds": [
            {
                "id": "hold-one",
                "kind": "coordinated",
                "state": "active",
                "requestedBy": "engine-coordinator",
                "incidentID": "incident-one",
            }
        ],
    }
    page.route("**/sandbox/states*", lambda route: route.fulfill(json=[observation]))
    submitted = []
    page.on(
        "request",
        lambda request: (
            submitted.append(request.url) if request.url.endswith("/sandbox/plan") else None
        ),
    )
    page.goto(workspace)
    choose_cluster(page, "straightjacket-dev")
    page.get_by_role("button", name="Connect selected cluster", exact=True).click()
    expect(page.locator("#live-connection-state")).to_contain_text("Connected")
    page.goto(workspace + "/#capability/gvisor-pause")
    row = page.locator("#resource-rows tr[data-pod-uid='demo-pod-uid']")
    expect(row).to_contain_text("engine-coordinator")
    expect(row).to_contain_text("incident-one")
    expect(row.get_by_role("button", name="Resume", exact=True)).to_be_disabled()
    expect(row.get_by_role("button", name="Pause", exact=True)).to_be_enabled()
    expect(row.get_by_role("button", name="Resume", exact=True)).to_have_attribute(
        "title",
        observation["message"],
    )
    assert not submitted
    page.goto(workspace + "/#capability/gvisor-snapshot")
    expect(row.get_by_role("button", name="Snapshot", exact=True)).to_be_disabled()
    observation.update(
        {"holds": [], "resume_allowed": True, "snapshot_allowed": True, "message": ""}
    )
    expect(row.get_by_role("button", name="Snapshot", exact=True)).to_be_enabled(timeout=10_000)
    assert not submitted
