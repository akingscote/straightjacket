import copy
from types import SimpleNamespace

import pytest
import yaml
from conftest import REPOSITORY
from fastapi import HTTPException
from live_fakes import pod_value
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.policies import stamp
from test_live import completed, connect, new_tab
from test_live import live_client as live_client

from straightjacket_companion.namespace_scope import reservation_documents
from straightjacket_companion.profile_loader import APIS, DNS_KEY, ProfileLoader, declaration
from straightjacket_companion.profiles import PolicyProfiles, policy_key
from straightjacket_companion.revisions import RevisionFiles
from straightjacket_companion.store import Store


def enable_profiles(client, live):
    baseline = client.get("/api/policy-profiles").json()[0]
    live.processes.profile_policies = {
        f"/apis/{version}/{resource}": [] for version, resource in APIS.values()
    }
    for text in baseline["policies"]:
        document = yaml.safe_load(text)
        if policy_key(document) == DNS_KEY:
            document = ProfileLoader.with_dns(document, baseline["dns_rules"])
        binding = next(item for item in baseline["bindings"] if item["key"] == policy_key(document))
        document = stamp(document, binding)
        metadata = document["metadata"]
        if not next(
            item["platform"] for item in baseline["entries"] if item["key"] == policy_key(document)
        ):
            metadata["labels"] = {
                **metadata.get("labels", {}),
                "straightjacket.dev/managed-by": "profile-bundles",
                "straightjacket.dev/policy-profile": baseline["id"],
            }
        metadata.update(uid=metadata["name"] + "-uid", resourceVersion="10")
        version, resource = APIS[document["kind"]]
        live.processes.profile_policies[f"/apis/{version}/{resource}"].append(document)
    for document in reservation_documents(REPOSITORY, enabled=False):
        document["metadata"].update(uid=document["metadata"]["name"] + "-uid", resourceVersion="10")
        version, resource = APIS[document["kind"]]
        live.processes.profile_policies[f"/apis/{version}/{resource}"].append(document)
    return baseline


def network(name="example"):
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "sj-profile-" + name, "namespace": "workloads"},
        "spec": {
            "endpointSelector": {"matchLabels": {"app": name}},
            "ingress": [{}],
            "egress": [{"toEndpoints": [{"matchLabels": {"app": "backend"}}]}],
        },
    }


def test_published_history_rejects_modified_and_unpublished_versions(tmp_path):
    files = RevisionFiles(tmp_path / "versions")
    first = files.publish("sample", {"name": "Sample"}, expected=0)
    directory = files.directory("sample")
    orphan = directory / "v2.json"
    orphan.write_text('{"id":"sample","version":2,"name":"Unpublished"}')
    latest = files.publish("sample", {"name": "Sample"}, expected=1)
    assert latest["version"] == 3 and files.get("sample", 1)["digest"] == first["digest"]
    with pytest.raises(HTTPException) as rejected:
        files.get("sample", 2)
    assert rejected.value.status_code == 404
    (directory / "v1.json").write_text('{"id":"sample","version":1,"name":"Edited"}')
    with pytest.raises(ValueError, match="digest mismatch"):
        files.get("sample", 1)


def test_tetragon_server_defaults_match_without_hiding_capture_or_action_changes():
    original = yaml.safe_load(
        (REPOSITORY / "assets/policies/tetragon/development-observation.yaml").read_text()
    )
    defaulted = copy.deepcopy(original)
    for probe in defaulted["spec"]["kprobes"]:
        probe["return"] = False
        for argument in probe["args"]:
            argument.update(maxData=False, resolve="", returnCopy=False)
    assert declaration(original) == declaration(defaulted)
    for field, value in (("maxData", True), ("returnCopy", True), ("resolve", "unreviewed")):
        changed = copy.deepcopy(defaulted)
        changed["spec"]["kprobes"][0]["args"][0][field] = value
        assert declaration(changed) != declaration(original)
    changed = copy.deepcopy(defaulted)
    changed["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Sigkill"}]
    assert declaration(changed) != declaration(original)


def custom(client, baseline, *documents):
    response = client.post(
        "/api/policy-profiles",
        json={
            "name": "Application bundle",
            "source": baseline["id"],
            "revision": 1,
            "policies": baseline["policies"] + [yaml.safe_dump(item) for item in documents],
        },
    )
    assert response.status_code == 201, response.text
    result = response.json()
    assert client.put("/api/clusters/dev/policy-profile", json={"profile": result["id"]}).is_success
    return result


def plan(client, connection, profile):
    response = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": profile["id"], "revision": profile["revision"]},
    )
    assert response.status_code == 200, response.text
    return response.json()


def load(client, connection, review):
    return completed(
        client,
        client.post(
            "/api/live/connections/" + connection["id"] + "/profiles/apply",
            json={"plan": review["id"], "confirmed": True},
        ),
    )


def test_profile_load_preserves_pulumi_installed_egress_scope_without_changing_snapshots(
    live_client,
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    original = copy.deepcopy(baseline["policies"])
    policies = live.processes.profile_policies[
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
    ]
    policies[:] = [isolate_scoped_egress(policy) for policy in policies]
    connection = connect(client)
    review = plan(client, connection, baseline)
    assert review["ready"], review["blockers"]
    assert all(
        action["action"] in ("verify", "unchanged")
        for action in review["actions"]
        if not action["key"].startswith("ConfigMap/")
    )
    result = load(client, connection, review)
    assert result["state"] == "succeeded", result
    saved = next(
        profile
        for profile in client.get("/api/policy-profiles").json()
        if profile["id"] == baseline["id"]
    )
    assert saved["policies"] == original
    assert all(isolate_scoped_egress(policy) == policy for policy in policies)


def test_baseline_clone_revision_and_workspace_selection_are_independent(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    saved = custom(client, baseline, network())
    assert not saved["baseline"] and baseline["baseline"]
    assert len(client.get("/api/policies").json()) == 13
    value = {
        "name": saved["name"],
        "source": saved["id"],
        "revision": 1,
        "policies": saved["policies"],
    }
    updated = client.put("/api/policy-profiles/" + saved["id"], json=value)
    assert updated.status_code == 200 and updated.json()["revision"] == 2
    assert client.put("/api/policy-profiles/" + saved["id"], json=value).status_code == 409
    assert (
        client.put(
            "/api/policy-profiles/" + baseline["id"],
            json={
                **value,
                "source": baseline["id"],
            },
        ).status_code
        == 409
    )
    workspace = client.post("/api/clusters", json={"name": "Another cluster"}).json()
    assert (
        client.get("/api/clusters/" + workspace["id"] + "/policy-profile").json()["selected"]
        == baseline["id"]
    )
    assert client.get("/api/clusters/dev/policy-profile").json()["selected"] == saved["id"]
    assert (
        client.post(
            "/api/policy-profiles",
            json={
                **value,
                "source": baseline["id"],
                "policies": [saved["policies"][-1]] * 2,
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/policy-profiles",
            json={
                **value,
                "source": baseline["id"],
            },
        ).status_code
        == 409
    )


def test_comparison_reports_yaml_changes_by_identity_without_selecting_or_loading(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    original = network("shared")
    before = custom(client, baseline, original, network("removed"))
    changed = copy.deepcopy(original)
    changed["spec"]["ingress"] = [{"fromEndpoints": [{"matchLabels": {"app": "different-client"}}]}]
    response = client.post(
        "/api/policy-profiles",
        json={
            "name": "Revised application",
            "source": before["id"],
            "revision": 1,
            "policies": list(reversed(baseline["policies"]))
            + [yaml.safe_dump(changed), yaml.safe_dump(network("added"))],
        },
    )
    assert response.status_code == 201
    after = response.json()
    result = client.get(
        "/api/policy-profiles/compare", params={"before": before["id"], "after": after["id"]}
    )
    assert result.status_code == 200
    compared = result.json()
    assert compared["summary"] == {
        "added": 1,
        "removed": 1,
        "changed": 1,
        "unchanged": len(baseline["policies"]),
    }
    changes = {entry["name"]: entry for entry in compared["changes"]}
    assert changes["sj-profile-added"]["change"] == "added"
    assert changes["sj-profile-removed"]["change"] == "removed"
    assert changes["sj-profile-shared"]["change"] == "changed"
    assert "-  - {}" in changes["sj-profile-shared"]["diff"]
    assert "+        app: different-client" in changes["sj-profile-shared"]["diff"]
    assert compared["before"]["revision"] == before["revision"]
    assert compared["after"]["id"] == after["id"]
    assert client.get("/api/clusters/dev/policy-profile").json()["selected"] == before["id"]
    assert live.processes.profile_writes == 0


def test_comparison_handles_equal_profiles_and_rejects_missing_references(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    reordered = client.post(
        "/api/policy-profiles",
        json={
            "name": "Same policies",
            "source": baseline["id"],
            "revision": 1,
            "policies": [text.rstrip() for text in reversed(baseline["policies"])],
        },
    ).json()
    for after in (baseline["id"], reordered["id"]):
        response = client.get(
            "/api/policy-profiles/compare", params={"before": baseline["id"], "after": after}
        )
        assert response.status_code == 200
        assert response.json()["changes"] == []
        assert response.json()["summary"] == {
            "added": 0,
            "removed": 0,
            "changed": 0,
            "unchanged": len(baseline["policies"]),
        }
    for before, after in (("missing", baseline["id"]), (baseline["id"], "missing")):
        assert (
            client.get(
                "/api/policy-profiles/compare", params={"before": before, "after": after}
            ).status_code
            == 404
        )


def test_delete_custom_profile_preserves_copies_and_resets_all_draft_selections(
    live_client, tmp_path
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    saved = custom(client, baseline, network())
    workspace = client.post("/api/clusters", json={"name": "Second workspace"}).json()
    path = "/api/clusters/" + workspace["id"] + "/policy-profile"
    assert client.put(path, json={"profile": saved["id"]}).is_success
    copied = client.post(
        "/api/policy-profiles",
        json={
            "name": "Independent copy",
            "source": saved["id"],
            "revision": saved["revision"],
            "policies": saved["policies"],
        },
    ).json()
    assert client.delete("/api/policy-profiles/missing?revision=1").status_code == 404
    assert client.delete(f"/api/policy-profiles/{baseline['id']}?revision=1").status_code == 409
    target = "/api/policy-profiles/" + saved["id"]
    assert client.delete(target).status_code == 422
    assert client.delete(target + "?revision=2").status_code == 409
    assert client.get(path).json()["selected"] == saved["id"]
    assert client.delete(target + "?revision=1").status_code == 204
    assert client.delete(target + "?revision=1").status_code == 404
    assert client.get(path).json()["selected"] == baseline["id"]
    assert client.get("/api/clusters/dev/policy-profile").json()["selected"] == baseline["id"]
    assert len(client.get("/api/policies").json()) == 13
    profiles = PolicyProfiles(Store(tmp_path / "live.db", REPOSITORY))
    assert {profile["id"] for profile in profiles.list()} == {baseline["id"], copied["id"]}
    assert profiles.get(copied["id"])["policies"] == saved["policies"]
    with profiles.store.connect() as db:
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    assert (
        client.post(
            "/api/policy-profiles",
            json={
                "name": saved["name"],
                "source": copied["id"],
                "revision": 1,
                "policies": copied["policies"],
            },
        ).status_code
        == 201
    )
    assert live.processes.profile_writes == 0


def test_delete_loaded_profile_retains_history_and_invalidates_pending_review(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    saved = custom(client, baseline, network())
    connection = connect(client)
    assert load(client, connection, plan(client, connection, saved))["state"] == "succeeded"
    pending = plan(client, connection, saved)
    writes = live.processes.profile_writes
    assert client.delete(f"/api/policy-profiles/{saved['id']}?revision=1").status_code == 204
    assert live.processes.profile_writes == writes
    observed = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert observed["active"]["id"] == saved["id"]
    assert observed["active"]["deleted"] and observed["last_loaded"]["deleted"]
    assert observed["last_loaded"]["name"] == saved["name"]
    binding = client.get("/api/clusters/dev/policy-profile").json()
    assert binding["selected"] == baseline["id"]
    assert binding["last_loaded"]["id"] == saved["id"]
    result = load(client, connection, pending)
    assert result["state"] == "error" and "no longer available" in result["message"]
    assert live.processes.profile_writes == writes
    assert load(client, connection, plan(client, connection, baseline))["state"] == "succeeded"
    assert not live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]


def test_applied_identity_migration_and_load_finishing_after_deletion(live_client, tmp_path):
    client, live = live_client
    baseline = enable_profiles(client, live)
    saved = custom(client, baseline, network())
    store = Store(tmp_path / "live.db", REPOSITORY)
    profiles = PolicyProfiles(store)
    profiles.loaded("dev", saved, "cluster-uid")
    with store.connect() as db:
        db.execute("ALTER TABLE workspace_policy_profiles DROP COLUMN applied_profile")
    profiles = PolicyProfiles(store)
    assert profiles.applied("dev")["name"] == saved["name"]
    profiles.delete(saved["id"], saved["revision"])
    profiles.loaded("dev", saved, "cluster-uid")
    restarted = PolicyProfiles(store)
    applied = restarted.applied("dev")
    assert applied["deleted"] and applied["policies"] == saved["policies"]
    assert applied["id"] == saved["id"] and applied["revision"] == saved["revision"]
    assert restarted.selection("dev")["selected"] == baseline["id"]
    assert [profile["id"] for profile in restarted.list()] == [baseline["id"]]


def test_active_profile_uses_loaded_snapshot_not_selected_or_edited_draft(live_client, tmp_path):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/profiles/active"
    profile = custom(client, baseline, network())
    observed = client.get(path).json()
    assert observed["active"]["name"] == "development"
    assert observed["source"] == "observed" and live.processes.profile_writes == 0
    assert load(client, connection, plan(client, connection, profile))["state"] == "succeeded"
    updated = client.put(
        "/api/policy-profiles/" + profile["id"],
        json={
            "name": profile["name"],
            "source": profile["id"],
            "revision": 1,
            "policies": baseline["policies"],
        },
    )
    assert updated.is_success and updated.json()["revision"] == 2
    observed = client.get(path).json()
    assert observed["active"]["id"] == profile["id"]
    assert observed["active"]["revision"] == 1 and observed["source"] == "loaded"
    live.processes.profile_read_failure = "ciliumclusterwidenetworkpolicies"
    failed = client.get(path).json()
    assert failed["active"] is None and failed["state"] == "unknown" and failed["errors"]
    live.processes.profile_read_failure = ""
    policies = live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]
    policies[0]["spec"]["ingress"] = [{"fromEndpoints": [{"matchLabels": {"app": "different"}}]}]
    drifted = client.get(path).json()
    assert drifted["active"] is None and drifted["state"] == "different"
    assert drifted["last_loaded"]["revision"] == 1
    with Store(tmp_path / "live.db", REPOSITORY).connect() as db:
        db.execute(
            "UPDATE workspace_policy_profiles SET cluster_uid=? WHERE cluster_id=?",
            ("another-cluster", "dev"),
        )
    assert client.get(path).json()["last_loaded"] is None


def test_development_baseline_migration_preserves_custom_and_applied_snapshots(
    live_client, tmp_path
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    saved = custom(client, baseline, network())
    store = Store(tmp_path / "live.db", REPOSITORY)
    with store.connect() as db:
        db.execute(
            "UPDATE policy_profiles SET name='Old baseline name' WHERE id=?", (baseline["id"],)
        )
        db.execute(
            """INSERT INTO policy_profiles
            (id, name, baseline, source, revision, policies, updated_at)
            SELECT 'baseline-archived', 'Archived baseline', 1, NULL, 1, policies, updated_at
            FROM policy_profiles WHERE id=?""",
            (baseline["id"],),
        )
    profiles = PolicyProfiles(store)
    profiles.loaded("dev", profiles.get("baseline-archived"), "cluster-uid")
    profiles = PolicyProfiles(store)
    values = profiles.list()
    assert [(value["id"], value["name"]) for value in values if value["baseline"]] == [
        (baseline["id"], "development")
    ]
    assert profiles.get(saved["id"])["policies"] == saved["policies"]
    assert profiles.selection("dev")["selected"] == baseline["id"]
    assert profiles.selection("dev")["applied"] == "baseline-archived"
    assert profiles.applied("dev")["policies"] == baseline["policies"]


def test_reviewed_loading_replaces_and_removes_only_owned_policies(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    profile = custom(client, baseline, network())
    review = plan(client, connection, profile)
    assert review["ready"] and live.processes.profile_writes == 0
    assert {item["key"] for item in review["actions"] if item["action"] == "create"} == {
        "CiliumNetworkPolicy/workloads/sj-profile-example",
        "ConfigMap/straightjacket-system/straightjacket-profile",
    }
    assert (
        client.post(
            "/api/live/connections/" + connection["id"] + "/profiles/apply",
            json={"plan": review["id"], "confirmed": False},
        ).status_code
        == 422
    )
    result = load(client, connection, review)
    assert result["state"] == "succeeded", result
    assert len(result["result"]["written"]) == 1
    assert result["result"]["enforcement_verified"] is False
    path = "/apis/cilium.io/v2/ciliumnetworkpolicies"
    actual = live.processes.profile_policies[path][0]
    actual["metadata"]["annotations"] = {"operator-note": "preserve"}
    changed = network()
    changed["spec"]["ingress"] = [{"fromEndpoints": [{"matchLabels": {"app": "client"}}]}]
    updated = client.put(
        "/api/policy-profiles/" + profile["id"],
        json={
            "name": profile["name"],
            "source": profile["id"],
            "revision": 1,
            "policies": baseline["policies"] + [yaml.safe_dump(changed)],
        },
    ).json()
    review = plan(client, connection, updated)
    assert "operator-note: preserve" in review["yaml"]
    assert load(client, connection, review)["state"] == "succeeded"
    unrelated = network("operator-owned")
    unrelated["metadata"].update(uid="operator", resourceVersion="1")
    live.processes.profile_policies[path].append(unrelated)
    review = plan(client, connection, baseline)
    assert [item["action"] for item in review["actions"]].count("delete") == 1
    result = load(client, connection, review)
    assert result["state"] == "succeeded", result
    assert live.processes.profile_policies[path] == [unrelated]
    selection = client.get("/api/clusters/dev/policy-profile").json()
    assert (
        selection["applied"] == baseline["id"]
        and selection["cluster_uid"] == connection["cluster_uid"]
    )


@pytest.mark.parametrize("change", ["profile", "policy", "pod", "expiry", "record"])
def test_stale_reviews_never_write(live_client, monkeypatch, change):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    profile = custom(client, baseline, network())
    review = plan(client, connection, profile)
    if change == "profile":
        assert client.put(
            "/api/policy-profiles/" + profile["id"],
            json={
                "name": profile["name"],
                "source": profile["id"],
                "revision": 1,
                "policies": profile["policies"],
            },
        ).is_success
    elif change == "policy":
        live.processes.profile_policies["/apis/node.k8s.io/v1/runtimeclasses"][0]["metadata"][
            "resourceVersion"
        ] = "999"
    elif change == "pod":
        live.processes.empty_workloads = True
    elif change == "record":
        record = ProfileLoader.marker(baseline, None)
        record["metadata"].update(uid="record-uid", resourceVersion="1")
        live.processes.profile_record = record
    else:
        import straightjacket_companion.profile_loader as loader

        now = loader.time.monotonic()
        monkeypatch.setattr(loader, "time", SimpleNamespace(monotonic=lambda: now + 121))
    result = load(client, connection, review)
    assert result["state"] == "error" and live.processes.profile_writes == 0
    assert client.get("/api/clusters/dev/policy-profile").json()["applied"] is None


def test_failed_load_preserves_and_reports_partial_writes(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    profile = custom(client, baseline, network("one"), network("two"))
    review = plan(client, connection, profile)
    live.processes.profile_fail_after = 1
    result = load(client, connection, review)
    assert result["state"] == "error" and len(result["result"]["written"]) == 1
    assert "No rollback was attempted" in result["message"]
    assert len(live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]) == 1
    assert client.get("/api/clusters/dev/policy-profile").json()["applied"] is None


def test_published_development_versions_report_outdated_without_cluster_writes(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    assert load(client, connection, plan(client, connection, baseline))["state"] == "succeeded"
    original = copy.deepcopy(live.processes.profile_record)
    response = client.put(
        "/api/policy-profiles/development",
        json={
            "name": "development",
            "source": "development",
            "revision": 1,
            "policies": baseline["policies"],
            "dns": baseline["dns"],
        },
    )
    assert response.is_success and response.json()["version"] == 2
    observed = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert observed["deployment"]["state"] == "outdated"
    assert observed["deployment"]["deployed"]["version"] == 1
    assert observed["deployment"]["latest"]["version"] == 2
    assert observed["active"]["revision"] == 1 and observed["state"] == "matched"
    assert live.processes.profile_record == original and live.processes.profile_writes == 0


def test_dns_bundle_apply_changes_only_dns_and_records_after_native_success(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    assert load(client, connection, plan(client, connection, baseline))["state"] == "succeeded"
    saved = custom(client, baseline)
    response = client.put(
        "/api/policy-profiles/" + saved["id"],
        json={
            "name": saved["name"],
            "source": saved["id"],
            "revision": 1,
            "policies": saved["policies"],
            "dns": {**saved["dns"], "enabled": False},
        },
    )
    assert response.is_success
    saved = response.json()
    path = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
    actual = next(
        item
        for item in live.processes.profile_policies[path]
        if item["metadata"]["name"] == DNS_KEY.rsplit("/", 1)[-1]
    )
    before = copy.deepcopy(actual)
    review = plan(client, connection, saved)
    assert review["ready"]
    live.processes.profile_record_failure = True
    failed = load(client, connection, review)
    assert failed["state"] == "error"
    assert failed["result"]["written"] == [DNS_KEY] and not failed["result"]["recorded"]
    assert "profile version recording failed" in failed["message"]
    assert live.processes.profile_record["data"]["id"] == baseline["id"]
    updated = next(
        item
        for item in live.processes.profile_policies[path]
        if item["metadata"]["name"] == before["metadata"]["name"]
    )
    assert updated["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
    normalized = ProfileLoader.with_dns(
        updated, before["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"]
    )
    assert normalized["spec"] == before["spec"]
    live.processes.profile_record_failure = False
    result = load(client, connection, plan(client, connection, saved))
    assert result["state"] == "succeeded" and result["result"]["recorded"]
    assert live.processes.profile_record["data"]["digest"] == saved["digest"]
    assert live.processes.profile_record["data"]["version"] == "2"
    observed = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert observed["state"] == "matched" and observed["deployment"]["state"] == "current"


def test_pulumi_bundle_owned_native_resources_can_be_reconciled_without_adoption(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    old = network("previous")
    old["metadata"].update(
        uid="pulumi-policy-uid",
        resourceVersion="10",
        labels={
            "straightjacket.dev/managed-by": "profile-bundles",
            "straightjacket.dev/policy-profile": "development",
        },
    )
    live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"].append(old)
    connection = connect(client)
    review = plan(client, connection, baseline)
    assert review["ready"]
    assert {
        "key": "CiliumNetworkPolicy/workloads/sj-profile-previous",
        "action": "delete",
    } in review["actions"]
    assert load(client, connection, review)["state"] == "succeeded"
    assert not live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"]


def test_unmanaged_conflicts_platform_drift_and_unknown_inventory_block_loading(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    profile = custom(client, baseline, network())
    old = network()
    old["metadata"].update(uid="existing", resourceVersion="10")
    live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"].append(old)
    review = plan(client, connection, profile)
    assert not review["ready"] and "not profile-owned" in " ".join(review["blockers"])
    policies = live.processes.profile_policies[
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
    ]
    policies[0]["spec"]["egress"].append({"toEntities": ["world"]})
    review = plan(client, connection, baseline)
    assert not review["ready"] and "platform drift" in " ".join(review["blockers"])
    status_path = (
        "/api/live/connections/" + connection["id"] + "/profiles/" + baseline["id"] + "/status"
    )
    status = client.get(status_path).json()
    assert status["policies"][0]["state"] == "different"
    live.processes.profile_read_failure = "ciliumclusterwidenetworkpolicies"
    status = client.get(status_path).json()
    assert status["policies"][0]["state"] == "unknown" and status["errors"]
    unavailable = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": baseline["id"], "revision": baseline["revision"]},
    )
    assert unavailable.status_code == 409 and "namespace scope" in unavailable.text
    assert live.processes.profile_writes == 0


@pytest.mark.parametrize(
    "change",
    [
        "external",
        "system-peer",
        "extra-specs",
        "dns-bypass",
        "unrestricted",
    ],
)
def test_network_scope_and_inspection_cannot_be_bypassed(live_client, change):
    client, live = live_client
    baseline = enable_profiles(client, live)
    document = network()
    if change == "external":
        document["spec"]["egress"] = [{"toFQDNs": [{"matchName": "api.example.com"}]}]
    elif change == "system-peer":
        document["spec"]["egress"] = [
            {
                "toEndpoints": [
                    {
                        "matchLabels": {
                            "app": "api",
                            "k8s:io.kubernetes.pod.namespace": "kube-system",
                        }
                    }
                ]
            }
        ]
    elif change == "extra-specs":
        document["specs"] = [{"endpointSelector": {}, "egress": [{"toEntities": ["world"]}]}]
    elif change == "unrestricted":
        document["spec"]["egress"] = [{}]
    else:
        document["spec"]["egress"] = [
            {
                "toEndpoints": [
                    {
                        "matchLabels": {
                            "k8s:io.kubernetes.pod.namespace": "kube-system",
                            "k8s:k8s-app": "kube-dns",
                        }
                    }
                ],
                "toFQDNs": [{"matchName": "api.example.com"}],
                "toPorts": [],
            }
        ]
    profile = custom(client, baseline, document)
    connection = connect(client)
    result = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": profile["id"], "revision": 1},
    )
    assert result.status_code == 422 and live.processes.profile_writes == 0


def test_kyverno_and_tetragon_supported_profiles_are_loaded_without_host_actions(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    kyverno = {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": "sj-profile-label"},
        "spec": {
            "failurePolicy": "Fail",
            "validationActions": ["Deny"],
            "matchConstraints": {
                "namespaceSelector": {
                    "matchExpressions": [
                        {
                            "key": "kubernetes.io/metadata.name",
                            "operator": "In",
                            "values": ["workloads"],
                        }
                    ]
                },
                "resourceRules": [
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["pods"],
                        "scope": "Namespaced",
                    }
                ],
            },
            "validations": [
                {
                    "expression": "has(object.metadata.labels)",
                    "message": "Application labels are required.",
                }
            ],
        },
    }
    tetragon = {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicyNamespaced",
        "metadata": {"name": "sj-profile-files", "namespace": "workloads"},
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
    profile = custom(client, baseline, kyverno, tetragon)
    connection = connect(client)
    review = plan(client, connection, profile)
    assert review["ready"]
    assert load(client, connection, review)["state"] == "succeeded"
    changed = copy.deepcopy(tetragon)
    changed["spec"]["kprobes"][0]["selectors"] = [{"matchActions": [{"action": "Sigkill"}]}]
    profile = client.put(
        "/api/policy-profiles/" + profile["id"],
        json={
            "name": profile["name"],
            "source": profile["id"],
            "revision": 1,
            "policies": baseline["policies"] + [yaml.safe_dump(changed)],
        },
    ).json()
    result = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": profile["id"], "revision": 2},
    )
    assert result.status_code == 422


def test_baseline_changes_and_rejected_dry_runs_are_not_applied(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    changed = custom(client, baseline)
    changed = client.put(
        "/api/policy-profiles/" + changed["id"],
        json={
            "name": changed["name"],
            "source": changed["id"],
            "revision": 1,
            "policies": baseline["policies"][1:],
        },
    ).json()
    review = plan(client, connection, changed)
    assert not review["ready"] and "cannot be removed" in " ".join(review["blockers"])
    assert load(client, connection, review)["state"] == "error"
    changed = client.put(
        "/api/policy-profiles/" + changed["id"],
        json={
            "name": changed["name"],
            "source": changed["id"],
            "revision": 2,
            "policies": baseline["policies"] + [yaml.safe_dump(network())],
        },
    ).json()
    live.processes.profile_dry_run_failure = True
    response = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": changed["id"], "revision": 3},
    )
    assert response.status_code == 409 and "dry-run denied" in response.text
    assert live.processes.profile_writes == 0


def test_other_tabs_cannot_consume_a_review(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    review = plan(client, connection, baseline)
    new_tab(client)
    other = connect(client)
    assert load(client, other, review)["state"] == "error"
    client.headers["X-Companion-Tab"] = "local"
    assert load(client, connection, review)["state"] == "succeeded"


def test_cel_whitespace_normalization_preserves_tokens_and_string_literals():
    def expression(value):
        return declaration({"spec": {"expression": value}})

    assert expression('object.x in ["a b"]') == expression('object.x\nin [ "a b" ]')
    assert expression("a in x") != expression("ainx")
    assert expression('object.x == "a b"') != expression('object.x == "ab"')


def test_observed_api_defaults_match_but_policy_expansions_do_not():
    policy = {
        "kind": "ValidatingAdmissionPolicy",
        "spec": {"matchConstraints": {"resourceRules": [{"resources": ["pods"]}]}},
    }
    observed = copy.deepcopy(policy)
    observed["spec"]["matchConstraints"].update(
        matchPolicy="Equivalent", namespaceSelector={}, objectSelector={}
    )
    observed["spec"]["matchConstraints"]["resourceRules"][0]["scope"] = "*"
    assert declaration(policy) == declaration(observed)
    observed["spec"]["matchConstraints"]["namespaceSelector"] = {"matchLabels": {"skip": "true"}}
    assert declaration(policy) != declaration(observed)
    policy = {"kind": "MutatingPolicy", "spec": {"evaluation": {"admission": {"enabled": True}}}}
    observed = copy.deepcopy(policy)
    observed["spec"]["evaluation"]["skipBackgroundRequests"] = True
    assert declaration(policy) == declaration(observed)
    observed["spec"]["evaluation"]["skipBackgroundRequests"] = False
    assert declaration(policy) != declaration(observed)


def test_quick_insight_filters_node_pool_phase_and_running_containers(live_client):
    client, live = live_client
    connection = connect(client)
    system = pod_value("wrong-pool", "app")
    system["spec"]["nodeName"] = "system-one"
    completed_pod = pod_value("completed", "app")
    completed_pod["status"]["phase"] = "Succeeded"
    terminating = pod_value("terminating", "app")
    terminating["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    for pod in (system, completed_pod, terminating):
        live.processes.created_pods[("workloads", pod["metadata"]["name"])] = pod
    path = "/api/live/connections/" + connection["id"] + "/pods"
    ordinary = client.get(path, params={"namespace": "workloads"}).json()
    assert len(ordinary) == 4 and ordinary[0]["containers"] == ["app", "prepare"]
    scoped = client.get(path, params={"namespace": "workloads", "workload_only": True}).json()
    assert len(scoped) == 1 and scoped[0]["name"] == "demo-pod"
    assert scoped[0]["containers"] == ["app"]
    assert client.get(path, params={"namespace": "kube-system", "workload_only": True}).json() == []
