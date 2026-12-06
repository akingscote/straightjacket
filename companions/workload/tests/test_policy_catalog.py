import copy
import hashlib
import json

import pytest
import yaml
from conftest import REPOSITORY, fake_contexts
from fastapi.testclient import TestClient
from straightjacket_profiles.policies import ANNOTATIONS, content_digest, key, policy_id
from test_live import connect
from test_live import live_client as live_client
from test_profiles import enable_profiles, load, network, plan

from straightjacket_companion.app import create_app


def release(client, document, revision=0, bump="patch"):
    response = client.post(
        "/api/policy-catalog",
        json={"yaml": yaml.safe_dump(document), "revision": revision, "bump": bump},
    )
    assert response.status_code == 201, response.text
    return response.json()


def refs(profile):
    return [{"id": item["id"], "version": item["version"]} for item in profile["bindings"]]


def bundle(client, source, name, bindings):
    response = client.post(
        "/api/policy-profiles",
        json={
            "name": name,
            "source": source["id"],
            "revision": source["revision"],
            "bindings": bindings,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_policy_releases_have_independent_semver_history_latest_and_cas(client, tmp_path):
    document = network("catalog")
    current = release(client, document)
    original = tmp_path / "assets/policy-catalog" / current["id"] / "v1.json"
    immutable = original.read_bytes()
    assert current["version"] == current["latest"] == "0.0.1"
    stale = current["revision"]
    for bump, expected in (("patch", "0.0.2"), ("minor", "0.1.0"), ("major", "1.0.0")):
        document["metadata"]["annotations"] = {"example.test/release": expected}
        current = release(client, document, current["revision"], bump)
        assert current["version"] == current["latest"] == expected
    assert original.read_bytes() == immutable
    historical = client.get(
        "/api/policy-catalog/" + current["id"], params={"version": "0.0.1"}
    ).json()
    assert historical["version"] == "0.0.1" and historical["latest"] == "1.0.0"
    assert historical["versions"] == ["1.0.0", "0.1.0", "0.0.2", "0.0.1"]
    assert yaml.safe_load(historical["yaml"]) == network("catalog")
    assert release(client, document, current["revision"])["revision"] == current["revision"]
    assert (
        client.post(
            "/api/policy-catalog",
            json={"yaml": yaml.safe_dump(document), "revision": stale},
        ).status_code
        == 409
    )
    assert (
        client.get("/api/policy-catalog/" + current["id"], params={"version": "0.0.01"}).status_code
        == 422
    )
    assert (
        client.get("/api/policy-catalog/" + current["id"], params={"version": "9.0.0"}).status_code
        == 404
    )


def test_profiles_pin_policy_versions_and_latest_only_moves_when_selected(client):
    baseline = client.get("/api/policy-profiles").json()[0]
    document = network("pinned")
    first = release(client, document)
    selected = bundle(
        client,
        baseline,
        "Pinned application",
        [*refs(baseline), {"id": first["id"], "version": "latest"}],
    )
    other = bundle(client, selected, "Another application", refs(selected))
    document["metadata"]["annotations"] = {"example.test/version": "two"}
    newer = release(client, document, first["revision"])
    profiles = {item["id"]: item for item in client.get("/api/policy-profiles").json()}
    for previous in (selected, other):
        assert profiles[previous["id"]]["revision"] == previous["revision"]
        assert profiles[previous["id"]]["bindings"][-1]["version"] == "0.0.1"
    updated = client.put(
        "/api/policy-profiles/" + selected["id"],
        json={
            "name": selected["name"],
            "source": selected["id"],
            "revision": selected["revision"],
            "bindings": [*refs(baseline), {"id": newer["id"], "version": "latest"}],
        },
    )
    assert updated.is_success, updated.text
    updated = updated.json()
    assert updated["revision"] == 2 and updated["bindings"][-1]["version"] == "0.0.2"
    assert updated["bindings"][:-1] == baseline["bindings"]
    assert updated["entries"][-1]["version"] == "0.0.2"
    compared = client.get(
        "/api/policy-profiles/compare", params={"before": other["id"], "after": selected["id"]}
    ).json()
    assert compared["summary"]["changed"] == 1
    assert compared["changes"][0]["name"] == "sj-profile-pinned"


def test_portable_profiles_import_missing_policy_history_without_moving_latest_backwards(
    client, tmp_path, monkeypatch
):
    baseline = client.get("/api/policy-profiles").json()[0]
    document = network("portable")
    first = release(client, document)
    older = bundle(
        client,
        baseline,
        "Older portable",
        [*refs(baseline), {"id": first["id"], "version": "0.0.1"}],
    )
    document["metadata"]["annotations"] = {"example.test/version": "minor"}
    newer = release(client, document, first["revision"], "minor")
    latest = bundle(
        client,
        baseline,
        "Newer portable",
        [*refs(baseline), {"id": newer["id"], "version": "latest"}],
    )
    exports = [
        client.get("/api/policy-profiles/" + item["id"] + "/export").json()
        for item in (latest, older)
    ]
    with monkeypatch.context() as environment:
        environment.setenv(
            "STRAIGHTJACKET_PROFILE_DIRECTORY", str(tmp_path / "portable/assets/profiles")
        )
        with TestClient(
            create_app(tmp_path / "portable/app.db", REPOSITORY, context_reader=fake_contexts),
            base_url="http://localhost",
        ) as destination:
            for index, exported in enumerate(exports):
                result = destination.post(
                    "/api/policy-profiles/import", json={**exported, "name": f"Imported {index}"}
                )
                assert result.status_code == 201, result.text
                assert result.json()["bindings"] == exported["bundle"]["bindings"]
            imported = destination.get("/api/policy-catalog/" + newer["id"]).json()
            assert imported["version"] == "0.1.0"
            assert imported["versions"] == ["0.1.0", "0.0.1"]
            document["metadata"]["annotations"] = {"example.test/version": "next"}
            assert release(destination, document, imported["revision"])["version"] == "0.1.1"


def test_import_rejects_conflicting_policy_id_version_content(client):
    baseline = client.get("/api/policy-profiles").json()[0]
    document = network("conflict")
    policy = release(client, document)
    saved = bundle(
        client,
        baseline,
        "Portable conflict",
        [*refs(baseline), {"id": policy["id"], "version": "latest"}],
    )
    exported = client.get("/api/policy-profiles/" + saved["id"] + "/export").json()
    forged = copy.deepcopy(exported)
    document["metadata"]["annotations"] = {"example.test/changed": "true"}
    forged["bundle"]["policies"][-1] = yaml.safe_dump(document)
    forged["bundle"]["bindings"][-1]["digest"] = content_digest(document)
    forged["digest"] = hashlib.sha256(
        (json.dumps(forged["bundle"], indent=2, sort_keys=True) + "\n").encode()
    ).hexdigest()
    rejected = client.post(
        "/api/policy-profiles/import", json={**forged, "name": "Conflicting import"}
    )
    assert rejected.status_code == 409 and "different content" in rejected.text
    assert len(client.get("/api/policy-profiles").json()) == 2
    assert client.get("/api/policy-catalog/" + policy["id"]).json()["digest"] == policy["digest"]


@pytest.mark.parametrize("operation", ["save", "import"])
def test_profile_publication_reports_releases_retained_after_a_later_conflict(client, operation):
    baseline = client.get("/api/policy-profiles").json()[0]
    first_document, second_document = network("partial-first"), network("partial-second")
    first, second = release(client, first_document), release(client, second_document)
    saved = bundle(
        client,
        baseline,
        "Partial publication",
        [*refs(baseline), {"id": first["id"]}, {"id": second["id"]}],
    )
    second_document["metadata"]["annotations"] = {"example.test/changed": "true"}
    if operation == "save":
        first_document["metadata"]["annotations"] = {"example.test/changed": "true"}
        response = client.put(
            "/api/policy-profiles/" + saved["id"],
            json={
                "name": saved["name"],
                "source": saved["id"],
                "revision": saved["revision"],
                "policies": [
                    *baseline["policies"],
                    yaml.safe_dump(first_document),
                    yaml.safe_dump(second_document),
                ],
                "policy_revisions": {second["id"]: 0},
            },
        )
        retained_id, retained_version = first["id"], "0.0.2"
    else:
        exported = client.get("/api/policy-profiles/" + saved["id"] + "/export").json()
        first_document["metadata"]["name"] = "sj-profile-partial-import"
        for index, document in ((-2, first_document), (-1, second_document)):
            exported["bundle"]["policies"][index] = yaml.safe_dump(document)
            exported["bundle"]["bindings"][index] = {
                "id": policy_id(document),
                "key": key(document),
                "version": "0.0.1",
                "digest": content_digest(document),
            }
        exported["digest"] = hashlib.sha256(
            (json.dumps(exported["bundle"], indent=2, sort_keys=True) + "\n").encode()
        ).hexdigest()
        response = client.post(
            "/api/policy-profiles/import", json={**exported, "name": "Partial import"}
        )
        retained_id, retained_version = policy_id(first_document), "0.0.1"
    assert response.status_code == 409, response.text
    assert "releases already published remain in the catalog" in response.text
    assert "no cluster policies were changed" in response.text
    assert client.get("/api/policy-catalog/" + retained_id).json()["version"] == retained_version
    assert client.get("/api/policy-catalog/" + second["id"]).json()["version"] == "0.0.1"
    profiles = client.get("/api/policy-profiles").json()
    assert len(profiles) == 2
    assert next(item for item in profiles if item["id"] == saved["id"])["revision"] == 1


def test_installed_policy_version_is_verified_and_reviewed_metadata_updates_preserve_spec(
    live_client,
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/profiles/" + baseline["id"] + "/status"
    assert all(item["state"] == "implemented" for item in client.get(path).json()["policies"])
    actual = live.processes.profile_policies["/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"][
        0
    ]
    before = copy.deepcopy(actual)
    actual["metadata"]["annotations"][ANNOTATIONS["version"]] = "9.0.0"
    actual["metadata"]["annotations"]["example.test/keep"] = "untouched"
    observed = client.get(path).json()
    drift = next(item for item in observed["policies"] if item["state"] == "different")
    assert drift["version"] == "0.0.1" and drift["installed_version"] == "9.0.0"
    reviewed = plan(client, connection, baseline)
    assert reviewed["ready"] and "version/digest annotations" in reviewed["warning"]
    result = load(client, connection, reviewed)
    assert result["state"] == "succeeded", result
    assert len(result["result"]["written"]) == 1
    repaired = next(
        item
        for item in live.processes.profile_policies[
            "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
        ]
        if item["metadata"]["name"] == before["metadata"]["name"]
    )
    assert repaired["spec"] == before["spec"]
    assert repaired["metadata"]["uid"] == before["metadata"]["uid"]
    assert repaired["metadata"]["annotations"]["example.test/keep"] == "untouched"
    assert repaired["metadata"]["annotations"][ANNOTATIONS["version"]] == "0.0.1"
    assert all(item["state"] == "implemented" for item in client.get(path).json()["policies"])
