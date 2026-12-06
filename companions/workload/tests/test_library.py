import shlex
from pathlib import Path

import pytest
import yaml
from conftest import REPOSITORY
from test_live import completed, connect
from test_live import live_client as live_client

from straightjacket_companion.library import PodLibrary
from straightjacket_companion.store import Store


def new_entry(client, **changes):
    text = client.get("/api/library/template").json()["yaml"]
    return {
        "name": "Network test",
        "description": "A local test Pod",
        "tags": ["NETWORKING", "curl"],
        "yaml": text.replace("name: ubuntu-basic", "name: network-test", 1),
        **changes,
    }


def test_library_crud_retains_revisions_files_and_deletion_across_restarts(client, tmp_path):
    created = client.post("/api/library", json=new_entry(client))
    assert created.status_code == 201, created.text
    entry = created.json()
    first = Path(entry["path"])
    first_deployment = Path(shlex.split(entry["command_template"])[-1])
    assert first.read_text() == entry["yaml"]
    assert entry["tags"] == ["networking", "curl"]
    assert first.stat().st_mode & 0o777 == 0o600
    assert first.parent.stat().st_mode & 0o777 == 0o700
    body = new_entry(client, description="Edited", revision=entry["revision"])
    saved = client.put("/api/library/" + entry["id"], json=body)
    assert saved.status_code == 200
    second = Path(saved.json()["path"])
    second_deployment = Path(shlex.split(saved.json()["command_template"])[-1])
    assert first != second and first.exists() and second.exists()
    assert client.put("/api/library/" + entry["id"], json=body).status_code == 409
    assert client.delete(f"/api/library/{entry['id']}?revision=1").status_code == 409
    restored = PodLibrary(Store(tmp_path / "catalog.db", REPOSITORY))
    assert restored.get(entry["id"])["description"] == "Edited"
    assert client.delete(f"/api/library/{entry['id']}?revision=2").status_code == 204
    assert not first.exists() and not second.exists()
    assert not first_deployment.exists() and not second_deployment.exists()
    assert client.get("/api/library/" + entry["id"]).status_code == 404
    assert client.delete("/api/library/ubuntu-basic?revision=1").status_code == 204
    assert client.delete("/api/library/agent-swarm?revision=1").status_code == 204
    assert PodLibrary(Store(tmp_path / "catalog.db", REPOSITORY)).entries() == []
    assert (REPOSITORY / "companions/workload/assets/library/ubuntu-basic.yaml").exists()


@pytest.mark.parametrize(
    "change",
    [
        "secret",
        "multiple",
        "namespace",
        "runtime",
        "prebound",
        "host",
        "host-path",
        "privileged",
        "alias",
    ],
)
def test_library_rejects_non_pod_and_unsafe_manifest_shapes(client, change):
    value = new_entry(client)
    document = yaml.safe_load(value["yaml"])
    if change == "secret":
        document["kind"] = "Secret"
    elif change == "namespace":
        document["metadata"]["namespace"] = "kube-system"
    elif change == "runtime":
        document["spec"]["runtimeClassName"] = "runc"
    elif change == "prebound":
        document["spec"]["nodeName"] = "system-node"
    elif change == "host":
        document["spec"]["hostNetwork"] = True
    elif change == "host-path":
        document["spec"]["volumes"] = [{"name": "host", "hostPath": {"path": "/"}}]
    elif change == "privileged":
        document["spec"]["containers"][0]["securityContext"]["privileged"] = True
    value["yaml"] = yaml.safe_dump(document)
    if change == "multiple":
        value["yaml"] += "\n---\n" + value["yaml"]
    if change == "alias":
        value["yaml"] += "\nextra: &anchor {}\nreference: *anchor\n"
    response = client.post("/api/library", json=value)
    assert response.status_code == 422, response.text
    assert len(client.get("/api/library").json()) == 2


def test_library_edited_or_deleted_revision_cannot_be_deployed(live_client):
    client, live = live_client
    connection = connect(client)
    root = "/api/live/connections/" + connection["id"] + "/toolbox"
    entry = client.post("/api/library", json=new_entry(client)).json()
    value = {
        "template": "library",
        "library_id": entry["id"],
        "revision": entry["revision"],
        "name": entry["pod_name"],
        "namespace": "testing",
    }
    preview = client.post(root + "/template", json=value)
    assert preview.status_code == 200, preview.text
    deployment = Path(shlex.split(preview.json()["command"])[-1])
    assert deployment != Path(entry["path"])
    assert yaml.safe_load(deployment.read_text()) == yaml.safe_load(entry["deployment_yaml"])
    review = completed(client, client.post(root + "/plan", json=value))
    assert review["state"] == "succeeded", review
    assert "lifetime come from the reviewed YAML" in review["result"]["warning"]
    updated = client.put(
        "/api/library/" + entry["id"], json=new_entry(client, revision=1, description="Updated")
    )
    assert updated.status_code == 200
    failed = completed(
        client,
        client.post(root + "/apply", json={"plan": review["result"]["id"], "confirmed": True}),
    )
    assert failed["state"] == "error" and "changed" in failed["message"]
    assert not live.processes.created_pods
    assert client.post(root + "/template", json=value).status_code == 409
    value["revision"] = 2
    review = completed(client, client.post(root + "/plan", json=value))
    assert client.delete(f"/api/library/{entry['id']}?revision=2").status_code == 204
    failed = completed(
        client,
        client.post(root + "/apply", json={"plan": review["result"]["id"], "confirmed": True}),
    )
    assert failed["state"] == "error" and "not found" in failed["message"]
    assert not live.processes.created_pods


def test_library_modified_snapshot_is_not_overwritten_and_editor_can_recover(client):
    entry = client.post("/api/library", json=new_entry(client)).json()
    snapshot = Path(entry["path"])
    snapshot.write_text("external edit\n")
    assert client.get("/api/library/" + entry["id"]).status_code == 200
    response = client.get(f"/api/library/{entry['id']}/manifest")
    assert response.status_code == 409 and "modified outside" in response.json()["detail"]
    assert snapshot.read_text() == "external edit\n"
    updated = client.put("/api/library/" + entry["id"], json=new_entry(client, revision=1))
    assert updated.status_code == 200
    assert Path(updated.json()["path"]).read_text() == updated.json()["yaml"]


def test_library_manifest_symlink_cannot_overwrite_an_unrelated_file(client, tmp_path):
    entry = client.post("/api/library", json=new_entry(client)).json()
    snapshot = Path(entry["path"])
    snapshot.unlink()
    unrelated = tmp_path / "unrelated.yaml"
    unrelated.write_text("preserve this file\n")
    snapshot.symlink_to(unrelated)
    response = client.get(f"/api/library/{entry['id']}/manifest")
    assert response.status_code == 409 and "symbolic" in response.json()["detail"]
    assert client.delete(f"/api/library/{entry['id']}?revision=1").status_code == 204
    assert unrelated.read_text() == "preserve this file\n"


def test_library_generated_deployment_snapshot_is_not_overwritten(client):
    entry = client.post("/api/library", json=new_entry(client)).json()
    deployment = Path(shlex.split(entry["command_template"])[-1])
    deployment.write_text("external deployment edit\n")
    response = client.get("/api/library/" + entry["id"])
    assert response.status_code == 409 and "modified outside" in response.json()["detail"]
    assert deployment.read_text() == "external deployment edit\n"
