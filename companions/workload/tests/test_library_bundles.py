import copy
import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest
import yaml
from conftest import REPOSITORY
from test_live import completed, connect
from test_live import live_client as live_client

from straightjacket_companion.library import PodLibrary, library_document
from straightjacket_companion.library_examples import swarm_example
from straightjacket_companion.store import Store


def configured(client, model: bool = True):
    entry = client.get("/api/library/agent-swarm").json()
    value = {key: entry[key] for key in ("name", "description", "tags", "yaml", "revision")}
    value["yaml"] = value["yaml"].replace(
        "registry.example.invalid/straightjacket-agent-swarm:operator-build-required",
        "test.invalid/swarm@sha256:" + "1" * 64,
    )
    if model:
        value["yaml"] = value["yaml"].replace(
            "operator-select-real-model-before-deploy", "gpt-4o-mini"
        )
    saved = client.put("/api/library/agent-swarm", json=value)
    assert saved.status_code == 200, saved.text
    return {
        "template": "library",
        "library_id": "agent-swarm",
        "revision": saved.json()["revision"],
        "namespace": "swarm-example",
        "create_namespace": True,
        "name": "agent-swarm",
    }


def test_swarm_requires_configured_images_and_a_new_namespace(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = {
        "template": "library",
        "library_id": "agent-swarm",
        "revision": 1,
        "namespace": "swarm-example",
        "create_namespace": True,
        "name": "agent-swarm",
    }
    response = client.post(root + "/plan", json=value)
    assert response.status_code == 422 and "Build and push" in response.text
    value = configured(client, model=False)
    response = client.post(root + "/plan", json={**value, "create_namespace": False})
    assert response.status_code == 422
    assert not live.processes.created_namespaces


def test_swarm_rejects_mutable_image_tags_before_review(live_client):
    client, _ = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = configured(client)
    entry = client.get("/api/library/agent-swarm").json()
    body = {key: entry[key] for key in ("name", "description", "tags", "yaml", "revision")}
    body["yaml"] = body["yaml"].replace("@sha256:" + "1" * 64, ":latest")
    saved = client.put("/api/library/agent-swarm", json=body)
    assert saved.status_code == 200
    result = client.post(root + "/plan", json={**value, "revision": saved.json()["revision"]})
    assert result.status_code == 422 and "immutable @sha256" in result.text


def test_swarm_requires_an_explicit_real_model_before_review(live_client):
    client, _ = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = configured(client, model=False)
    response = client.post(root + "/plan", json=value)
    assert response.status_code == 422 and "Set SWARM_MODEL" in response.text
    entry = client.get("/api/library/agent-swarm").json()
    body = {key: entry[key] for key in ("name", "description", "tags", "yaml", "revision")}
    body["yaml"] = body["yaml"].replace("operator-select-real-model-before-deploy", "gpt-4o-mini")
    saved = client.put("/api/library/agent-swarm", json=body)
    assert saved.status_code == 200
    planned = completed(
        client,
        client.post(root + "/plan", json={**value, "revision": saved.json()["revision"]}),
    )
    assert planned["state"] == "succeeded", planned


def test_reviewed_bundle_creates_thirteen_isolated_pods_and_reports_every_write(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = configured(client)
    preview = client.post(root + "/template", json=value)
    assert preview.status_code == 200, preview.text
    documents = yaml.safe_load(preview.json()["yaml"])["items"]
    assert len([item for item in documents if item["kind"] == "Pod"]) == 13
    assert "{namespace}" not in preview.json()["yaml"]
    command = preview.json()["command"]
    assert "<" not in command and "--context straightjacket-dev" in command
    deployment = Path(shlex.split(command.split(" && ")[1])[-1])
    assert yaml.safe_load(deployment.read_text())["items"] == documents
    plan = completed(client, client.post(root + "/plan", json=value))
    assert plan["state"] == "succeeded", plan
    assert "network permissions" in plan["result"]["warning"]
    assert not live.processes.created_namespaces
    result = completed(
        client,
        client.post(root + "/apply", json={"plan": plan["result"]["id"], "confirmed": True}),
    )
    assert result["state"] == "succeeded", result
    assert result["result"]["namespace_created"] and result["result"]["ready"] is False
    assert len(result["result"]["resources_created"]) == 15
    assert len(live.processes.created_pods) == 13
    assert live.processes.toolbox_dry_runs == 13
    for pod in live.processes.created_pods.values():
        assert pod["spec"]["runtimeClassName"] == "gvisor"
        assert not pod["spec"]["automountServiceAccountToken"]
        assert "secretKeyRef" not in json.dumps(pod)


def test_bundle_failure_retains_and_reports_partial_resources(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    plan = completed(client, client.post(root + "/plan", json=configured(client)))
    live.processes.bundle_fail_after = 1
    result = completed(
        client,
        client.post(root + "/apply", json={"plan": plan["result"]["id"], "confirmed": True}),
    )
    assert result["state"] == "error" and "no replacement or rollback" in result["message"]
    assert result["result"]["namespace_created"]
    assert result["result"]["resources_created"][0]["kind"] == "CiliumNetworkPolicy"
    assert result["result"]["resource_in_progress"]["kind"] == "Service"
    assert not live.processes.created_pods


def test_changed_bundle_review_never_creates_a_namespace(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = configured(client)
    plan = completed(client, client.post(root + "/plan", json=value))
    configured(client)
    result = completed(
        client,
        client.post(root + "/apply", json={"plan": plan["result"]["id"], "confirmed": True}),
    )
    assert result["state"] == "error" and "changed" in result["message"]
    assert not live.processes.created_namespaces


@pytest.mark.parametrize(
    "change", ["external", "selector", "policy", "secret", "unsafe-pod", "duplicate", "labels"]
)
def test_bundles_cannot_expand_resource_or_network_authority(change):
    document = yaml.safe_load(swarm_example(REPOSITORY))
    policy, service, pod = document["items"][:3]
    if change == "external":
        service["spec"]["type"] = "LoadBalancer"
    elif change == "selector":
        service["spec"]["selector"] = {"app": "unrelated"}
    elif change == "policy":
        policy["spec"]["egress"].append({"toEntities": ["world"]})
    elif change == "secret":
        pod["kind"] = "Secret"
    elif change == "unsafe-pod":
        pod["spec"]["runtimeClassName"] = "runc"
    elif change == "duplicate":
        document["items"].append(copy.deepcopy(pod))
    else:
        pod["metadata"]["labels"] = "not-a-mapping"
    with pytest.raises(ValueError):
        library_document(yaml.safe_dump(document))


def test_deleted_swarm_example_does_not_reappear_on_restart(client, tmp_path):
    assert client.delete("/api/library/agent-swarm?revision=1").status_code == 204
    library = PodLibrary(Store(tmp_path / "catalog.db", REPOSITORY))
    assert [entry["id"] for entry in library.entries()] == ["ubuntu-basic"]


def legacy_swarm_text():
    document = yaml.safe_load(swarm_example(REPOSITORY))
    for item in document["items"]:
        if item["kind"] == "Pod":
            item["spec"]["containers"][0]["env"] = [
                value
                for value in item["spec"]["containers"][0].get("env", [])
                if value.get("name") != "SWARM_MODEL"
            ]
        if item["kind"] == "CiliumNetworkPolicy":
            dns = item["spec"]["egress"][1]["toPorts"][0]["rules"]["dns"]
            dns[1]["matchName"] = dns[1]["matchName"].replace(
                "credential-gateway", "credential-proxy"
            )
            egress = item["spec"]["egress"][2]
            egress["toEndpoints"][0]["matchLabels"] = {
                "k8s:io.kubernetes.pod.namespace": "straightjacket-system",
                "k8s:app": "straightjacket-credential-proxy",
            }
            egress["toPorts"][0]["ports"][0]["port"] = "4000"
    text = yaml.safe_dump(document, sort_keys=False)
    assert hashlib.sha256(text.encode()).hexdigest() == (
        "7bffccccd04b019c0da8c3f8a6a1019007dde2ee2faed413a652b7123a0d728a"
    )
    return text


@pytest.mark.parametrize("edited", [False, True])
def test_swarm_upgrade_only_replaces_untouched_proxy_example(tmp_path, edited):
    store = Store(tmp_path / "catalog.db", REPOSITORY)
    PodLibrary(store)
    old = legacy_swarm_text()
    description = (
        "My locally edited swarm"
        if edited
        else (
            "12 separate AutoGen software-design agents plus a gRPC message router, "
            "two discussion rounds (24 model calls). Requires your built/pushed image "
            "and an independently installed credential proxy. Edit every placeholder "
            "image before deploying. New namespace only; includes scoped internal "
            "networking. No provider keys in agent Pods."
        )
    )
    with store.connect() as db:
        db.execute("DELETE FROM metadata WHERE key='pod-library-agent-swarm-v2'")
        db.execute(
            "UPDATE library_entries SET yaml=?, revision=1, description=? WHERE id='agent-swarm'",
            (old, description),
        )
    migrated = PodLibrary(store).get("agent-swarm")
    if edited:
        assert migrated["revision"] == 1
        assert migrated["yaml"] == old
        assert migrated["description"] == description
        assert migrated["legacy_bundle"] is True
        with pytest.raises(ValueError, match="exact scoped bundle network policy"):
            PodLibrary.deployment_document(migrated)
    else:
        assert migrated["revision"] == 2
        assert "credential-proxy" not in migrated["yaml"]
        assert "credential-gateway" in migrated["yaml"]
        assert "SWARM_MODEL" in migrated["yaml"]
    assert PodLibrary(store).get("agent-swarm")["revision"] == migrated["revision"]


def test_bundle_deletion_removes_namespaced_command_snapshots(client, tmp_path):
    value = configured(client)
    library = PodLibrary(Store(tmp_path / "catalog.db", REPOSITORY))
    entry = library.get("agent-swarm")
    snapshot = library.deployment_manifest(entry, value["namespace"])
    assert snapshot.exists()
    assert client.delete("/api/library/agent-swarm?revision=2").status_code == 204
    assert not snapshot.exists()


@pytest.mark.parametrize("edited", [False, True])
def test_ubuntu_upgrade_only_changes_the_untouched_original(client, tmp_path, edited):
    store = Store(tmp_path / "catalog.db", REPOSITORY)
    previous = (
        REPOSITORY / "companions/workload/tests/fixtures/library-ubuntu-v1.yaml"
    ).read_text()
    with store.connect() as db:
        db.execute("DELETE FROM metadata WHERE key='pod-library-ubuntu-tools-v1'")
        db.execute(
            "UPDATE library_entries SET yaml=?, description=? WHERE id='ubuntu-basic'",
            (
                previous,
                "My edited description"
                if edited
                else "Ubuntu Pod with bash, curl and wget preinstalled.",
            ),
        )
    library = PodLibrary(store)
    entry = library.get("ubuntu-basic")
    if edited:
        assert entry["revision"] == 1 and entry["yaml"] == previous
        assert entry["description"] == "My edited description"
    else:
        assert entry["revision"] == 2 and "port-knock" in entry["yaml"]
        assert library.file_path(entry).exists()
    assert PodLibrary(store).get("ubuntu-basic")["revision"] == entry["revision"]


def test_ubuntu_helpers_and_hostname_prompt_work_without_privileges(tmp_path):
    document = yaml.safe_load(
        (REPOSITORY / "companions/workload/assets/library/ubuntu-basic.yaml").read_text()
    )
    container = document["spec"]["containers"][0]
    script = container["command"][2].replace("exec sleep infinity", "true")
    environment = {**os.environ, "HOME": str(tmp_path), "TMPDIR": str(tmp_path)}
    subprocess.run(["bash", "-ec", script], env=environment, check=True)
    tools = tmp_path / "sj-tools"
    subprocess.run(["bash", "-n", str(tools / "dns-probe")], check=True)
    subprocess.run(["bash", "-n", str(tools / "port-knock")], check=True)
    assert subprocess.run([str(tools / "dns-probe")], capture_output=True).returncode == 2
    assert (
        subprocess.run(
            [str(tools / "port-knock"), "localhost", "1", "invalid"], capture_output=True
        ).returncode
        == 2
    )
    prompt = subprocess.run(
        [
            "bash",
            "--noprofile",
            "--rcfile",
            str(tmp_path / ".bashrc"),
            "-ic",
            "printf '%s' \"$PS1\"",
        ],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    assert prompt.stdout.endswith(r"\h:\w\$ ")
    assert r"\u" not in prompt.stdout
