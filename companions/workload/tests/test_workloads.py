import shlex
from pathlib import Path

import yaml
from live_fakes import pod_value
from test_live import completed, connect
from test_live import live_client as live_client


def plan(client, path, **changes):
    return completed(client, client.post(path + "/plan", json=changes))


def apply(client, path, identifier, **changes):
    return completed(
        client,
        client.post(path + "/apply", json={"plan": identifier, "confirmed": True, **changes}),
    )


def test_toolbox_preview_review_create_and_copy_only_shell(live_client):
    client, live = live_client
    connection = connect(client)
    root = "/api/live/connections/" + connection["id"]
    path = root + "/toolbox"
    response = client.post(path + "/template", json={})
    assert response.status_code == 200
    document = yaml.safe_load(response.json()["yaml"])
    spec = document["spec"]
    assert spec["runtimeClassName"] == "gvisor"
    assert spec["securityContext"]["runAsNonRoot"] and spec["automountServiceAccountToken"] is False
    assert spec["containers"][0]["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    reviewed = plan(client, path)
    assert reviewed["state"] == "succeeded", reviewed
    assert yaml.safe_load(reviewed["result"]["admitted_yaml"])["kind"] == "Pod"
    assert "reviewed Pod recreation" in reviewed["result"]["warning"]
    assert not live.processes.created_pods and live.processes.toolbox_dry_runs == 1
    identifier = reviewed["result"]["id"]
    assert (
        client.post(path + "/apply", json={"plan": identifier, "confirmed": False}).status_code
        == 422
    )
    created = apply(client, path, identifier)
    assert created["state"] == "succeeded", created
    assert created["result"]["ready"] is False
    pod = created["result"]
    shell = client.get(
        root + f"/pods/{pod['namespace']}/{pod['name']}/shell",
        params={"uid": pod["uid"], "container": "toolbox"},
    )
    assert shell.status_code == 200, shell.text
    assert "--context straightjacket-dev" in shell.json()["command"]
    assert "mise" in shell.json()["command"]
    assert "exec -it sj-ubuntu-toolbox -c toolbox -- /bin/bash" in shell.json()["command"]
    assert not any("exec" in argv for argv, _ in live.processes.calls)
    assert apply(client, path, identifier)["state"] == "error"
    assert plan(client, path)["state"] == "error"
    assert len(live.processes.created_pods) == 1


def test_toolbox_rejects_platform_arbitrary_specs_and_replaced_namespace(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    for data in (
        {"namespace": "kube-system"},
        {"name": "$(malicious)"},
        {"spec": {"hostPID": True}},
        {"image": "unreviewed:latest"},
    ):
        assert client.post(path + "/plan", json=data).status_code == 422
    reviewed = plan(client, path)
    live.processes.namespace_uid = "replacement-namespace"
    failed = apply(client, path, reviewed["result"]["id"])
    assert failed["state"] == "error" and "namespace was replaced" in failed["message"]
    assert not live.processes.created_pods


def test_toolbox_rechecks_identity_and_does_not_replace_raced_pods(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    first, second = plan(client, path), plan(client, path)
    assert apply(client, path, first["result"]["id"])["state"] == "succeeded"
    raced = apply(client, path, second["result"]["id"])
    assert raced["state"] == "error" and "already exists" in raced["message"]
    reviewed = plan(client, path, name="another-toolbox")
    live.processes.cluster_uid = "other-cluster"
    failed = apply(client, path, reviewed["result"]["id"])
    assert failed["state"] == "error" and "cluster identity changed" in failed["message"]
    assert len(live.processes.created_pods) == 1


def test_toolbox_failure_and_foreign_review_are_visible(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    reviewed = plan(client, path)
    other = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    assert apply(client, other, reviewed["result"]["id"])["state"] == "error"
    live.processes.toolbox_failure = True
    failed = apply(client, path, reviewed["result"]["id"])
    assert failed["state"] == "error" and "admission denied" in failed["message"]
    assert not live.processes.created_pods


def test_library_ubuntu_basic_file_command_matches_reviewed_creation(live_client):
    client, live = live_client
    downloaded = client.get("/api/library/ubuntu-basic/manifest")
    assert downloaded.status_code == 200
    manifest = yaml.safe_load(downloaded.text)
    assert "namespace" not in manifest["metadata"]
    assert not live.processes.calls

    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/toolbox"
    value = {"template": "ubuntu-basic", "name": "ubuntu-basic", "namespace": "testing"}
    before = len(live.processes.calls)
    preview = client.post(path + "/template", json=value)
    assert preview.status_code == 200, preview.text
    assert len(live.processes.calls) == before
    command = preview.json()["command"]
    assert "\n" not in command and "<<" not in command
    arguments = shlex.split(command)
    assert arguments[arguments.index("--context") + 1] == connection["context"]
    assert arguments[arguments.index("--server") + 1] == connection["server"]
    assert arguments[arguments.index("--namespace") + 1] == "testing"
    source = Path(arguments[arguments.index("-f") + 1])
    assert source.is_absolute() and source.name == "ubuntu-basic.yaml"
    assert yaml.safe_load(source.read_text()) == manifest
    manifest["metadata"]["namespace"] = "testing"
    assert yaml.safe_load(preview.json()["yaml"]) == manifest

    reviewed = plan(client, path, **value)
    assert reviewed["state"] == "succeeded", reviewed
    assert reviewed["result"]["command"] == command
    assert not live.processes.created_pods
    created = apply(client, path, reviewed["result"]["id"])
    assert created["state"] == "succeeded", created
    assert created["result"]["name"] == "ubuntu-basic"
    assert created["result"]["namespace"] == "testing"
    spec = dict(live.processes.created_pods[("testing", "ubuntu-basic")]["spec"])
    spec.pop("nodeName")
    assert spec == manifest["spec"]
    assert plan(client, path, **value)["state"] == "error"


def test_library_example_cannot_select_arbitrary_file_or_mismatched_name(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    value = {"template": "ubuntu-basic", "name": "ubuntu-basic"}
    before = len(live.processes.calls)
    for changes in (
        {"template": "../../unreviewed"},
        {"name": "different-from-file"},
        {"namespace": "kube-system"},
        {"file": "/tmp/unreviewed.yaml"},
    ):
        for action in ("/template", "/plan"):
            assert client.post(path + action, json={**value, **changes}).status_code == 422
    assert len(live.processes.calls) == before
    assert not live.processes.created_pods


def test_guest_eligibility_and_shell_reject_stale_or_stopped_container(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"]
    pod = client.get(root + "/pods").json()[0]
    assert pod["guest_eligible"] is True
    for namespace in ("kube-system", "straightjacket-runtime"):
        result = client.get(root + f"/pods/{namespace}/demo-pod?uid=demo-pod-uid")
        assert result.json()["guest_eligible"] is False
    for params in (
        {"uid": "replaced-uid", "container": "app"},
        {"uid": "demo-pod-uid", "container": "prepare"},
        {"uid": "demo-pod-uid", "container": "not-present"},
    ):
        assert client.get(root + "/pods/workloads/demo-pod/shell", params=params).status_code == 409
    assert not any("exec" in argv for argv, _ in live.processes.calls)


def test_telemetry_targets_include_only_running_gvisor_workload_sandboxes(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"]
    eligible = pod_value("other", "app", "kube-lookalike")
    system = pod_value("cilium", "agent", "kube-system")
    runc = pod_value("ordinary", "app")
    runc["spec"]["runtimeClassName"] = "runc"
    stopped = pod_value("stopped", "app")
    stopped["status"]["phase"] = "Succeeded"
    terminating = pod_value("terminating", "app")
    terminating["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    host = pod_value("host", "app")
    host["spec"]["hostPID"] = True
    wrong_pool = pod_value("wrong-pool", "app")
    wrong_pool["spec"]["nodeName"] = "system-one"
    unbound = pod_value("unbound", "app")
    del unbound["spec"]["nodeName"]
    for pod in (eligible, system, runc, stopped, terminating, host, wrong_pool, unbound):
        live.processes.created_pods[(pod["metadata"]["namespace"], pod["metadata"]["name"])] = pod
    response = client.get(root + "/pods", params={"guest_only": True})
    assert response.status_code == 200, response.text
    pods = response.json()
    assert [(pod["namespace"], pod["name"]) for pod in pods] == [
        ("workloads", "demo-pod"),
        ("kube-lookalike", "other"),
    ]
    assert pods[0]["containers"] == ["app", "prepare"]
    assert (
        client.get(root + "/pods", params={"guest_only": True, "namespace": "kube-system"}).json()
        == []
    )
    assert len(client.get(root + "/pods").json()) == 9


def combined_namespace(namespace):
    return {
        "template": "library",
        "library_id": "ubuntu-basic",
        "revision": 1,
        "name": "ubuntu-basic",
        "namespace": namespace,
        "create_namespace": True,
    }


def test_combined_review_creates_restricted_namespace_and_pod_after_one_confirmation(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"]
    path = root + "/toolbox"
    reviewed = plan(client, path, **combined_namespace("kube-application"))
    assert reviewed["state"] == "succeeded", reviewed
    document = yaml.safe_load(reviewed["result"]["namespace_yaml"])
    assert document["metadata"]["labels"] == {"pod-security.kubernetes.io/enforce": "restricted"}
    assert live.processes.namespace_dry_runs == 1
    assert live.processes.toolbox_dry_runs == 0
    assert reviewed["result"]["admitted_yaml"] == ""
    command = reviewed["result"]["command"].split(" && ")
    assert len(command) == 2 and "<<" not in reviewed["result"]["command"]
    namespace_file = Path(shlex.split(command[0])[-1])
    assert yaml.safe_load(namespace_file.read_text()) == document
    assert not live.processes.created_namespaces and not live.processes.created_pods
    identifier = reviewed["result"]["id"]
    assert (
        client.post(path + "/apply", json={"plan": identifier, "confirmed": False}).status_code
        == 422
    )
    created = apply(client, path, identifier)
    assert created["state"] == "succeeded", created
    name = created["result"]["name"]
    assert name.startswith("ubuntu-basic-")
    assert created["result"]["namespace_created"] is True
    assert ("kube-application", name) in live.processes.created_pods
    assert live.processes.toolbox_dry_runs == 1
    assert "kube-application" in client.get(root + "/namespaces").json()
    assert plan(client, path, **combined_namespace("kube-application"))["state"] == "error"
    assert apply(client, path, identifier)["state"] == "error"


def test_namespace_rejects_reserved_invalid_raced_and_foreign_requests(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    for data in (
        {"namespace": "kube-system"},
        {"namespace": "straightjacket-system"},
        {"namespace": "$(malicious)"},
        {"namespace": "UPPER"},
        {"namespace": "a" * 64},
        {"labels": {"pod-security.kubernetes.io/enforce": "privileged"}},
    ):
        assert (
            client.post(
                path + "/plan", json={**combined_namespace("new-namespace"), **data}
            ).status_code
            == 422
        )
    assert plan(client, path, **combined_namespace("workloads"))["state"] == "error"
    first, second = (
        plan(client, path, **combined_namespace("raced")),
        plan(client, path, **combined_namespace("raced")),
    )
    other = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    assert apply(client, other, first["result"]["id"])["state"] == "error"
    assert apply(client, path, first["result"]["id"])["state"] == "succeeded"
    failure = apply(client, path, second["result"]["id"])
    assert failure["state"] == "error" and "already exists" in failure["message"]
    assert len(live.processes.created_namespaces) == 1
    assert len(live.processes.created_pods) == 1
    assert not any("patch" in args or "replace" in args for args, _ in live.processes.calls)


def test_namespace_permission_failure_and_weakened_admission_are_visible(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    live.processes.namespace_downgrade = True
    result = plan(client, path, **combined_namespace("weakened"))
    assert result["state"] == "error" and "not restricted" in result["message"]
    live.processes.namespace_downgrade = False
    reviewed = plan(client, path, **combined_namespace("denied"))
    live.processes.namespace_failure = True
    result = apply(client, path, reviewed["result"]["id"])
    assert result["state"] == "error" and "permission denied" in result["message"]
    assert not live.processes.created_namespaces


def test_combined_deployment_reports_retained_namespace_if_pod_admission_fails(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    reviewed = plan(client, path, **combined_namespace("partial"))
    live.processes.toolbox_failure = True
    result = apply(client, path, reviewed["result"]["id"])
    assert result["state"] == "error"
    assert "Namespace partial was created and retained" in result["message"]
    assert result["result"]["namespace_created"] is True
    assert result["result"]["pod_created"] is False
    assert "partial" in live.processes.created_namespaces
    assert not live.processes.created_pods


def test_changed_library_review_cannot_create_a_namespace(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    reviewed = plan(client, path, **combined_namespace("not-created"))
    entry = client.get("/api/library/ubuntu-basic").json()
    body = {key: entry[key] for key in ("name", "description", "tags", "yaml", "revision")}
    assert client.put("/api/library/ubuntu-basic", json=body).status_code == 200
    result = apply(client, path, reviewed["result"]["id"])
    assert result["state"] == "error" and "changed" in result["message"]
    assert not live.processes.created_namespaces and not live.processes.created_pods


def test_library_command_templates_have_explicit_unresolved_targets(live_client):
    client, live = live_client
    entry = client.get("/api/library/ubuntu-basic").json()
    generic = shlex.split(entry["command_template"])
    assert generic[generic.index("--context") + 1] == "<CONTEXT>"
    assert generic[generic.index("--kubeconfig") + 1] == "<KUBECONFIG>"
    assert generic[generic.index("--namespace") + 1] == "<NAMESPACE>"
    connection = connect(client)
    root = "/api/live/connections/" + connection["id"]
    before = len(live.processes.calls)
    result = client.get(root + "/library/ubuntu-basic/command?revision=1")
    assert result.status_code == 200
    command = shlex.split(result.json()["command"])
    assert command[command.index("--context") + 1] == connection["context"]
    assert command[command.index("--namespace") + 1] == "<NAMESPACE>"
    assert len(live.processes.calls) == before
    assert client.post(root + "/toolbox/plan", json={"namespace": "<NAMESPACE>"}).status_code == 422


def test_library_can_create_three_unique_instances_with_matching_copy_only_manifest(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    entry = client.get("/api/library/ubuntu-basic").json()
    original = entry["yaml"]
    value = {**combined_namespace("workloads"), "create_namespace": False}
    names = []
    for _ in range(3):
        reviewed = plan(client, path, **value)
        assert reviewed["state"] == "succeeded", reviewed
        review = reviewed["result"]
        submitted = yaml.safe_load(review["yaml"])
        copied = yaml.safe_load(Path(shlex.split(review["command"])[-1]).read_text())
        assert "name" not in submitted["metadata"]
        assert submitted["metadata"]["generateName"] == "ubuntu-basic-"
        copied["metadata"]["namespace"] = "workloads"
        assert copied == submitted
        admitted_name = yaml.safe_load(review["admitted_yaml"])["metadata"]["name"]
        created = apply(client, path, review["id"])
        assert created["state"] == "succeeded", created
        name = created["result"]["name"]
        assert name.startswith("ubuntu-basic-") and name != admitted_name
        names.append(name)
        assert apply(client, path, review["id"])["state"] == "error"
    assert len(set(names)) == len(live.processes.created_pods) == 3
    assert client.get("/api/library/ubuntu-basic").json()["yaml"] == original
    assert not any("replace" in args or "patch" in args for args, _ in live.processes.calls)


def test_library_long_base_names_leave_room_for_the_generated_suffix(live_client):
    client, live = live_client
    path = "/api/live/connections/" + connect(client)["id"] + "/toolbox"
    entry = client.get("/api/library/ubuntu-basic").json()
    name = "a" * 56 + "-" + "b" * 6
    updated = client.put(
        "/api/library/ubuntu-basic",
        json={
            **{key: entry[key] for key in ("name", "description", "tags", "revision")},
            "yaml": entry["yaml"].replace("name: ubuntu-basic", "name: " + name, 1),
        },
    )
    assert updated.status_code == 200
    reviewed = plan(
        client,
        path,
        **{
            **combined_namespace("workloads"),
            "create_namespace": False,
            "name": name,
            "revision": 2,
        },
    )
    assert reviewed["state"] == "succeeded", reviewed
    created = apply(client, path, reviewed["result"]["id"])
    assert created["state"] == "succeeded", created
    generated = created["result"]["name"]
    assert len(generated) <= 63 and generated.startswith("a" * 56 + "-")
    assert ("workloads", generated) in live.processes.created_pods
