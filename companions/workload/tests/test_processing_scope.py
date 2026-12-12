import copy

import pytest
import yaml
from conftest import REPOSITORY
from live_fakes import installed_namespace_scope, pod_value
from straightjacket_profiles.egress import EGRESS_SCOPE, isolate_scoped_egress
from straightjacket_profiles.namespaces import (
    PROCESSING_NAMESPACE,
    historical_namespace_scope,
)
from test_live import completed, connect
from test_live import live_client as live_client
from test_policy_workbench import bundle
from test_profiles import enable_profiles, load, plan

from straightjacket_companion.namespace_scope import reservation_documents, resource_key
from straightjacket_companion.profile_loader import APIS

VAPS = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
BINDINGS = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"
NETWORK = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"


def install_mode(live, mode):
    reserved = {
        resource_key(document) for document in reservation_documents(REPOSITORY, enabled=False)
    }
    policies = live.processes.profile_policies
    for path, values in policies.items():
        policies[path] = [
            historical_namespace_scope(document) if mode == "legacy" else document
            for document in values
            if resource_key(document) not in reserved
        ]
    if mode != "legacy":
        for document in reservation_documents(REPOSITORY, enabled=mode == "enabled"):
            document["metadata"].update(
                uid=document["metadata"]["name"] + "-uid", resourceVersion="11"
            )
            version, resource = APIS[document["kind"]]
            policies[f"/apis/{version}/{resource}"].append(document)


def historical_profile(client, baseline):
    response = client.post(
        "/api/policy-profiles",
        json={
            "name": "Historical namespace scope",
            "source": baseline["id"],
            "revision": baseline["revision"],
            "policies": [
                yaml.safe_dump(historical_namespace_scope(yaml.safe_load(text)))
                for text in baseline["policies"]
            ],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def review(client, connection, profile):
    return client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": profile["id"], "revision": profile["revision"]},
    )


@pytest.mark.parametrize("mode", ["legacy", "disabled"])
@pytest.mark.parametrize("scoped", [False, True])
def test_historical_profiles_remain_frozen_and_usable_with_safe_installed_scope(
    live_client, mode, scoped
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    historical = historical_profile(client, baseline)
    original = copy.deepcopy(historical["policies"])
    install_mode(live, mode)
    if scoped:
        live.processes.profile_policies[NETWORK] = [
            isolate_scoped_egress(document) for document in live.processes.profile_policies[NETWORK]
        ]
    connection = connect(client)
    planned = plan(client, connection, historical)
    assert planned["ready"], planned["blockers"]
    result = load(client, connection, planned)
    assert result["state"] == "succeeded", result
    persisted = next(
        profile
        for profile in client.get("/api/policy-profiles").json()
        if profile["id"] == historical["id"]
    )
    assert persisted["policies"] == original
    active = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert active["state"] == "matched", active
    if scoped:
        allowlist = next(
            item
            for item in live.processes.profile_policies[NETWORK]
            if item["metadata"]["name"] == "non-system-dns-https-allowlist"
        )
        assert {"key": "k8s:" + EGRESS_SCOPE, "operator": "DoesNotExist"} in allowlist["spec"][
            "endpointSelector"
        ]["matchExpressions"]
    gvisor = next(
        document
        for document in live.processes.profile_policies[VAPS]
        if document["metadata"]["name"] == "straightjacket-gvisor-backstop"
    )
    excluded = gvisor["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0][
        "values"
    ]
    assert (PROCESSING_NAMESPACE in excluded) is (mode != "legacy")
    if mode == "legacy":
        live.processes.namespace_names.append(PROCESSING_NAMESPACE)
        pod = pod_value("unreviewed-engine", "engine", PROCESSING_NAMESPACE)
        pod["metadata"]["labels"] = {"system": "true", "processing-enabled": "true"}
        pod["spec"].pop("runtimeClassName")
        live.processes.created_pods[(PROCESSING_NAMESPACE, "unreviewed-engine")] = pod
        denied = review(client, connection, historical)
        assert denied.status_code == 409 and "outside the gVisor boundary" in denied.text


def test_new_processing_exempt_profile_cannot_upgrade_a_legacy_cluster(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    install_mode(live, "legacy")
    connection = connect(client)
    result = review(client, connection, baseline)
    assert result.status_code == 409 and "always-on processing reservation" in result.text
    assert live.processes.profile_writes == 0


def test_enabled_processing_rejects_legacy_profiles_without_misclassifying_engine_pods(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    historical = historical_profile(client, baseline)
    install_mode(live, "enabled")
    live.processes.namespace_names.append(PROCESSING_NAMESPACE)
    engine = pod_value("engine-query", "query", PROCESSING_NAMESPACE)
    engine["spec"].pop("runtimeClassName")
    engine["spec"]["nodeName"] = "processing-one"
    live.processes.created_pods[(PROCESSING_NAMESPACE, "engine-query")] = engine
    connection = connect(client)
    result = review(client, connection, historical)
    assert result.status_code == 409 and "target enabled processing" in result.text
    planned = plan(client, connection, baseline)
    assert planned["ready"], planned["blockers"]
    assert load(client, connection, planned)["state"] == "succeeded"


@pytest.mark.parametrize(
    "damage", ["missing", "audit", "subset-binding", "open-network", "invalid-cel"]
)
def test_profile_reviews_require_actual_complete_reservation_not_metadata(live_client, damage):
    client, live = live_client
    baseline = enable_profiles(client, live)
    policies = live.processes.profile_policies
    pod_guard = next(
        document
        for document in policies[VAPS]
        if document["metadata"]["name"] == "straightjacket-processing-pods"
    )
    pod_guard["metadata"]["labels"] = {"straightjacket.dev/processing-ready": "true"}
    binding = next(
        document
        for document in policies[BINDINGS]
        if document["metadata"]["name"] == "straightjacket-processing-pods"
    )
    if damage == "missing":
        policies[VAPS].remove(pod_guard)
    elif damage == "audit":
        binding["spec"]["validationActions"] = ["Audit"]
    elif damage == "subset-binding":
        binding["spec"]["matchResources"] = {"objectSelector": {"matchLabels": {"reviewed": "yes"}}}
    elif damage == "open-network":
        next(
            document
            for document in policies[NETWORK]
            if document["metadata"]["name"] == "processing-default-deny"
        )["spec"].pop("egressDeny")
    else:
        pod_guard["status"] = {"typeChecking": {"expressionWarnings": [{"warning": "invalid"}]}}
    connection = connect(client)
    result = review(client, connection, baseline)
    assert result.status_code == 409, result.text
    assert live.processes.profile_writes == 0
    active = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert active["state"] == "unknown" and "namespace scope" in active["errors"]


def test_reservation_loss_between_review_and_profile_apply_stops_before_writes(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    connection = connect(client)
    planned = plan(client, connection, baseline)
    live.processes.profile_policies[NETWORK] = [
        document
        for document in live.processes.profile_policies[NETWORK]
        if document["metadata"]["name"] != "processing-default-deny"
    ]
    result = load(client, connection, planned)
    assert result["state"] == "error" and live.processes.profile_writes == 0


def test_workbench_reads_legacy_authority_and_fences_processing_mode_changes(live_client):
    client, live = live_client
    live.processes.scope_policies = installed_namespace_scope("legacy")
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/network"
    planned = client.post(path + "/plan", json=bundle())
    assert planned.status_code == 200, planned.text
    live.processes.scope_policies = installed_namespace_scope("enabled")
    result = completed(
        client,
        client.post(
            path + "/apply",
            json={"plan": planned.json()["id"], "acknowledge_network_change": True},
        ),
    )
    assert result["state"] == "error" and live.processes.network_policies == []


def test_workbench_rejects_new_exemptions_without_the_reservation(live_client):
    client, live = live_client
    live.processes.scope_policies[VAPS] = [
        document
        for document in live.processes.scope_policies[VAPS]
        if document["metadata"]["name"] != "straightjacket-processing-pods"
    ]
    connection = connect(client)
    result = client.post(
        "/api/live/connections/" + connection["id"] + "/network/plan", json=bundle()
    )
    assert result.status_code == 409 and live.processes.policy_dry_runs == 0
