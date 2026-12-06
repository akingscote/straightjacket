import copy

import pytest
import yaml
from conftest import REPOSITORY
from straightjacket_profiles import NativePolicies
from test_live import connect
from test_live import live_client as live_client
from test_profiles import enable_profiles, load, network, plan

from straightjacket_companion.profile_loader import ProfileLoader


def policy(name):
    return yaml.safe_load((REPOSITORY / f"assets/policies/cilium/{name}.yaml").read_text())


def validator():
    exclusions = policy("external-port-deny")["spec"]["endpointSelector"]["matchExpressions"][1]
    return NativePolicies(frozenset(exclusions["values"]))


def test_native_external_rules_preserve_dns_internal_scope_and_exact_http_destinations():
    deny, http = policy("external-port-deny"), policy("external-http")
    validator().validate(deny)
    validator().validate(http)
    rule = deny["spec"]["egressDeny"][0]
    assert rule["toEntities"] == ["world"]
    blocked = {protocol: set() for protocol in ("TCP", "UDP", "SCTP")}
    for port in rule["toPorts"][0]["ports"]:
        blocked[port["protocol"]].update(range(int(port["port"]), port["endPort"] + 1))
    all_ports = set(range(1, 65536))
    assert blocked["TCP"] == all_ports - {80, 443}
    assert blocked["UDP"] == blocked["SCTP"] == all_ports
    assert "ingress" not in deny["spec"] and "ingressDeny" not in deny["spec"]
    assert http["spec"]["egress"][0]["toFQDNs"] == [{"matchName": "akingscote.co.uk"}]
    assert http["spec"]["egress"][0]["toPorts"] == [
        {
            "ports": [{"port": "80", "protocol": "TCP"}],
            "rules": {"http": [{"host": "^akingscote\\.co\\.uk(?::80)?$"}]},
        }
    ]
    assert {
        "key": "k8s:straightjacket.dev/body-capture",
        "operator": "DoesNotExist",
    } in http["spec"]["endpointSelector"]["matchExpressions"]


@pytest.mark.parametrize(
    "change",
    [
        "system-exemption",
        "labels",
        "broad-http",
        "wrong-port",
        "missing-l7",
        "reversed-range",
        "boolean-range",
        "world-allow",
    ],
)
def test_native_external_adapter_rejects_weakened_scopes_and_uninspected_allows(change):
    document = copy.deepcopy(policy("external-port-deny" if "range" in change else "external-http"))
    if change == "system-exemption":
        document["spec"]["endpointSelector"]["matchExpressions"][1]["values"].append("default")
    elif change == "labels":
        document["spec"]["endpointSelector"] = {"matchLabels": {"system": "false"}}
    elif change == "broad-http":
        document["spec"]["egress"][0]["toFQDNs"] = [{"matchPattern": "*"}]
    elif change == "wrong-port":
        document["spec"]["egress"][0]["toPorts"][0]["ports"][0]["port"] = "8080"
    elif change == "missing-l7":
        document["spec"]["egress"][0]["toPorts"][0].pop("rules")
    elif change == "reversed-range":
        document["spec"]["egressDeny"][0]["toPorts"][0]["ports"][0]["endPort"] = 0
    elif change == "boolean-range":
        document["spec"]["egressDeny"][0]["toPorts"][0]["ports"][0]["endPort"] = True
    else:
        document["spec"]["egress"] = [{"toEntities": ["world"]}]
    with pytest.raises(ValueError):
        validator().validate(document)


def test_profile_reviews_and_applies_native_external_policies_without_a_separate_model(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    expected = {"sj-profile-external-port-deny", "sj-profile-external-http"}
    assert expected <= {entry["name"] for entry in baseline["entries"]}
    inventory = live.processes.profile_policies[
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
    ]
    inventory[:] = [item for item in inventory if item["metadata"]["name"] not in expected]
    connection = connect(client)
    review = plan(client, connection, baseline)
    assert review["ready"], review["blockers"]
    assert {
        item["key"].rsplit("/", 1)[-1]
        for item in review["actions"]
        if item["action"] == "create" and item["key"].startswith("Cilium")
    } == expected
    result = load(client, connection, review)
    assert result["state"] == "succeeded", result
    assert len(result["result"]["written"]) == 2
    path = "/api/live/connections/" + connection["id"] + "/profiles/" + baseline["id"] + "/status"
    assert all(item["state"] == "implemented" for item in client.get(path).json()["policies"])


@pytest.mark.parametrize("change", ["create", "delete"])
def test_native_cilium_changes_require_stopping_active_full_captures(
    live_client, monkeypatch, change
):
    client, live = live_client
    baseline = enable_profiles(client, live)
    original_guards = ProfileLoader.guards

    async def capturing(loader, connection, scope):
        guards = await original_guards(loader, connection, scope)
        return {**guards, "captures": ["captured-pod-uid"]}

    monkeypatch.setattr(ProfileLoader, "guards", capturing)
    policies = (
        baseline["policies"] + [yaml.safe_dump(network())]
        if change == "create"
        else [
            text
            for text in baseline["policies"]
            if yaml.safe_load(text)["metadata"]["name"] != "sj-profile-external-http"
        ]
    )
    saved = client.post(
        "/api/policy-profiles",
        json={
            "name": "Capture boundary",
            "source": baseline["id"],
            "revision": baseline["revision"],
            "policies": policies,
        },
    )
    assert saved.is_success, saved.text
    review = plan(client, connect(client), saved.json())
    assert not review["ready"]
    assert "Stop full HTTP captures before changing Cilium policies." in review["blockers"]
    assert live.processes.profile_writes == 0
