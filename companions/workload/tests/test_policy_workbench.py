import pytest
from test_live import completed, connect
from test_live import live_client as live_client

from straightjacket_companion.policy_workbench import NetworkBundle


def bundle(**changes):
    return {
        "name": "pair",
        "source": {"namespace": "payments", "labels": "app=frontend"},
        "destination": {"namespace": "orders", "labels": "app=backend"},
        "pair_ports": ["8080"],
        **changes,
    }


def test_native_policy_matrix_keeps_peers_dns_and_tls_separate():
    tls = {
        "server_names": ["api.example.com"],
        "terminating_secret": "service-tls",
        "upstream_secret": "origin-ca",
    }
    for pair, inspected, egress in (
        (True, False, False),
        (True, True, False),
        (False, False, True),
        (True, False, True),
        (True, True, True),
    ):
        value = NetworkBundle.model_validate(
            bundle(
                destination=bundle()["destination"] if pair else None,
                pair_tls=tls if inspected else None,
                egress_tls=tls if egress else None,
            )
        )
        documents = value.manifests("bundle-id")
        outgoing = documents[-1]["spec"]["egress"]
        if pair:
            assert documents[0]["metadata"]["namespace"] == "orders"
            assert (
                outgoing[0]["toEndpoints"][0]["matchLabels"]["k8s:io.kubernetes.pod.namespace"]
                == "orders"
            )
            assert ("terminatingTLS" in outgoing[0]["toPorts"][0]) is inspected
        if egress:
            external = next(rule for rule in outgoing if "toFQDNs" in rule)
            assert external["toPorts"][0]["ports"] == [{"port": "443", "protocol": "TCP"}]
            assert "originatingTLS" in external["toPorts"][0]
        if inspected or egress:
            dns = outgoing[-1]["toPorts"][0]
            assert dns["rules"] == {"dns": [{"matchName": "api.example.com"}]}
            assert {item["protocol"] for item in dns["ports"]} == {"UDP", "TCP"}
        assert all("policyTypes" not in doc["spec"] for doc in documents)


def test_plan_apply_and_replace_require_review_and_preserve_scope(live_client):
    client, live = live_client
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/network"
    planned = client.post(path + "/plan", json=bundle())
    assert planned.status_code == 200, planned.text
    assert live.processes.policy_dry_runs == 2 and not live.processes.network_policies
    assert (
        client.post(
            path + "/apply",
            json={
                "plan": planned.json()["id"],
                "acknowledge_network_change": False,
            },
        ).status_code
        == 422
    )
    result = completed(
        client,
        client.post(
            path + "/apply",
            json={
                "plan": planned.json()["id"],
                "acknowledge_network_change": True,
            },
        ),
    )
    assert result["state"] == "succeeded", result
    assert len(result["result"]["applied"]) == 2
    assert result["result"]["enforcement_verified"] is False
    live.processes.network_policies[0]["metadata"]["annotations"]["operator-note"] = "retain"
    updated = client.post(path + "/plan", json=bundle(pair_ports=["8443"]))
    assert updated.status_code == 200, updated.text
    assert "resourceVersion" in updated.json()["yaml"]
    assert "operator-note: retain" in updated.json()["yaml"]
    assert "'8080'" in updated.json()["previous_yaml"]
    live.processes.network_policies[0]["metadata"]["resourceVersion"] = "999"
    failed = completed(
        client,
        client.post(
            path + "/apply",
            json={
                "plan": updated.json()["id"],
                "acknowledge_network_change": True,
            },
        ),
    )
    assert failed["state"] == "error" and "nothing was applied" in failed["message"]
    assert len(live.processes.network_policies) == 2
    assert (
        client.post(
            path + "/plan",
            json=bundle(
                destination={"namespace": "other", "labels": "app=backend"},
            ),
        ).status_code
        == 409
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"source": {"namespace": "kube-system", "labels": "app=frontend"}},
        {
            "source": {
                "namespace": "payments",
                "labels": "k8s:io.kubernetes.pod.namespace=kube-system",
            }
        },
        {"destination": None},
    ],
)
def test_system_or_unscoped_policy_targets_are_rejected(live_client, changes):
    client, _ = live_client
    connection = connect(client)
    result = client.post(
        "/api/live/connections/" + connection["id"] + "/network/plan", json=bundle(**changes)
    )
    assert result.status_code == 422, result.text
