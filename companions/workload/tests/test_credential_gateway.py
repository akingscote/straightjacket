import json
from pathlib import Path

import pytest
import yaml
from test_live import completed, connect
from test_live import live_client as live_client

from straightjacket_companion.credential_gateway import CredentialRoute

VALUE = {
    "caller_namespace": "swarm-example",
    "caller_labels": "straightjacket.dev/library-bundle=agent-swarm",
    "upstream_host": "api.openai.com",
    "path_prefix": "/v1/chat/completions",
    "methods": ["POST"],
    "secret_name": "swarm-openai-api-key",
    "header": "Authorization",
}


def test_gateway_manifests_match_independent_go_cli_contract():
    fixture = Path(__file__).resolve().parents[3] / "cli/pkg/credentials/testdata/route.json"
    route = CredentialRoute(
        caller_namespace="workloads",
        caller_labels="app=worker",
        upstream_host="api.example.test",
        path_prefix="/v1/chat",
        secret_name="provider-key",
    )
    assert route.manifests() == json.loads(fixture.read_text())


def test_gateway_manifests_are_fixed_scope_and_keep_secret_values_out():
    documents = CredentialRoute(**VALUE).manifests()
    assert [item["kind"] for item in documents] == [
        "Backend",
        "HTTPRouteFilter",
        "HTTPRoute",
        "CiliumNetworkPolicy",
        "CiliumNetworkPolicy",
    ]
    rendered = yaml.safe_dump_all(documents)
    assert "DynamicResolver" not in rendered
    assert "Bearer " not in rendered and "sk-" not in rendered
    backend, credential_filter, route, caller, gateway = documents
    assert backend["spec"] == {
        "endpoints": [{"fqdn": {"hostname": "api.openai.com", "port": 443}}],
        "tls": {
            "sni": "api.openai.com",
            "wellKnownCACertificates": "System",
        },
    }
    assert credential_filter["spec"]["credentialInjection"] == {
        "overwrite": True,
        "header": "Authorization",
        "credential": {"valueRef": {"name": "swarm-openai-api-key"}},
    }
    assert route["spec"]["rules"][0]["filters"][0] == {
        "type": "URLRewrite",
        "urlRewrite": {"hostname": "api.openai.com"},
    }
    assert caller["spec"]["egress"][0]["toPorts"][0]["ports"] == [
        {"port": "8080", "protocol": "TCP"}
    ]
    assert gateway["spec"]["egress"][-2] == {
        "toEndpoints": [
            {
                "matchLabels": {
                    "k8s:io.kubernetes.pod.namespace": "straightjacket-system",
                    "k8s:control-plane": "envoy-gateway",
                }
            }
        ],
        "toPorts": [{"ports": [{"port": "18000", "protocol": "TCP"}]}],
    }
    assert gateway["spec"]["egress"][-1] == {
        "toFQDNs": [{"matchName": "api.openai.com"}],
        "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"upstream_host": "*.openai.com"}, "exact lowercase"),
        ({"upstream_host": "https://api.openai.com"}, "exact lowercase"),
        ({"path_prefix": "/v1/../admin"}, "traversal"),
        ({"path_prefix": "/v1?token=x"}, "absolute HTTP"),
        ({"methods": ["POST", "POST"]}, "listed once"),
        ({"header": "Host"}, "routing or framing"),
        ({"header": "Content-Length"}, "routing or framing"),
        ({"header": "x bad"}, "RFC token"),
        ({"secret_name": "lab-proxy-tls"}, "PKI trust/proxy"),
    ],
)
def test_credential_route_input_rejects_unsafe_scope(change, message):
    with pytest.raises(ValueError, match=message):
        CredentialRoute(**{**VALUE, **change})


def test_gateway_plan_and_apply_are_narrow_reviewed_and_secret_blind(live_client):
    client, live = live_client
    connection = connect(client)
    root = "/api/live/connections/" + connection["id"] + "/credential-gateway"
    status = client.get(root)
    assert status.status_code == 200
    assert status.json()["controller_ready"] and status.json()["secret_values_read"] is False
    planned = completed(client, client.post(root + "/plan", json=VALUE))
    assert planned["state"] == "succeeded", planned
    plan = planned["result"]
    assert plan["matched_pods"] == 1
    assert plan["secret_reference"] == "straightjacket-system/swarm-openai-api-key"
    assert plan["secret_reference"] not in (plan["yaml"] or "") or "name:" in plan["yaml"]
    assert "credential-secret-uid" not in plan["yaml"]
    documents = list(yaml.safe_load_all(plan["yaml"]))
    assert len(documents) == 5
    assert all(
        document["metadata"]["labels"]["straightjacket.dev/managed-by"] == "companion"
        for document in documents
    )
    applied = completed(
        client,
        client.post(
            root + "/apply",
            json={
                "plan": plan["id"],
                "acknowledge_credential_route": True,
            },
        ),
    )
    assert applied["state"] == "succeeded", applied
    assert len(applied["result"]["applied"]) == 5
    assert len(live.processes.credential_resources) == 5
    assert applied["result"]["enforcement_verified"] is False
    assert not any(
        "sk-" in json.dumps(resource) for resource in live.processes.credential_resources.values()
    )


def test_gateway_rechecks_reviewed_pods_and_resource_versions(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/credential-gateway"
    plan = completed(client, client.post(root + "/plan", json=VALUE))["result"]
    live.processes.empty_workloads = True
    applied = completed(
        client,
        client.post(
            root + "/apply",
            json={
                "plan": plan["id"],
                "acknowledge_credential_route": True,
            },
        ),
    )
    assert applied["state"] == "error"
    assert "match at least one" in applied["message"]
    assert not live.processes.credential_resources


def test_gateway_reports_partial_writes_without_rollback(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/credential-gateway"
    plan = completed(client, client.post(root + "/plan", json=VALUE))["result"]
    live.processes.credential_fail_after = 2
    applied = completed(
        client,
        client.post(
            root + "/apply",
            json={
                "plan": plan["id"],
                "acknowledge_credential_route": True,
            },
        ),
    )
    assert applied["state"] == "error"
    assert "after 2 completed resource writes" in applied["message"]
    assert len(applied["result"]["applied"]) == 2
    assert len(live.processes.credential_resources) == 2


def test_gateway_refuses_stale_caller_scope_in_another_namespace(live_client):
    client, _live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/credential-gateway"
    planned = completed(client, client.post(root + "/plan", json=VALUE))["result"]
    applied = completed(
        client,
        client.post(
            root + "/apply",
            json={
                "plan": planned["id"],
                "acknowledge_credential_route": True,
            },
        ),
    )
    assert applied["state"] == "succeeded"
    moved = completed(
        client,
        client.post(
            root + "/plan",
            json={**VALUE, "caller_namespace": "swarm-new"},
        ),
    )
    assert moved["state"] == "error"
    assert "stale credential access" in moved["message"]


def test_gateway_missing_infrastructure_secret_and_confirmation_are_explicit(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"] + "/credential-gateway"
    rejected = client.post(
        root + "/apply",
        json={"plan": "pending", "acknowledge_credential_route": False},
    )
    assert rejected.status_code == 422
    live.processes.credential_gateway_ready = False
    disabled = client.get(root)
    assert disabled.status_code == 200 and disabled.json()["enabled"] is False
    blocked = completed(client, client.post(root + "/plan", json=VALUE))
    assert blocked["state"] == "error" and "Optional Envoy Gateway" in blocked["message"]
    assert blocked["message"].endswith("first.") or "first." in blocked["message"]
    live.processes.credential_gateway_ready = True
    missing = completed(client, client.post(root + "/plan", json=VALUE))
    assert missing["state"] == "succeeded"
    assert "Secret existence/key presence is not queried" in missing["result"]["warning"]
    assert not any(
        "secret" in argv for argv, _call in live.processes.calls if isinstance(argv, list)
    )
