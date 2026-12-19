import copy
import re
from datetime import UTC, datetime, timedelta

import pytest
from straightjacket_profiles.inspection import certificate, certificate_name
from test_live import connect
from test_live import live_client as live_client
from test_profiles import custom, enable_profiles, load, network, plan


def enable_inspection(live):
    live.processes.inspection_configuration = {
        "metadata": {
            "name": "straightjacket-inspection",
            "namespace": "straightjacket-system",
            "uid": "inspection-config-uid",
            "resourceVersion": "1",
            "labels": {"straightjacket.dev/managed-by": "pulumi-inspection"},
        },
        "data": {
            "format": "straightjacket.inspection/v1",
            "mode": "managed-envoy",
            "issuer": "straightjacket-inspection",
            "issuer_expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    }
    live.processes.inspection_issuer = {
        "metadata": {
            "name": "straightjacket-inspection",
            "namespace": "straightjacket-system",
            "uid": "issuer-uid",
            "resourceVersion": "1",
            "generation": 1,
        },
        "spec": {"ca": {"secretName": "inspection-issuer"}},
        "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]},
    }


def https_policy(host="new.example.com"):
    document = network()
    document["spec"]["egress"] = [
        {
            "toFQDNs": [{"matchName": host}],
            "toPorts": [
                {
                    "ports": [{"port": "443", "protocol": "TCP"}],
                    "serverNames": [host],
                    "terminatingTLS": {
                        "secret": {"namespace": "straightjacket-system", "name": "lab-proxy-tls"}
                    },
                    "originatingTLS": {
                        "secret": {"namespace": "straightjacket-system", "name": "lab-origin-trust"}
                    },
                    "rules": {"http": [{"host": "^" + re.escape(host) + "(?::443)?$"}]},
                }
            ],
        }
    ]
    return document


def test_profile_issues_before_grant_and_keeps_immutable_snapshot(live_client):
    client, live = live_client
    baseline = enable_profiles(client, live)
    enable_inspection(live)
    profile = custom(client, baseline, https_policy())
    original = copy.deepcopy(profile["policies"])
    connection = connect(client)
    review = plan(client, connection, profile)
    assert review["ready"] and live.processes.inspection_certificates == []
    assert review["actions"][0]["action"] == "prepare"
    result = load(client, connection, review)
    assert result["state"] == "succeeded", result
    assert live.processes.profile_events == ["certificate", "policy"]
    actual = live.processes.profile_policies["/apis/cilium.io/v2/ciliumnetworkpolicies"][0]
    assert actual["spec"]["egress"][0]["toPorts"][0]["terminatingTLS"]["secret"][
        "name"
    ] == certificate_name(["new.example.com"])
    saved = next(
        item for item in client.get("/api/policy-profiles").json() if item["id"] == profile["id"]
    )
    assert saved["policies"] == original
    active = client.get("/api/live/connections/" + connection["id"] + "/profiles/active").json()
    assert active["state"] == "matched" and active["enforcement_verified"] is False
    again = load(client, connection, plan(client, connection, profile))
    assert again["state"] == "succeeded" and len(live.processes.inspection_certificates) == 1


@pytest.mark.parametrize("failure", ["creation", "policy-drift"])
def test_certificate_failure_or_concurrent_policy_change_never_grants_access(live_client, failure):
    client, live = live_client
    baseline = enable_profiles(client, live)
    enable_inspection(live)
    profile = custom(client, baseline, https_policy())
    connection = connect(client)
    review = plan(client, connection, profile)
    live.processes.inspection_fail_creation = failure == "creation"
    live.processes.inspection_drift_after_create = failure == "policy-drift"
    result = load(client, connection, review)
    assert result["state"] == "error", result
    assert live.processes.profile_writes == 0
    assert live.processes.profile_record is None
    assert len(live.processes.inspection_certificates) == int(failure == "policy-drift")


@pytest.mark.parametrize(
    "failure", ["issuer-expired", "foreign-certificate", "wrong-names", "managed-gate"]
)
def test_inspection_review_refuses_unsafe_certificate_state(live_client, failure):
    client, live = live_client
    baseline = enable_profiles(client, live)
    enable_inspection(live)
    profile = custom(client, baseline, https_policy())
    connection = connect(client)
    if failure == "managed-gate":
        live.processes.inspection_configuration["data"]["mode"] = "managed-envoy-commit"
    elif failure == "issuer-expired":
        live.processes.inspection_configuration["data"]["issuer_expires_at"] = (
            "2000-01-01T00:00:00Z"
        )
    else:
        existing = certificate(["new.example.com"])
        existing["metadata"].update(uid="certificate-uid", resourceVersion="1")
        if failure == "foreign-certificate":
            existing["metadata"]["labels"] = {}
        else:
            existing["spec"]["dnsNames"] = ["other.example.com"]
        live.processes.inspection_certificates = [existing]
    response = client.post(
        "/api/live/connections/" + connection["id"] + "/profiles/plan",
        json={"profile": profile["id"], "revision": profile["revision"]},
    )
    assert response.status_code == 409, response.text
    assert live.processes.profile_writes == 0
