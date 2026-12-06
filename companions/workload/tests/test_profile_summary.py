import copy

import yaml
from conftest import REPOSITORY
from straightjacket_telemetry.guest_protocol import SYSCALL_NAMES

from straightjacket_companion.profile_summary import network_rules


def test_development_summary_separates_dns_lookup_from_connection_grants(client):
    profile = client.get("/api/policy-profiles").json()[0]
    response = client.get(
        f"/api/policy-profiles/{profile['id']}/summary?revision={profile['revision']}"
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["id"] == profile["id"] and result["revision"] == profile["revision"]
    expected_dns = sorted({next(iter(rule.values())) for rule in profile["dns_rules"]})
    assert result["dns"] == expected_dns
    assert len(result["dns"]) > 1
    external = [row for row in result["traffic"] if row["domains"]]
    assert {name for row in external for name in row["domains"]} == {"akingscote.co.uk"}
    assert {port for row in external for port in row["ports"]} == {"80 / TCP", "443 / TCP"}
    assert all("All workload namespaces" in row["scope"] for row in external)
    assert all("Excludes body-capture Pods" in row["scope"] for row in external)
    https = next(row for row in external if row["ports"] == ["443 / TCP"])
    assert https["tls_inspection"] and "HTTP rules apply" in https["checks"]
    dns = next(row for row in result["traffic"] if row["dns_queries"])
    assert dns["ports"] == ["53 / UDP", "53 / TCP"]
    assert "kube-dns" in dns["peers"][0]
    denies = [row for row in result["traffic"] if row["action"] == "Deny"]
    assert len(denies) == 1 and "1-79 / TCP" in denies[0]["ports"]
    assert all(row["peers"] != ["All peers"] for row in result["traffic"])
    assert all(item["state"] == "Included" for item in result["safeguards"])
    assert not result["warnings"]
    assert (
        client.get(
            f"/api/policy-profiles/{profile['id']}/summary?revision={profile['revision'] + 1}"
        ).status_code
        == 409
    )


def test_syscall_detail_comes_from_separate_capture_asset_not_profile_names(client):
    profile = client.get("/api/policy-profiles").json()[0]
    result = client.get(
        f"/api/policy-profiles/{profile['id']}/summary?revision={profile['revision']}"
    ).json()
    reference = yaml.safe_load((REPOSITORY / "assets/runtime/telemetry-policy.yaml").read_text())
    points = reference["trace_session"]["points"]
    numbers = sorted({int(point["name"].split("/")[2]) for point in points})
    assert result["syscalls"]["names"] == [SYSCALL_NAMES[number] for number in numbers]
    assert result["syscalls"]["stages"] == ["enter", "exit"]
    assert result["syscalls"]["points"] == len(points)
    assert "separate from this profile" in result["syscalls"]["basis"]
    assert result["host_monitoring"][0]["development_observation"] is True
    assert result["host_monitoring"][0]["actions"] == ["Post"]


def test_unrestricted_dns_is_not_mistaken_for_unrestricted_network_egress(client):
    profile = client.get("/api/policy-profiles").json()[0]
    saved = client.post(
        "/api/policy-profiles",
        json={
            "name": "Unrestricted lookups",
            "source": profile["id"],
            "revision": profile["revision"],
            "policies": profile["policies"],
            "dns": {**profile["dns"], "enabled": False},
        },
    )
    assert saved.status_code == 201, saved.text
    result = client.get(f"/api/policy-profiles/{saved.json()['id']}/summary?revision=1").json()
    assert result["dns"] == ["*"]
    assert {name for row in result["traffic"] for name in row["domains"]} == {"akingscote.co.uk"}
    assert all(row["peers"] != ["All peers"] for row in result["traffic"])


def test_cilium_summary_keeps_ip_exceptions_ports_scope_and_denies_separate():
    policy = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "sample", "namespace": "payments"},
        "spec": {
            "endpointSelector": {"matchLabels": {"app": "worker"}},
            "egress": [
                {
                    "toCIDRSet": [{"cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"]}],
                    "toPorts": [{"ports": [{"port": "8080", "endPort": 8082}]}],
                }
            ],
            "ingressDeny": [
                {
                    "fromCIDR": ["192.0.2.0/24"],
                    "toPorts": [{"ports": [{"port": "53", "protocol": "UDP"}]}],
                }
            ],
        },
    }
    rows, dns, warnings = network_rules(policy, default_deny=False)
    assert not dns and not warnings
    assert rows[0]["scope"] == "payments: app=worker"
    assert rows[0]["ports"] == ["8080-8082 / TCP"]
    assert rows[0]["ips"] == ["10.0.0.0/8 except 10.1.0.0/16"]
    assert rows[1]["action"] == "Deny" and rows[1]["direction"] == "Ingress"
    assert rows[1]["ips"] == ["192.0.2.0/24"]
    complex_rule = copy.deepcopy(policy)
    complex_rule["spec"]["egress"][0]["authentication"] = {"mode": "required"}
    rows, _, warnings = network_rules(complex_rule, default_deny=False)
    assert all(row["action"] == "Deny" for row in rows)
    assert warnings and "Advanced" in warnings[0]


def test_networkpolicy_summary_preserves_named_ports_and_namespace_peer_intersection():
    policy = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "pods", "namespace": "shop"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {"matchLabels": {"team": "web"}},
                            "podSelector": {"matchLabels": {"app": "frontend"}},
                        }
                    ],
                    "ports": [{"port": "https"}],
                }
            ],
            "egress": [],
        },
    }
    rows, _, warnings = network_rules(policy, default_deny=False)
    assert not warnings and len(rows) == 1
    assert rows[0]["ports"] == ["https / TCP"]
    assert rows[0]["peers"] == ["Namespaces: team=web; app=frontend"]
    assert rows[0]["direction"] == "Ingress"


def test_noncanonical_baseline_is_not_presented_as_a_verified_safeguard(client):
    profile = client.get("/api/policy-profiles").json()[0]
    policies = [yaml.safe_load(text) for text in profile["policies"]]
    binding = next(item for item in policies if item["kind"] == "ValidatingAdmissionPolicyBinding")
    binding["spec"]["validationActions"] = ["Audit"]
    saved = client.post(
        "/api/policy-profiles",
        json={
            "name": "Review only",
            "source": profile["id"],
            "revision": profile["revision"],
            "policies": [yaml.safe_dump(item) for item in policies],
        },
    )
    assert saved.status_code == 201, saved.text
    result = client.get(f"/api/policy-profiles/{saved.json()['id']}/summary?revision=1").json()
    assert result["warnings"]
    assert (
        next(item for item in result["safeguards"] if item["name"] == "gVisor sandbox")["state"]
        == "Partial"
    )
