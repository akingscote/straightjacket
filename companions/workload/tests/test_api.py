import sqlite3
from pathlib import Path

import pytest
import yaml
from conftest import REPOSITORY
from fastapi.testclient import TestClient

from straightjacket_companion.app import create_app


def manifest(name: str) -> str:
    return yaml.safe_dump(
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": "workloads"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": []},
        }
    )


def test_catalog_is_independent_and_tracks_selected_technologies(client: TestClient) -> None:
    health = client.get("/api/health").json()
    assert health["cluster_connected"] is health["streaming"] is False
    technologies = {item["id"]: item for item in client.get("/api/technologies").json()}
    assert {
        "cilium",
        "tetragon",
        "gateway",
        "keyvault",
        "csi",
        "cfssl",
        "bpfilter",
        "pcapng",
        "kyverno",
        "gvisor",
        "gvisor-telemetry",
    } <= technologies.keys()
    assert technologies["pcapng"]["stage"] == "not-selected"
    assert technologies["sentinel"]["stage"] == "not-selected"
    assert "Disabled by default" in technologies["sentinel"]["summary"]
    assert "isopcap" not in technologies
    assert len(client.get("/api/policies").json()) == 13
    for product in technologies.values():
        assert product["logo"].startswith("/static/logos/")
        assert client.get(product["logo"]).status_code == 200
    assert client.get("/api/cluster").status_code == 404


def test_default_repository_discovery_is_independent_of_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRAIGHTJACKET_REPOSITORY", raising=False)
    monkeypatch.chdir(tmp_path)
    with TestClient(
        create_app(database=tmp_path / "discovery.db"), base_url="http://localhost"
    ) as client:
        assert client.get("/api/health").json()["status"] == "ok"
        assert len(client.get("/api/policies").json()) == 13


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy\n"
        "metadata: {name: sandbox}\nspec: {validationActions: [Deny]}\n",
        "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\n"
        "metadata: {name: sandbox}\nhandler: runsc\n",
    ],
)
def test_sandbox_policies_can_be_managed_and_exported(client: TestClient, text: str) -> None:
    response = client.post("/api/policies", json={"yaml": text})
    assert response.status_code == 201
    policy = response.json()
    assert policy["namespace"] == ""
    exported = client.get(f"/api/policies/{policy['id']}/manifest")
    assert yaml.safe_load(exported.text) == yaml.safe_load(text)


def test_runtimeclass_is_not_treated_as_a_namespaced_policy(client: TestClient) -> None:
    text = (
        "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\n"
        "metadata: {name: invalid, namespace: workloads}\nhandler: runsc\n"
    )
    assert client.post("/api/policies", json={"yaml": text}).status_code == 422


def test_cluster_product_configurations_are_isolated_and_revision_checked(
    client: TestClient,
) -> None:
    clusters = client.get("/api/clusters").json()
    assert clusters[0]["id"] == "dev"
    created = client.post("/api/clusters", json={"name": "staging", "environment": "test"})
    assert created.status_code == 201
    other = created.json()["id"]
    path = "/api/clusters/dev/products/gvisor"
    detail = client.get(path).json()
    assert detail["configuration"]["revision"] == 0
    assert detail["shared_policies"]
    value = {
        "yaml": "platform: systrap\nreviewed: true\n",
        "notes": "Dev-only review",
        "revision": 0,
    }
    saved = client.put(path, json=value)
    assert saved.status_code == 200
    assert saved.json()["configuration"]["revision"] == 1
    assert client.put(path, json=value).status_code == 409
    different = client.get(f"/api/clusters/{other}/products/gvisor").json()
    assert different["configuration"]["notes"] == ""
    assert "reviewed" not in yaml.safe_load(different["configuration"]["yaml"])
    assert client.get("/api/clusters/missing/products/gvisor").status_code == 404
    assert client.get("/api/clusters/dev/products/missing").status_code == 404
    assert client.put(path, json={**value, "yaml": "[not, a, mapping]"}).status_code == 422


def test_policy_crud_revision_conflicts_and_export(client: TestClient) -> None:
    response = client.post("/api/policies", json={"yaml": manifest("test-policy")})
    assert response.status_code == 201
    policy = response.json()
    assert client.post("/api/policies", json={"yaml": manifest("test-policy")}).status_code == 409
    value = {
        "yaml": manifest("test-policy"),
        "revision": 1,
        "notes": "Reviewed",
        "stage": "reviewed",
    }
    updated = client.put(f"/api/policies/{policy['id']}", json=value).json()
    assert updated["revision"] == 2
    assert client.put(f"/api/policies/{policy['id']}", json=value).status_code == 409
    exported = client.get(f"/api/policies/{policy['id']}/manifest")
    assert yaml.safe_load(exported.text)["metadata"]["name"] == "test-policy"
    assert "attachment" in exported.headers["content-disposition"]
    assert client.delete(f"/api/policies/{policy['id']}?revision=1").status_code == 409
    assert client.delete(f"/api/policies/{policy['id']}?revision=2").status_code == 204


def test_legacy_profile_schema_migrates_without_losing_saved_data(tmp_path: Path) -> None:
    database = tmp_path / "legacy.db"
    with sqlite3.connect(database) as db:
        db.execute(
            """CREATE TABLE clusters (
            id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
            environment TEXT NOT NULL, notes TEXT NOT NULL)"""
        )
        db.execute("INSERT INTO clusters VALUES ('old', 'old-profile', 'test', 'Keep me')")
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as client:
        old = next(
            profile for profile in client.get("/api/clusters").json() if profile["id"] == "old"
        )
        assert old == {
            "id": "old",
            "name": "old-profile",
            "environment": "test",
            "notes": "Keep me",
            "context": "",
        }
        assert (
            client.put(
                "/api/clusters/old",
                json={
                    "name": "old-profile",
                    "notes": "Keep me",
                    "context": "linked-context",
                },
            ).status_code
            == 200
        )
        updated = client.put(
            "/api/clusters/old",
            json={
                "name": "renamed",
                "notes": "Old client omitted context",
            },
        )
        assert updated.json()["context"] == "linked-context"
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as client:
        old = next(
            profile for profile in client.get("/api/clusters").json() if profile["id"] == "old"
        )
        assert old["context"] == "linked-context"
        assert old["notes"] == "Old client omitted context"


def test_conflicting_bulk_import_rolls_back_all_documents(client: TestClient) -> None:
    response = client.post(
        "/api/import",
        json={
            "yaml": manifest("new-import")
            + "\n---\n"
            + client.get("/api/policies").json()[0]["yaml"],
        },
    )
    assert response.status_code == 409
    assert client.get("/api/policies?search=new-import").json() == []
    assert client.post(
        "/api/import",
        json={
            "yaml": manifest("one") + "\n---\n" + manifest("two"),
        },
    ).json() == {"imported": 2}


@pytest.mark.parametrize(
    "text",
    [
        "!!python/object/apply:os.system ['echo unsafe']",
        "kind: []\napiVersion: cilium.io/v2\n",
        "apiVersion: v1\nkind: Secret\nmetadata: {name: forbidden}\ndata: {}\n",
        "a: &a {}\nkind: NetworkPolicy\nspec: *a\n",
        "-----BEGIN PRIVATE KEY-----\nnot-a-key\n",
    ],
)
def test_invalid_or_sensitive_manifests_are_rejected(client: TestClient, text: str) -> None:
    assert client.post("/api/policies", json={"yaml": text}).status_code == 422


def test_links_and_technology_notes_persist(client: TestClient) -> None:
    assert (
        client.put(
            "/api/technologies/bpfilter",
            json={
                "stage": "blocked",
                "notes": "Review dataplane hook coexistence first.",
            },
        ).status_code
        == 200
    )
    technologies = client.get("/api/technologies").json()
    assert next(item for item in technologies if item["id"] == "bpfilter")["stage"] == "blocked"
    response = client.post(
        "/api/links",
        json={
            "name": "Custom tester",
            "technology_id": "cilium",
            "url": "http://localhost:9000",
            "command": "Manual setup instructions",
        },
    )
    assert response.status_code == 201
    assert client.delete(f"/api/links/{response.json()['id']}").status_code == 204
    assert (
        client.post(
            "/api/links",
            json={
                "name": "unsafe",
                "technology_id": "cilium",
                "url": "javascript:alert(1)",
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/links",
            json={
                "name": "unknown",
                "technology_id": "unknown",
                "url": "http://localhost",
            },
        ).status_code
        == 422
    )


def test_browser_write_and_host_boundaries(client: TestClient) -> None:
    assert (
        client.post(
            "/api/policies",
            json={"yaml": manifest("blocked")},
            headers={"origin": "http://evil.example"},
        ).status_code
        == 403
    )
    assert client.get("/api/health", headers={"host": "evil.example"}).status_code == 400
    assert "frame-ancestors 'none'" in client.get("/").headers["content-security-policy"]


@pytest.mark.parametrize(
    "path", ["/", "/static/app.js", "/static/live.js", "/static/operations.js", "/static/style.css"]
)
def test_frontend_responses_do_not_cache_mixed_module_versions(
    client: TestClient, path: str
) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert client.head(path).headers["cache-control"] == "no-store"
    if path.startswith("/static/"):
        unchanged = client.get(path, headers={"If-None-Match": response.headers["etag"]})
        assert unchanged.status_code == 304
        assert unchanged.headers["cache-control"] == "no-store"


def test_deleted_links_and_policy_notes_survive_restart(tmp_path: Path) -> None:
    database = tmp_path / "persistent.db"
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as first:
        for link in first.get("/api/links").json():
            assert first.delete(f"/api/links/{link['id']}").status_code == 204
        policy = first.get("/api/policies").json()[0]
        assert (
            first.put(
                f"/api/policies/{policy['id']}",
                json={
                    "yaml": policy["yaml"],
                    "revision": policy["revision"],
                    "stage": "reviewed",
                    "notes": "Local review retained.",
                },
            ).status_code
            == 200
        )
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as second:
        assert second.get("/api/links").json() == []
        policies = second.get("/api/policies").json()
        assert (
            next(item for item in policies if item["id"] == policy["id"])["notes"]
            == "Local review retained."
        )


def test_node_sizing_is_local_isolated_and_preserves_other_configuration(tmp_path: Path) -> None:
    def no_context_access() -> dict:
        raise AssertionError("Local configuration must not discover contexts or contact clusters.")

    database = tmp_path / "nodes.db"
    with TestClient(
        create_app(database, REPOSITORY, context_reader=no_context_access),
        base_url="http://localhost",
    ) as client:
        other = client.post("/api/clusters", json={"name": "other"}).json()["id"]
        path = "/api/clusters/dev/products/aks"
        assert (
            client.put(
                path,
                json={
                    "yaml": (
                        "vm_size: custom-size\nsystem_nodes: 3\nworkload_nodes: 1\n"
                        "workload_autoscaling_enabled: false\n"
                        "workload_autoscaling: {min: 1, max: 2, delay: 5m}\ncustom: keep\n"
                    ),
                    "notes": "Retain my review.",
                    "revision": 0,
                },
            ).status_code
            == 200
        )
        sizing = {"initial_nodes": 2, "min_nodes": 1, "max_nodes": 4, "revision": 1}
        response = client.put("/api/clusters/dev/node-sizing", json=sizing)
        assert response.status_code == 200
        saved = response.json()
        assert saved["configuration"]["notes"] == "Retain my review."
        assert saved["configuration_values"] == {
            "vm_size": "custom-size",
            "system_nodes": 3,
            "workload_nodes": 2,
            "workload_autoscaling_enabled": False,
            "workload_autoscaling": {"min": 1, "max": 4, "delay": "5m"},
            "custom": "keep",
        }
        assert client.put("/api/clusters/dev/node-sizing", json=sizing).status_code == 409
        overview = client.get("/api/clusters/dev/overview").json()
        assert overview["live"] is False
        assert overview["running_nodes"] is None
        assert overview["configurations"]["aks"]["revision"] == 2
        assert overview["configurations"]["aks"]["origin"] == "local override"
        other_overview = client.get(f"/api/clusters/{other}/overview").json()
        assert other_overview["configurations"]["aks"]["values"]["workload_nodes"] == 1
        assert other_overview["configurations"]["aks"]["revision"] == 0
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as client:
        assert (
            client.get("/api/clusters/dev/overview").json()["configurations"]["aks"]["values"][
                "workload_autoscaling"
            ]["max"]
            == 4
        )


@pytest.mark.parametrize(
    "invalid",
    [
        {"min_nodes": 3, "max_nodes": 2},
        {"initial_nodes": 3},
        {"initial_nodes": 0},
        {"min_nodes": True},
        {"max_nodes": "4"},
        {"initial_nodes": 1.5},
    ],
)
def test_invalid_node_sizing_does_not_change_the_profile(client: TestClient, invalid: dict) -> None:
    value = {"initial_nodes": 1, "min_nodes": 1, "max_nodes": 2, "revision": 0}
    assert client.put("/api/clusters/dev/node-sizing", json={**value, **invalid}).status_code == 422
    assert client.get("/api/clusters/dev/overview").json()["configurations"]["aks"]["revision"] == 0


def test_node_sizing_reports_missing_profiles_and_invalid_saved_mappings(
    client: TestClient,
) -> None:
    value = {"initial_nodes": 1, "min_nodes": 1, "max_nodes": 2, "revision": 0}
    assert client.get("/api/clusters/missing/overview").status_code == 404
    assert client.put("/api/clusters/missing/node-sizing", json=value).status_code == 404
    assert (
        client.put(
            "/api/clusters/dev/products/aks",
            json={"yaml": "workload_autoscaling: invalid\n", "notes": "", "revision": 0},
        ).status_code
        == 200
    )
    assert client.get("/api/clusters/dev/overview").json()["configurations"]["aks"]["values"] == {
        "workload_autoscaling": "invalid"
    }
    response = client.put("/api/clusters/dev/node-sizing", json={**value, "revision": 1})
    assert response.status_code == 422
    assert "use a mapping" in response.json()["detail"]


def test_legacy_workspace_domain_drafts_are_retained_separately(client: TestClient) -> None:
    path = "/api/clusters/dev/products/dns"
    detail = client.get(path).json()
    assert "presets" not in detail["product"]
    assert detail["configuration_values"]["allowed_domains"] == ["akingscote.co.uk"]
    values = {**detail["configuration_values"], "allowed_domains": ["api.example.com"]}
    value = {"yaml": yaml.safe_dump(values), "notes": "Local proposal.", "revision": 0}
    assert client.put(path, json=value).status_code == 200
    assert client.put(path, json=value).status_code == 409
    invalid = {**values, "allowed_domains": ["*.example.com"]}
    assert (
        client.put(path, json={**value, "yaml": yaml.safe_dump(invalid), "revision": 1}).status_code
        == 422
    )
    saved = client.get(path).json()
    assert saved["configuration_values"]["allowed_domains"] == ["api.example.com"]
    assert saved["configuration_values"]["https_port"] == 443
    assert saved["configuration"]["notes"] == "Local proposal."
    assert saved["configuration"]["revision"] == 1


def test_forensics_drafts_never_collect_evidence_or_read_contexts(tmp_path: Path) -> None:
    def no_context_access() -> dict:
        raise AssertionError("Saving a draft must not discover or contact clusters.")

    evidence = tmp_path / "not-created"
    database = tmp_path / "drafts.db"
    with TestClient(
        create_app(database, REPOSITORY, context_reader=no_context_access),
        base_url="http://localhost",
    ) as client:
        path = "/api/clusters/dev/products/forensics"
        detail = client.get(path).json()
        values = {**detail["configuration_values"], "output_directory": str(evidence)}
        response = client.put(
            path, json={"yaml": yaml.safe_dump(values), "notes": "Plan only.", "revision": 0}
        )
        assert response.status_code == 200
        assert not evidence.exists()
        assert client.get("/api/health").json()["cluster_connected"] is False
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as client:
        saved = client.get("/api/clusters/dev/products/forensics").json()
        assert saved["configuration_values"]["output_directory"] == str(evidence)
        assert saved["configuration"]["notes"] == "Plan only."
        assert not evidence.exists()


@pytest.mark.parametrize(
    ("product", "values"),
    [
        ("port-filtering", {"sctp_ports": ["65536"]}),
        ("port-filtering", {"tcp_ports": ["90-80"]}),
        ("port-filtering", {"icmp_mode": "sometimes"}),
        ("port-filtering", {"icmp_mode": "allow", "icmp_types": [8]}),
        ("ip-filtering", {"ipv4_ingress_allow": ["2001:db8::1"]}),
        ("ip-filtering", {"ipv6_egress_deny": ["192.0.2.0/24"]}),
        ("ip-filtering", {"ipv4_egress_allow": ["192.0.2.1/24"]}),
        ("ip-filtering", {"ipv6_ingress_deny": ["fe80::1%eth0"]}),
        ("ip-filtering", {"ipv4_ingress_allow": ["example.com"]}),
    ],
)
def test_invalid_network_drafts_do_not_persist(
    client: TestClient, product: str, values: dict
) -> None:
    path = f"/api/clusters/dev/products/{product}"
    before = client.get(path).json()["configuration"]
    response = client.put(path, json={"yaml": yaml.safe_dump(values), "notes": "", "revision": 0})
    assert response.status_code == 422
    assert client.get(path).json()["configuration"] == before


def test_network_drafts_preserve_legacy_fields_notes_and_profile_isolation(
    tmp_path: Path,
) -> None:
    def no_context_access() -> dict:
        raise AssertionError("Network drafts must not read contexts or contact clusters.")

    database = tmp_path / "networks.db"
    values = {
        "ipv4_ingress_allow": ["192.0.2.10", "198.51.100.0/24"],
        "ipv6_egress_deny": ["2001:db8::/32", "::1"],
        "operator_note": "keep",
    }
    with TestClient(
        create_app(database, REPOSITORY, context_reader=no_context_access),
        base_url="http://localhost",
    ) as client:
        other = client.post("/api/clusters", json={"name": "other"}).json()["id"]
        path = "/api/clusters/dev/products/ip-filtering"
        request = {"yaml": yaml.safe_dump(values), "notes": "My IP review.", "revision": 0}
        assert client.put(path, json=request).status_code == 200
        assert client.put(path, json=request).status_code == 409
        assert client.get(path).json()["configuration_values"] == values
        assert (
            client.get(f"/api/clusters/{other}/products/ip-filtering").json()[
                "configuration_values"
            ]["ipv4_ingress_allow"]
            == []
        )
        legacy = {"tcp_ports": ["443"], "icmp_types": ["8"]}
        assert (
            client.put(
                "/api/clusters/dev/products/port-filtering",
                json={"yaml": yaml.safe_dump(legacy), "notes": "Old types.", "revision": 0},
            ).status_code
            == 200
        )
    with TestClient(create_app(database, REPOSITORY), base_url="http://localhost") as client:
        saved = client.get(path).json()
        assert saved["configuration_values"] == values
        assert saved["configuration"]["notes"] == "My IP review."


def test_firewall_preview_uses_cilium_semantics_without_changing_policies(
    client: TestClient,
) -> None:
    policies = client.get("/api/policies").json()
    rules = [
        {
            "direction": "egress",
            "action": "allow",
            "peer_type": "fqdn",
            "peer": "api.openai.com",
            "protocol": "TCP",
            "ports": ["443"],
        },
        {
            "direction": "ingress",
            "action": "deny",
            "peer_type": "cidr",
            "peer": "2001:db8::1",
            "protocol": "UDP",
            "ports": ["8000-8100"],
        },
        {
            "direction": "egress",
            "action": "allow",
            "peer_type": "endpoints",
            "peer": "app=backend, k8s:io.kubernetes.pod.namespace=payments",
            "protocol": "SCTP",
            "ports": ["3868"],
        },
        {
            "direction": "egress",
            "action": "deny",
            "peer_type": "entity",
            "peer": "world",
            "protocol": "TCP",
            "ports": ["22"],
        },
    ]
    response = client.post("/api/networking/firewall-preview", json={"rules": rules})
    assert response.status_code == 200
    preview = response.json()
    assert preview["deployable"] is preview["live"] is False
    fragments = preview["fragments"]
    assert fragments["egress"][0]["toFQDNs"] == [{"matchName": "api.openai.com"}]
    assert fragments["ingressDeny"][0] == {
        "fromCIDR": ["2001:db8::1/128"],
        "toPorts": [{"ports": [{"port": "8000", "endPort": 8100, "protocol": "UDP"}]}],
    }
    assert fragments["egress"][1]["toEndpoints"][0]["matchLabels"]["app"] == "backend"
    assert fragments["egressDeny"][0]["toEntities"] == ["world"]
    assert "endpointSelector" not in fragments
    assert client.get("/api/policies").json() == policies
    assert (
        client.get("/api/clusters/dev/products/firewall-rules").json()["configuration"]["revision"]
        == 0
    )

    for invalid in (
        {**rules[0], "action": "deny"},
        {**rules[0], "direction": "ingress"},
        {**rules[1], "ports": []},
        {**rules[2], "peer": "app=backend, app=other"},
        {**rules[3], "peer": "anything"},
    ):
        assert (
            client.post("/api/networking/firewall-preview", json={"rules": [invalid]}).status_code
            == 422
        )
        assert (
            client.put(
                "/api/clusters/dev/products/firewall-rules",
                json={"yaml": yaml.safe_dump({"rules": [invalid]}), "notes": "", "revision": 0},
            ).status_code
            == 422
        )
