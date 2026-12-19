import copy
import json
from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import LabMocks
from test_processing_admission import evaluate

from straightjacket.config import InspectionGateConfig, NetworkConfig, PkiConfig, Settings
from straightjacket.lab import Lab


def gate_settings() -> Settings:
    return Settings(
        "test",
        "subscription",
        "tenant",
        inspection_gate=InspectionGateConfig(
            enabled=True,
            image="registry.example.test/gate@sha256:" + "a" * 64,
            brokers=["broker.example.test:9093"],
            kafka_cluster_id="test-cluster",
            topic_id="AAAAAAAAAAEAAAAAAAAAAg",
        ),
        network=NetworkConfig(shared_egress_denies=True),
        pki=PkiConfig(managed_inspection=True, additional_domains=["cert-only.example.test"]),
    )


def test_gate_requires_reviewed_dependencies() -> None:
    with pytest.raises(ValueError, match="digest"):
        InspectionGateConfig(enabled=True, image="registry.example.test/gate:latest")
    with pytest.raises(ValueError, match="managed_inspection"):
        Settings("test", "subscription", "tenant", inspection_gate=gate_settings().inspection_gate)


def test_gate_admission_blocks_additive_grants(tmp_path: Path) -> None:
    routes = gate_settings().inspected_routes
    assert routes is not None
    web = routes.policies["CiliumClusterwideNetworkPolicy//non-system-dns-https-allowlist"]
    # Offline discovery only; use the actual rendered objects for CEL evaluation.
    crd = tmp_path / "ccnp.yaml"
    crd.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "ciliumclusterwidenetworkpolicies.cilium.io"},
                "spec": {
                    "scope": "Cluster",
                    "group": "cilium.io",
                    "names": {
                        "kind": web["kind"],
                        "plural": "ciliumclusterwidenetworkpolicies",
                        "singular": "ciliumclusterwidenetworkpolicy",
                    },
                    "versions": [
                        {
                            "name": "v2",
                            "served": True,
                            "storage": True,
                            "schema": {
                                "openAPIV3Schema": {
                                    "type": "object",
                                    "x-kubernetes-preserve-unknown-fields": True,
                                },
                            },
                        }
                    ],
                },
            }
        )
    )
    evaluate(tmp_path, routes.admission, web, permitted=True, crd=crd)
    bare = copy.deepcopy(web)
    del bare["spec"]["egress"][1]["toPorts"][0]["listener"]
    evaluate(tmp_path, routes.admission, bare, permitted=False, crd=crd)
    wrong_root = copy.deepcopy(web)
    wrong_root["spec"]["egress"][1]["toPorts"][0]["originatingTLS"]["secret"]["name"] = "other"
    evaluate(tmp_path, routes.admission, wrong_root, permitted=False, crd=crd)
    network: dict = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "other", "namespace": "kube-user"},
        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]},
    }
    evaluate(tmp_path, routes.admission, network, permitted=False)
    network["spec"]["egress"] = []
    evaluate(tmp_path, routes.admission, network, permitted=True)


@pulumi.runtime.test
def test_managed_gate_orders_certificates_uses_private_identity_and_redirects_all_web(
    mocks: LabMocks, monkeypatch: pytest.MonkeyPatch
) -> pulumi.Output[None]:
    monkeypatch.setattr(
        "straightjacket.components.inspection.issuer_expiry", lambda _: "2030-01-01T00:00:00+00:00"
    )
    settings = gate_settings()
    lab = Lab(settings)
    assert lab.inspection_gate is not None

    def check(_: list[object]) -> None:
        config = mocks.resources["inspection-redirects"].inputs
        resources = {item["name"]: item for item in config["spec"]["resources"]}
        assert "cert-only.example.test" not in json.dumps(config)
        ports = set()
        for resource in mocks.resources.values():
            if resource.inputs.get("kind") not in (
                "CiliumNetworkPolicy",
                "CiliumClusterwideNetworkPolicy",
            ):
                continue
            for rule in resource.inputs["spec"].get("egress", []):
                if "toFQDNs" not in rule:
                    continue
                for port in rule["toPorts"]:
                    number = port["ports"][0]["port"]
                    ports.add(number)
                    assert "rules" not in port
                    listener = resources[port["listener"]["name"]]
                    chain = listener["filter_chains"][0]
                    manager = chain["filters"][0]["typed_config"]
                    observer = manager["http_filters"][0]["typed_config"]
                    assert observer["observability_mode"] is observer["failure_mode_allow"] is False
                    assert "source.address" in observer["request_attributes"]
                    assert observer["processing_mode"]["response_body_mode"] == "STREAMED"
                    assert manager["route_config"]["virtual_hosts"][0]["domains"] == [
                        "akingscote.co.uk",
                        "akingscote.co.uk:" + number,
                    ]
                    if number == "443":
                        name = port["terminatingTLS"]["secret"]["name"]
                        assert mocks.resources[name].inputs["spec"]["dnsNames"] == [
                            "akingscote.co.uk"
                        ]
                        assert any(
                            dep.endswith("::" + name)
                            for dep in mocks.dependencies["inspection-redirects"]
                        )
                        assert port["originatingTLS"]["secret"]["name"] == "lab-origin-trust"
                        assert chain["filter_chain_match"]["server_names"] == ["akingscote.co.uk"]
                    else:
                        assert "transport_socket" not in chain
        assert ports == {"443", "80"}
        assert any(
            dep.endswith("::inspection-redirects")
            for dep in mocks.dependencies["workloads-allowlist"]
        )
        spec = mocks.resources["inspection-gate-daemonset"].inputs["spec"]["template"]["spec"]
        assert not spec["automountServiceAccountToken"]
        assert spec["containers"][0]["image"] == settings.inspection_gate.image
        assert all(v.get("hostPath", {}).get("path") != "/" for v in spec["volumes"])
        assert "tls.key" not in json.dumps(mocks.resources["inspection-broker"].inputs)
        assert mocks.resources["inspection-egress-binding"].inputs["spec"]["validationActions"] == [
            "Deny"
        ]

    return pulumi.Output.all(lab.profile.record.id, lab.inspection_gate.envoy.id).apply(check)
