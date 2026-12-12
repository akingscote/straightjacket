import copy
import json
from pathlib import Path

import pulumi
import pytest
from conftest import LabMocks
from straightjacket_profiles.inspection import certificate_name, compile_policy

from straightjacket.assets import read_yaml
from straightjacket.config import PkiConfig, Settings
from straightjacket.lab import Lab
from straightjacket.pki import generate, generate_issuer, issuer_expiry, run


def test_managed_policy_changes_only_the_certificate_reference() -> None:
    document = read_yaml("policies/workloads/dns-https-allowlist.yaml")
    original = copy.deepcopy(document)
    compiled, requests = compile_policy(document)
    assert document == original
    assert len(requests) == 1
    name = requests[0]["metadata"]["name"]
    assert name == certificate_name(["akingscote.co.uk"])
    expected = copy.deepcopy(document)
    expected["spec"]["egress"][1]["toPorts"][0]["terminatingTLS"]["secret"]["name"] = name
    assert compiled == expected
    assert compile_policy(compiled) == (compiled, requests)
    assert certificate_name(["b.example.com", "a.example.com"]) == certificate_name(
        ["a.example.com", "b.example.com", "a.example.com"]
    )
    assert certificate_name(["a.example.com"]) != certificate_name(["b.example.com"])


@pytest.mark.parametrize("field", ["serverNames", "originatingTLS", "rules"])
def test_managed_issuance_refuses_mismatched_or_unverified_routes(field: str) -> None:
    document = read_yaml("policies/workloads/dns-https-allowlist.yaml")
    document["spec"]["egress"][1]["toPorts"][0][field] = {}
    with pytest.raises(ValueError, match="matching exact"):
        compile_policy(document)


def test_intermediate_signs_new_destinations_without_replacing_root_or_proxy(
    tmp_path: Path,
) -> None:
    generate(tmp_path, ["initial.example.com"], 1)
    root_key = (tmp_path / "ca-key.pem").read_bytes()
    original_proxy = (tmp_path / "proxy.pem").read_bytes()
    generate_issuer(tmp_path, 1)
    issuer = (tmp_path / "issuer.pem").read_bytes()
    generate_issuer(tmp_path, 1)
    assert (tmp_path / "issuer.pem").read_bytes() == issuer
    assert (tmp_path / "ca-key.pem").read_bytes() == root_key
    assert (tmp_path / "proxy.pem").read_bytes() == original_proxy
    assert (tmp_path / "issuer-key.pem").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "issuer-bundle.pem").read_bytes().count(b"BEGIN CERTIFICATE") == 2
    assert root_key not in (tmp_path / "issuer-bundle.pem").read_bytes()
    assert issuer_expiry(tmp_path).endswith("+00:00")
    leaf = json.loads(
        run(
            [
                "cfssl",
                "gencert",
                f"-ca={tmp_path / 'issuer.pem'}",
                f"-ca-key={tmp_path / 'issuer-key.pem'}",
                "-",
            ],
            json.dumps(
                {
                    "CN": "new.example.com",
                    "hosts": ["new.example.com"],
                    "key": {"algo": "ecdsa", "size": 256},
                }
            ),
        )
    )
    (tmp_path / "new.pem").write_text(leaf["cert"])
    run(
        [
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-CAfile",
            str(tmp_path / "ca.pem"),
            "-untrusted",
            str(tmp_path / "issuer.pem"),
            str(tmp_path / "new.pem"),
        ]
    )
    (tmp_path / "issuer-key.pem").unlink()
    with pytest.raises(ValueError, match="Incomplete inspection issuer"):
        generate_issuer(tmp_path, 2)


@pulumi.runtime.test
def test_signer_is_isolated_from_proxy_and_workload_identities(
    mocks: LabMocks, monkeypatch: pytest.MonkeyPatch
) -> pulumi.Output[None]:
    monkeypatch.setattr(
        "straightjacket.components.inspection.issuer_expiry", lambda _: "2030-01-01T00:00:00+00:00"
    )
    lab = Lab(Settings("test", "subscription", "tenant", pki=PkiConfig(managed_inspection=True)))
    assert lab.inspection is not None

    def check(_values: list[object]) -> None:
        assert "inspection-vault" in mocks.resources
        assert (
            mocks.resources["inspection-reader-role"]
            .inputs["scope"]
            .endswith("/inspection-vault/secrets/inspection-issuer")
        )
        assert "inspection-vault" not in mocks.resources["pki-reader-role"].inputs["scope"]
        federation = mocks.resources["inspection-federation"].inputs
        assert federation["subject"] == "system:serviceaccount:straightjacket-system:inspection-pki"
        cache = mocks.resources["inspection-cache"].inputs["spec"]["template"]["spec"]
        assert cache["nodeSelector"] == {"kubernetes.azure.com/mode": "system"}
        assert cache["serviceAccountName"] == "inspection-pki"
        assert "inspection-issuer" not in json.dumps(
            mocks.resources["certificates-proxy-class"].inputs
        )
        controller = mocks.resources["inspection-cert-manager"].inputs
        assert "--namespace=straightjacket-system" in controller["values"]["extraArgs"]
        assert mocks.resources["inspection-issuer"].inputs["spec"] == {
            "ca": {"secretName": "inspection-issuer"}
        }
        assert "PRIVATE KEY" not in json.dumps(
            {name: resource.inputs for name, resource in mocks.resources.items()}
        )

    return pulumi.Output.all(
        lab.inspection.configuration.id, lab.inspection.cache.id, lab.inspection.controller.id
    ).apply(check)
