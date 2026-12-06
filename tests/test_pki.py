import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pulumi
import yaml
from conftest import LabMocks

from straightjacket.config import Settings
from straightjacket.lab import Lab
from straightjacket.pki import VAULT_FILES, generate, run


def test_cfssl_keeps_root_key_local_and_issues_matching_proxy_bundle(tmp_path: Path) -> None:
    with TemporaryDirectory(dir=tmp_path) as temporary:
        directory = Path(temporary)
        generate(directory, ["akingscote.co.uk"], 1)
        root_key = (directory / "ca-key.pem").read_bytes()
        original_leaf = (directory / "proxy.pem").read_bytes()
        assert (directory / "ca-key.pem").stat().st_mode & 0o777 == 0o600
        assert directory.stat().st_mode & 0o777 == 0o700
        metadata_path = directory / "issuance.json"
        metadata = json.loads(metadata_path.read_text())
        metadata.pop("signing_profile_sha256")
        metadata_path.write_text(json.dumps(metadata))
        generate(directory, ["akingscote.co.uk"], 1)
        assert (directory / "ca-key.pem").read_bytes() == root_key
        assert (directory / "proxy.pem").read_bytes() != original_leaf
        key_usage = run(
            [
                "openssl",
                "x509",
                "-in",
                str(directory / "proxy.pem"),
                "-noout",
                "-ext",
                "keyUsage",
            ]
        )
        assert "Digital Signature" in key_usage
        assert "Key Encipherment" not in key_usage
        run(
            [
                "openssl",
                "verify",
                "-CAfile",
                str(directory / "ca.pem"),
                str(directory / "proxy.pem"),
            ]
        )
        assert "BEGIN PRIVATE KEY" in (directory / "proxy-bundle.pem").read_text()
        assert "ca-key.pem" not in VAULT_FILES.values()


@pulumi.runtime.test
def test_keyvault_csi_identity_scope_and_read_only_distribution(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(Settings("test", "subscription", "tenant"))

    def check(_values: list[object]) -> None:
        vault = mocks.resources["pki-vault"].inputs["properties"]
        assert vault["enableRbacAuthorization"] is True
        assert vault["enablePurgeProtection"] is True
        cluster = mocks.resources["aks"].inputs
        assert cluster["oidcIssuerProfile"]["enabled"] is True
        assert cluster["securityProfile"]["workloadIdentity"]["enabled"] is True
        assert (
            cluster["addonProfiles"]["azureKeyvaultSecretsProvider"]["config"][
                "enableSecretRotation"
            ]
            == "true"
        )
        trust = mocks.resources["certificates-trust-role"].inputs
        assert trust["scope"].endswith("/secrets/lab-root-ca")
        spec = mocks.resources["certificates-proxy-class"].inputs["spec"]
        objects = [
            yaml.safe_load(value)
            for value in yaml.safe_load(spec["parameters"]["objects"])["array"]
        ]
        assert not any("ca-key" in item["objectName"] for item in objects)
        synced = next(obj for obj in spec["secretObjects"] if obj["secretName"] == "lab-proxy-tls")
        assert synced["type"] == "kubernetes.io/tls"
        assert {item["objectName"] for item in synced["data"]} == {"proxy.pem"}
        assert len(spec["secretObjects"]) == 2
        public_root = next(
            obj for obj in spec["secretObjects"] if obj["secretName"] == "lab-root-ca"
        )
        assert public_root["data"] == [{"objectName": "ca.crt", "key": "ca.crt"}]
        assert {item["objectName"] for item in objects} == {"lab-root-ca", "lab-proxy-tls"}
        public_trust = mocks.resources["certificates-origin-trust"].inputs
        assert public_trust["metadata"]["name"] == "lab-origin-trust"
        assert "BEGIN CERTIFICATE" in _values[3]["ca.crt"]
        assert "PRIVATE KEY" not in _values[3]["ca.crt"]
        cache = mocks.resources["certificates-cache"].inputs["spec"]["template"]["spec"]
        assert cache["nodeSelector"] == {"kubernetes.io/os": "linux"}
        assert cache["tolerations"] == [{"operator": "Exists"}]
        assert "hostNetwork" not in cache and "hostPID" not in cache
        assert cache["volumes"][0]["csi"]["readOnly"] is True
        assert all("hostPath" not in volume for volume in cache["volumes"])
        assert not any(
            resource.typ.startswith("azure-native:keyvault:Secret")
            for resource in mocks.resources.values()
        )
        assert "BEGIN PRIVATE KEY" not in mocks.resources["pki-bootstrap"].inputs["create"]

    return pulumi.Output.all(
        lab.certificates.cache.id,
        lab.certificates.trust_role.id,
        lab.aks.cluster.id,
        lab.certificates.origin_trust.string_data,
    ).apply(check)
