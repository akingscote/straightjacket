import base64
from types import SimpleNamespace

import pytest
import yaml
from conftest import KUBECONFIG

from straightjacket_engine_infra.components.cluster import decode_credentials


@pytest.mark.parametrize("change", ["server", "tls", "exec", "context"])
def test_provider_credentials_cannot_switch_cluster_disable_tls_or_execute_plugins(
    change: str,
) -> None:
    value = yaml.safe_load(KUBECONFIG)
    if change == "server":
        value["clusters"][0]["cluster"]["server"] = "https://target-lab.invalid"
    elif change == "tls":
        value["clusters"][0]["cluster"]["insecure-skip-tls-verify"] = True
    elif change == "exec":
        value["users"][0]["user"] = {"exec": {"command": "unreviewed"}}
    else:
        value["current-context"] = "other-cluster"
    credentials = SimpleNamespace(
        kubeconfigs=[
            SimpleNamespace(value=base64.b64encode(yaml.safe_dump(value).encode()).decode())
        ]
    )
    with pytest.raises(ValueError, match="verified HTTPS API"):
        decode_credentials(credentials, "engine.mock.invalid")


def test_aks_additional_token_is_not_retained_in_provider_credentials() -> None:
    value = yaml.safe_load(KUBECONFIG)
    value["users"][0]["user"]["token"] = "unused-test-token"
    credentials = SimpleNamespace(
        kubeconfigs=[
            SimpleNamespace(value=base64.b64encode(yaml.safe_dump(value).encode()).decode())
        ]
    )
    result = yaml.safe_load(decode_credentials(credentials, "engine.mock.invalid"))
    assert result["users"][0]["user"] == yaml.safe_load(KUBECONFIG)["users"][0]["user"]
    assert "unused-test-token" not in yaml.safe_dump(result)


def test_token_only_credentials_cannot_replace_the_certificate_identity() -> None:
    value = yaml.safe_load(KUBECONFIG)
    value["users"][0]["user"] = {"token": "test-token"}
    credentials = SimpleNamespace(
        kubeconfigs=[
            SimpleNamespace(value=base64.b64encode(yaml.safe_dump(value).encode()).decode())
        ]
    )
    with pytest.raises(ValueError, match="verified HTTPS API"):
        decode_credentials(credentials, "engine.mock.invalid")
