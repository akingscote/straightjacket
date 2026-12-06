import pytest
from live_fakes import SUBSCRIPTIONS
from test_browser import prepare_discovered
from test_live import connect
from test_live import live_client as live_client


def test_certificate_links_resolve_only_csi_and_azure_resource_metadata(live_client):
    client, live = live_client
    prepare_discovered(client, live)
    connection = connect(client)
    live.processes.calls.clear()
    result = client.get("/api/live/connections/" + connection["id"] + "/certificates")
    assert result.is_success, result.text
    observed = result.json()
    assert {item["reference"] for item in observed["resources"]} == {
        "straightjacket-system/lab-root-ca",
        "straightjacket-system/lab-proxy-tls",
    }
    assert all(
        item["url"] == f"https://portal.azure.com/#resource/subscriptions/{SUBSCRIPTIONS[0]}"
        "/resourceGroups/lab-rg/providers/Microsoft.KeyVault/vaults/lab-vault"
        for item in observed["resources"]
    )
    assert observed["local_reference"] == "straightjacket-system/lab-origin-trust"
    assert "Kubernetes Secret" in observed["local_reason"]
    for argv, _ in live.processes.calls:
        assert not any(
            "/secrets/" in argument or argument.endswith("/secrets") for argument in argv
        )
        assert argv[1:3] != ["keyvault", "secret"]
        if argv[1:3] == ["keyvault", "show"]:
            assert argv[argv.index("--subscription") + 1] == SUBSCRIPTIONS[0]
            assert argv[argv.index("--query") + 1] == "{id:id,name:name}"


@pytest.mark.parametrize("failure", ["unbound", "foreign-vault", "changed-identity"])
def test_certificate_links_refuse_unverified_cluster_or_azure_targets(live_client, failure):
    client, live = live_client
    if failure != "unbound":
        prepare_discovered(client, live)
    connection = connect(client)
    live.processes.calls.clear()
    if failure == "foreign-vault":
        live.processes.certificate_vault_id = (
            f"/subscriptions/{SUBSCRIPTIONS[1]}/resourceGroups/lab-rg/"
            "providers/Microsoft.KeyVault/vaults/lab-vault"
        )
    elif failure == "changed-identity":
        live.processes.cluster_uid = "replaced-cluster"
    result = client.get("/api/live/connections/" + connection["id"] + "/certificates")
    assert result.status_code in (409, 502), result.text
    assert "resources" not in result.json()
    if failure != "foreign-vault":
        assert not any(argv[1:3] == ["keyvault", "show"] for argv, _ in live.processes.calls)
