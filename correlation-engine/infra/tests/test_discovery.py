from copy import deepcopy

import pytest

from straightjacket_engine_infra.discovery import api_peers

SERVICE = {"clusterIP": "10.105.0.1", "ports": [{"port": 443, "protocol": "TCP"}]}
SUBSETS = [
    {
        "addresses": [{"ip": "10.106.0.4"}],
        "ports": [{"name": "https", "port": 443, "protocol": "TCP"}],
    }
]


def test_api_peer_snapshot_includes_service_and_only_ready_exact_endpoints() -> None:
    subsets = deepcopy(SUBSETS)
    subsets[0]["notReadyAddresses"] = [{"ip": "10.106.0.9"}]
    result = api_peers(SERVICE, subsets, "10.105.0.0/24")
    assert result["cidrs"] == ["10.105.0.1/32", "10.106.0.4/32"]
    assert result["ports"] == [443]
    assert result["verified_connectivity"] is False


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1", "169.254.169.254", "224.0.0.1", "::1"])
def test_api_discovery_never_exports_unsafe_or_guessed_peers(address: str) -> None:
    subsets = deepcopy(SUBSETS)
    subsets[0]["addresses"] = [{"ip": address}]
    with pytest.raises(ValueError):
        api_peers(SERVICE, subsets, "10.105.0.0/24")


def test_missing_or_unexpected_service_and_endpoints_fail_closed() -> None:
    with pytest.raises(ValueError, match="snapshot"):
        api_peers(SERVICE, [], "10.105.0.0/24")
    with pytest.raises(ValueError, match="differs"):
        api_peers({**SERVICE, "clusterIP": "10.101.0.1"}, SUBSETS, "10.105.0.0/24")
    subsets = deepcopy(SUBSETS)
    subsets[0]["ports"][0]["protocol"] = "UDP"
    with pytest.raises(ValueError, match="incomplete"):
        api_peers(SERVICE, subsets, "10.105.0.0/24")
