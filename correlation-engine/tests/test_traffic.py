import random
from unittest.mock import patch
from urllib.error import HTTPError

import pytest

from straightjacket_engine.traffic import NoRedirect, private_peer, request


@pytest.mark.parametrize("peer", ["127.0.0.1", "169.254.169.254", "8.8.8.8", "::1", "example.org"])
def test_random_ports_cannot_target_external_or_metadata_hosts(peer: str) -> None:
    with pytest.raises(ValueError):
        private_peer(peer)


def test_only_owned_peer_ports_are_probed_and_timeouts_are_not_claimed_denials() -> None:
    with patch(
        "straightjacket_engine.traffic.socket.create_connection",
        side_effect=TimeoutError("timed out"),
    ) as connect:
        event = request("peer-denied-probe", "10.1.2.3", "request-one", random.Random(7))
    assert connect.call_args.args[0][0] == "10.1.2.3"
    assert 1024 <= event["port"] <= 65535 and event["port"] != 8080
    assert event["outcome"] == "request-error"
    assert "denied" not in event["outcome"]


def test_redirect_is_not_followed_and_http_status_is_retained() -> None:
    assert NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.invalid") is None
    with patch("straightjacket_engine.traffic.build_opener") as build:
        build.return_value.open.side_effect = HTTPError(
            "https://akingscote.co.uk/", 302, "", {}, None
        )
        event = request("https", "10.1.2.3", "request-one", random.Random(4))
    assert event["status"] == 302
    assert event["url"].startswith("https://akingscote.co.uk/")
    assert "sj_milestone=request-one" in event["url"]
