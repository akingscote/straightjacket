import json

import pytest

from straightjacket_telemetry import inspection_identity as identity


def test_private_inventory_checks_all_members_and_invalidates_changed_cri(monkeypatch):
    sandbox = "a" * 64
    containers = [
        {
            "id": digit * 64,
            "podSandboxId": sandbox,
            "metadata": {"name": name},
            "labels": {
                "io.kubernetes.pod.namespace": "kube-user",
                "io.kubernetes.pod.name": "agent",
                "io.kubernetes.pod.uid": "uid",
            },
            "state": "CONTAINER_RUNNING",
        }
        for name, digit in (("agent", "b"), ("sidecar", "c"))
    ]
    calls = []

    def host(args):
        if "ps" in args:
            return json.dumps(
                {
                    "containers": [
                        *containers,
                        {"labels": {"io.kubernetes.pod.namespace": "kube-system"}},
                    ]
                }
            ).encode()
        assert args[-2:] == ["inspectp", sandbox]
        return json.dumps(
            {
                "status": {
                    "metadata": {"name": "agent", "namespace": "kube-user", "uid": "uid"},
                    "id": sandbox,
                    "state": "SANDBOX_READY",
                    "network": {"ip": "10.0.0.2"},
                }
            }
        ).encode()

    def check(options):
        calls.append(options["container_id"])
        return calls[-1], sandbox

    monkeypatch.setattr(identity.node, "host_command", host)
    monkeypatch.setattr(identity.node, "verified_identity", check)
    excluded = frozenset(["kube-system"])
    snapshot = identity.inventory({}, excluded)
    assert snapshot["10.0.0.2"]["containers"] == {"agent": "b" * 64, "sidecar": "c" * 64}
    assert identity.inventory(snapshot, excluded) == snapshot
    assert calls == ["b" * 64, "c" * 64]
    containers[0]["id"] = "d" * 64
    monkeypatch.setattr(
        identity.node, "verified_identity", lambda opts: (opts["container_id"], "e" * 64)
    )
    with pytest.raises(ValueError, match="no longer belongs"):
        identity.inventory(snapshot, excluded)
