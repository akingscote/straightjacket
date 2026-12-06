import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from straightjacket_engine_console.app import create_app
from straightjacket_engine_console.engine import Engine, Settings

UID = "11111111-1111-4111-8111-111111111111"
WORKLOAD_UID = "22222222-2222-4222-8222-222222222222"


class FakeEngine(Engine):
    def __init__(self, directory: Path) -> None:
        super().__init__(
            Settings(
                name="Test processing engine",
                context="test-engine",
                kubeconfig=directory / "engine.kubeconfig",
                engine_cluster_uid=UID,
            )
        )
        self.observed_uid = UID
        self.configured_uid = UID
        self.reads: list[str] = []
        self.network_ready = True

    async def inspect(self, context: str) -> dict[str, str]:
        self.environment_for(context)
        return {"context": context, "server": "https://engine.test.invalid"}

    async def raw(self, connection, path):
        self.reads.append(path)
        if path.endswith("/namespaces/kube-system"):
            return {"metadata": {"uid": self.observed_uid}}
        if path.endswith("/engine-config"):
            return {
                "data": {
                    "config.json": json.dumps(
                        {
                            "engine_cluster_uid": self.configured_uid,
                            "cluster_uid": WORKLOAD_UID,
                        }
                    )
                }
            }
        if path.endswith("/engine-ca"):
            return {"data": {"ca.crt": "fixture public CA"}}
        if path.endswith("/services/kubernetes"):
            return {"spec": {"clusterIP": "10.105.0.1"}}
        if path.endswith("/endpoints/kubernetes"):
            return {
                "subsets": [
                    {
                        "addresses": [{"ip": "192.0.2.1"}],
                        "ports": [{"port": 443, "protocol": "TCP"}],
                    }
                ]
            }
        if path.endswith("/networkpolicies/engine-api-only"):
            return {
                "spec": {
                    "egress": [
                        {
                            "ports": [{"port": 443, "protocol": "TCP"}],
                            "to": [
                                {"ipBlock": {"cidr": address}}
                                for address in ("10.105.0.1/32", "192.0.2.1/32")
                            ],
                        }
                    ]
                }
            }
        if "/apis/apps/v1/namespaces/" in path:
            namespace, resource, name = path.split("/")[-3:]
            ready = 1 if self.network_ready else 0
            daemon = resource == "daemonsets"
            return {
                "kind": "DaemonSet" if daemon else "Deployment",
                "metadata": {"name": name, "namespace": namespace, "generation": 1},
                "spec": {"replicas": 1},
                "status": {
                    "observedGeneration": 1,
                    **(
                        {
                            "desiredNumberScheduled": 1,
                            "numberReady": ready,
                            "numberAvailable": ready,
                            "updatedNumberScheduled": ready,
                        }
                        if daemon
                        else {
                            "readyReplicas": ready,
                            "availableReplicas": ready,
                            "updatedReplicas": ready,
                        }
                    ),
                },
            }
        raise AssertionError(path)


@pytest.fixture
def live_client(tmp_path):
    engine = FakeEngine(tmp_path)
    with TestClient(
        create_app(engine),
        base_url="http://localhost",
        headers={"Origin": "http://localhost", "X-Processing-Tab": "test-tab"},
    ) as client:
        yield client, engine


def connect(client):
    response = client.post("/api/connections", json={})
    assert response.status_code == 201, response.text
    return response.json()
