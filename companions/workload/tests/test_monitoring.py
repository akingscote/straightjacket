import asyncio
from pathlib import Path

import pytest
from conftest import REPOSITORY
from live_fakes import SUBSCRIPTIONS, WORKSPACE_ID, fake_live

from straightjacket_companion.live import Connection
from straightjacket_companion.monitoring import Monitoring, portal_links
from straightjacket_companion.operations import Job, Operations
from straightjacket_companion.store import Store


@pytest.mark.parametrize("level", ["off", "platform", "runtime", "unknown"])
def test_observed_monitoring_levels_and_real_sentinel_links(tmp_path: Path, level: str) -> None:
    async def exercise() -> None:
        live = fake_live(tmp_path)
        live.processes.monitoring_mode = level
        store = Store(tmp_path / "catalog.db", REPOSITORY)
        operations = Operations(live, store)
        found = await operations.discover(Job("discovery", "test", "discovery"))
        cluster = found["clusters"][0]
        operations.saved_clusters[cluster["key"]] = cluster
        connection = Connection(
            "connection",
            "test",
            "dev",
            "straightjacket-dev",
            live.processes.server,
            live.processes.cluster_uid,
        )
        # A local context is not silently assumed to belong to an Azure resource.
        with pytest.raises(Exception, match="Azure-discovered"):
            await Monitoring(operations).inspect(Job("monitor", "test", "monitor"), connection)
        connection.context = "sj-aks-" + cluster["key"]
        live.directory.mkdir()
        (live.directory / (cluster["key"] + ".yaml")).write_text("test-only")
        observed = await Monitoring(operations).inspect(
            Job("monitor", "test", "monitor"), connection
        )
        assert observed["level"] == level
        assert observed["ingestion_verified"] is False
        assert observed["runtime_pipeline_configured"] is (level == "runtime")
        if level in ("platform", "runtime"):
            link = observed["workspaces"][0]["sentinel_url"]
            assert SUBSCRIPTIONS[0] in link and "test-monitoring" in link
        else:
            assert observed["workspaces"] == []
        assert bool(observed["warnings"]) is (level == "unknown")
        assert not any(
            "set" in argv or "create" in argv or "patch" in argv for argv, _ in live.processes.calls
        )

    asyncio.run(exercise())


def test_azure_bindings_survive_restart_without_storing_credentials(tmp_path: Path) -> None:
    live = fake_live(tmp_path)
    store = Store(tmp_path / "catalog.db", REPOSITORY)
    cluster = {
        "key": "a" * 24,
        "name": "demo",
        "subscription_id": SUBSCRIPTIONS[0],
        "resource_group": "lab-rg",
    }
    store.save_azure_cluster(cluster)
    restarted = Operations(live, Store(store.path, REPOSITORY))
    assert restarted.saved_clusters[cluster["key"]] == cluster
    result = asyncio.run(restarted.azure_status(cluster["key"]))
    assert result["power_state"] == "Running"
    links = portal_links(WORKSPACE_ID)
    assert links["sentinel"].endswith("/workspaceName/test-monitoring")
