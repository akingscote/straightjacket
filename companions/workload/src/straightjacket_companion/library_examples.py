"""Expand the bundled twelve-agent example without adding runtime SDK dependencies."""

import copy
import json
from pathlib import Path
from typing import Any

import yaml

from straightjacket_companion.library_bundles import LABEL, network_policy


def swarm_example(repository: Path) -> str:
    directory = repository / "companions/workload/assets/agent-swarm"
    roles = json.loads((directory / "src/straightjacket_agent_swarm/roles.json").read_text())
    template = yaml.safe_load((directory / "pod-template.yaml").read_text())
    items: list[dict[str, Any]] = [network_policy("agent-swarm")]
    items.append(
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "swarm-router", "labels": {LABEL: "agent-swarm"}},
            "spec": {
                "selector": {LABEL: "agent-swarm", "app": "swarm-router"},
                "ports": [{"port": 50051, "targetPort": 50051, "protocol": "TCP"}],
            },
        }
    )
    router = copy.deepcopy(template)
    router["metadata"]["name"] = "swarm-router"
    router["metadata"]["labels"]["app"] = "swarm-router"
    router["spec"]["containers"][0]["env"] = [
        item for item in router["spec"]["containers"][0]["env"] if item.get("name") != "SWARM_MODEL"
    ]
    router["spec"]["containers"][0]["args"] = ["router"]
    router["spec"]["containers"][0]["name"] = "router"
    items.append(router)
    for role in roles:
        pod = copy.deepcopy(template)
        pod["metadata"]["name"] = "swarm-" + role.replace("_", "-")
        pod["spec"]["containers"][0]["env"].append({"name": "AGENT_ROLE", "value": role})
        items.append(pod)
    return yaml.safe_dump(
        {
            "apiVersion": "v1",
            "kind": "List",
            "metadata": {"name": "agent-swarm"},
            "items": items,
        },
        sort_keys=False,
    )
