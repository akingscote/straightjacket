"""Platform-owned namespaces are the only exceptions to workload enforcement."""

import json

from straightjacket_profiles.namespaces import (
    PRE_PROCESSING_SYSTEM_NAMESPACES as PRE_PROCESSING_SYSTEM_NAMESPACES,
)
from straightjacket_profiles.namespaces import PROCESSING_NAMESPACE as PROCESSING_NAMESPACE
from straightjacket_profiles.namespaces import SYSTEM_NAMESPACES as SYSTEM_NAMESPACES

PROCESSING_POOL_NAME = "processing"
PROCESSING_TAINT_KEY = "straightjacket.dev/processing"


def workload_namespace_selector() -> dict:
    return {
        "matchExpressions": [
            {
                "key": "kubernetes.io/metadata.name",
                "operator": "NotIn",
                "values": list(SYSTEM_NAMESPACES),
            }
        ]
    }


def workload_endpoint_selector() -> dict:
    key = "k8s:io.kubernetes.pod.namespace"
    return {
        "matchExpressions": [
            {"key": key, "operator": "Exists"},
            {"key": key, "operator": "NotIn", "values": list(SYSTEM_NAMESPACES)},
        ]
    }


def non_system_namespace_condition() -> str:
    return f"!(object.metadata.name in {json.dumps(SYSTEM_NAMESPACES)})"
