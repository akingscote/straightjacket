"""Opt-in node gates and cluster-wide fail-closed web egress wiring."""

import json

import pulumi
import pulumi_kubernetes as k8s

from straightjacket.assets import read_yaml
from straightjacket.components.aks import Aks
from straightjacket.components.inspection import ManagedInspection
from straightjacket.components.sandbox import Sandbox
from straightjacket.components.workloads import Workloads
from straightjacket.config import Settings


class InspectionGate(pulumi.ComponentResource):
    def __init__(
        self,
        settings: Settings,
        cluster: Aks,
        sandbox: Sandbox,
        workloads: Workloads,
        inspection: ManagedInspection,
        opts: pulumi.ResourceOptions,
    ) -> None:
        super().__init__("straightjacket:kubernetes:InspectionGate", "inspection-gate", None, opts)
        routes = settings.inspected_routes
        if routes is None:
            raise ValueError("Inspection gate has no reviewed routes.")
        config = settings.inspection_gate

        def options(*dependencies: pulumi.Resource) -> pulumi.ResourceOptions:
            return pulumi.ResourceOptions(
                parent=self, provider=cluster.kubernetes_provider, depends_on=list(dependencies)
            )

        policy = routes.admission
        guard = k8s.apiextensions.CustomResource(
            "inspection-egress-policy",
            api_version=policy["apiVersion"],
            kind=policy["kind"],
            metadata=policy["metadata"],
            spec=policy["spec"],
            opts=options(workloads.default_deny),
        )
        binding = k8s.apiextensions.CustomResource(
            "inspection-egress-binding",
            api_version=policy["apiVersion"],
            kind="ValidatingAdmissionPolicyBinding",
            metadata=policy["metadata"],
            spec={"policyName": policy["metadata"]["name"], "validationActions": ["Deny"]},
            opts=options(guard),
        )
        daemon = read_yaml("inspection/gate.yaml")
        data = json.dumps(
            {
                "schema_version": 1,
                "inventory_revision": settings.inspection_revision,
                "brokers": config.brokers,
                "kafka_cluster_id": config.kafka_cluster_id,
                "topic_id": config.topic_id,
            },
            sort_keys=True,
        )
        mount = k8s.core.v1.ConfigMap(
            "inspection-broker",
            metadata=daemon["metadata"],
            data={"binding.json": data},
            opts=options(sandbox.runtime_namespace),
        )
        container = daemon["spec"]["template"]["spec"]["containers"][0]
        container["image"] = config.image
        container["env"].append(
            {"name": "SJ_INSPECTION_REVISION", "value": settings.inspection_revision}
        )
        self.daemonset = k8s.apps.v1.DaemonSet(
            "inspection-gate-daemonset",
            metadata=daemon["metadata"],
            spec=daemon["spec"],
            opts=options(sandbox.installer, mount, binding),
        )
        envoy = routes.envoy
        self.envoy = k8s.apiextensions.CustomResource(
            "inspection-redirects",
            api_version=envoy["apiVersion"],
            kind=envoy["kind"],
            metadata=envoy["metadata"],
            spec=envoy["spec"],
            opts=options(self.daemonset, *inspection.certificates.values()),
        )
        self.register_outputs({"revision": settings.inspection_revision, "topic": "sj.http.v1"})
