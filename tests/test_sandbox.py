import pulumi
from conftest import LabMocks

from straightjacket.config import Settings, WorkloadConfig
from straightjacket.lab import Lab
from straightjacket.namespaces import (
    SYSTEM_NAMESPACES,
    non_system_namespace_condition,
    workload_namespace_selector,
)
from straightjacket.runtime_installer import READY_LABEL


@pulumi.runtime.test
def test_sandbox_covers_every_non_system_namespace_not_just_the_bootstrap_namespace(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(
        Settings("test", "subscription", "tenant", workload=WorkloadConfig(namespace="untrusted"))
    )

    def check(_values: list[object]) -> None:
        installer = mocks.resources["sandbox-installer"].inputs["spec"]["template"]["spec"]
        assert installer["nodeSelector"]["agentpool"] == "workloads"
        assert installer["hostPID"] is installer["hostNetwork"] is True
        assert installer["containers"][0]["securityContext"]["privileged"] is True
        env = {item["name"]: item.get("value") for item in installer["containers"][0]["env"]}
        assert len(env["GVISOR_SHA512"]) == 128
        policy_reads = [
            rule
            for rule in mocks.resources["sandbox-installer-role"].inputs["rules"]
            if rule["apiGroups"] == ["cilium.io"]
        ]
        assert policy_reads == [
            {
                "apiGroups": ["cilium.io"],
                "resources": ["ciliumclusterwidenetworkpolicies"],
                "resourceNames": ["non-system-dns-https-allowlist", "sj-profile-external-http"],
                "verbs": ["get"],
            }
        ]
        runtime = mocks.resources["sandbox-runtime-class"].inputs
        assert runtime["handler"] == "runsc"
        assert runtime["scheduling"]["nodeSelector"] == {
            "agentpool": "workloads",
            READY_LABEL: "true",
        }
        values = mocks.resources["sandbox-kyverno"].inputs["values"]
        assert values["admissionController"]["replicas"] == 2
        assert values["admissionController"]["nodeSelector"] == {"agentpool": "system"}
        assert values["config"]["webhooks"]["namespaceSelector"] == workload_namespace_selector()
        mutation = mocks.resources["sandbox-default-gvisor"].inputs["spec"]
        validation = mocks.resources["sandbox-require-gvisor"].inputs["spec"]
        for policy in (mutation, validation):
            assert policy["failurePolicy"] == "Fail"
            assert policy["matchConstraints"]["namespaceSelector"] == workload_namespace_selector()
            excluded = policy["matchConstraints"]["namespaceSelector"]["matchExpressions"][0][
                "values"
            ]
            assert excluded == list(SYSTEM_NAMESPACES)
            assert "default" not in excluded and "untrusted" not in excluded
        assert mutation["mutations"][0]["patchType"] == "JSONPatch"
        assert 'value: "gvisor"' in mutation["mutations"][0]["jsonPatch"]["expression"]
        assert validation["validationActions"] == ["Deny"]
        security_defaults = mocks.resources["sandbox-default-security"].inputs["spec"]
        security_expression = " ".join(
            item["jsonPatch"]["expression"] for item in security_defaults["mutations"]
        )
        assert "runAsNonRoot" in security_expression
        assert "allowPrivilegeEscalation" in security_expression
        assert "RuntimeDefault" in security_expression
        assert security_defaults["matchConstraints"]["namespaceSelector"] == (
            workload_namespace_selector()
        )
        assert mocks.resources["sandbox-gvisor-backstop"].inputs["spec"]["failurePolicy"] == "Fail"
        assert any(
            "runAsNonRoot" in item["expression"]
            for item in mocks.resources["sandbox-security-backstop"].inputs["spec"]["validations"]
        )
        assert mocks.resources["sandbox-gvisor-backstop-binding"].inputs["spec"][
            "validationActions"
        ] == ["Deny"]
        assert (
            'variables.podSpec.runtimeClassName == "gvisor"'
            in validation["validations"][0]["expression"]
        )
        assert any(
            "nodeSelector.agentpool" in rule["expression"] for rule in validation["validations"]
        )
        assert any("nodeName" in rule["expression"] for rule in validation["validations"])
        namespace_policy = mocks.resources["sandbox-namespace-security"].inputs["spec"]
        assert namespace_policy["evaluation"]["mutateExisting"]["enabled"] is True
        assert (
            namespace_policy["targetMatchConditions"][0]["expression"]
            == non_system_namespace_condition()
        )
        assert values["backgroundController"]["enabled"] is True
        assert values["backgroundController"]["nodeSelector"] == {"agentpool": "system"}
        assert (
            namespace_policy["matchConditions"][0]["expression"] == non_system_namespace_condition()
        )
        assert mocks.resources["sandbox-namespace-backstop-binding"].inputs["spec"][
            "validationActions"
        ] == ["Deny"]

    return pulumi.Output.all(
        lab.sandbox.installer.id,
        lab.sandbox.runtime_class.id,
        lab.sandbox.kyverno.id,
        *(policy.id for policy in lab.sandbox.policies),
    ).apply(check)
