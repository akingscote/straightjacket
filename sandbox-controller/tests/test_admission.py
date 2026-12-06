from pathlib import Path

import celpy
import pytest
import yaml
from celpy.adapter import json_to_cel

ASSETS = Path(__file__).resolve().parents[2] / "assets/runtime"
CONTROLLER = "system:serviceaccount:straightjacket-runtime:sandbox-controller"
CONSUMER_A = "system:serviceaccount:security-tools:response-bot"
CONSUMER_B = "system:serviceaccount:incident-tools:reviewer"


def evaluate(expression: str, values: dict) -> bool:
    environment = celpy.Environment()
    try:
        result = environment.program(environment.compile(expression)).evaluate(
            {key: json_to_cel(value) for key, value in values.items()}
        )
    except celpy.CELEvalError:
        return False
    return bool(result)


def admitted(
    actor: str, resource: str, verb: str, obj: dict, *, subresource=None, old=None
) -> bool:
    policy = yaml.safe_load((ASSETS / "sandbox-coordination-admission.yaml").read_text())["spec"]
    values = {
        "request": {
            "userInfo": {"username": actor},
            "resource": {"resource": resource},
            "operation": verb,
        },
        "object": obj,
        "oldObject": old,
        "variables": {},
    }
    if subresource is not None:
        values["request"]["subResource"] = subresource
    for variable in policy["variables"]:
        values["variables"][variable["name"]] = evaluate(variable["expression"], values)
    return all(evaluate(validation["expression"], values) for validation in policy["validations"])


def operation(actor=CONSUMER_A):
    return {
        "spec": {
            "podName": "demo",
            "podUID": "exact",
            "action": "pause",
            "coordination": {
                "protocolVersion": 1,
                "controlUID": "ledger",
                "bindingGeneration": 1,
                "expectedRevision": 1,
                "decisionID": "decision",
                "incidentID": "case",
                "requestedBy": actor,
            },
        },
    }


@pytest.mark.parametrize("actor", ["alice@example.test", CONSUMER_A, CONSUMER_B])
def test_authenticated_requester_cannot_be_forged(actor):
    value = operation(actor)
    assert admitted(actor, "sandboxoperations", "CREATE", value)
    assert not admitted("mallory@example.test", "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("actor", [CONSUMER_A, CONSUMER_B])
@pytest.mark.parametrize("action", ["pause", "resume"])
def test_independent_service_accounts_can_submit_authenticated_coordinated_actions(actor, action):
    value = operation(actor)
    value["spec"]["action"] = action
    if action == "resume":
        value["spec"]["coordination"]["releaseHoldID"] = "owned-hold"
    assert admitted(actor, "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("actor", [CONSUMER_A, CONSUMER_B])
@pytest.mark.parametrize("action", ["pause", "resume", "snapshot"])
def test_service_accounts_cannot_use_legacy_actions_but_manual_users_remain_compatible(
    actor, action
):
    legacy = {"spec": {"podName": "demo", "podUID": "exact", "action": action}}
    assert not admitted(actor, "sandboxoperations", "CREATE", legacy)
    assert admitted("operator", "sandboxoperations", "CREATE", legacy)


@pytest.mark.parametrize("subresource", [None, ""])
@pytest.mark.parametrize("action", ["pause", "resume", "snapshot"])
def test_primary_resource_requests_allow_absent_subresource_without_relaxing_spec_immutability(
    subresource, action
):
    value = {"spec": {"podName": "demo", "podUID": "exact", "action": action}}
    assert admitted("operator", "sandboxoperations", "CREATE", value, subresource=subresource)
    assert admitted(
        "operator", "sandboxoperations", "UPDATE", value, subresource=subresource, old=value
    )
    changed = {"spec": {**value["spec"], "podUID": "replacement"}}
    assert not admitted(
        "operator", "sandboxoperations", "UPDATE", changed, subresource=subresource, old=value
    )


@pytest.mark.parametrize("actor", [CONSUMER_A, CONSUMER_B])
def test_service_accounts_cannot_submit_coordinated_snapshots(actor):
    value = operation(actor)
    value["spec"]["action"] = "snapshot"
    assert not admitted(actor, "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("requester", ["", None, 42, [], {}, CONSUMER_B, CONSUMER_A + " "])
def test_malformed_or_mismatched_requested_by_is_denied(requester):
    value = operation()
    value["spec"]["coordination"]["requestedBy"] = requester
    assert not admitted(CONSUMER_A, "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("field", ["requestedBy", "protocolVersion"])
def test_missing_coordination_identity_or_protocol_fails_closed(field):
    value = operation()
    del value["spec"]["coordination"][field]
    assert not admitted(CONSUMER_A, "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("protocol", [0, 2, "1", None])
def test_service_accounts_cannot_select_an_unsupported_coordination_protocol(protocol):
    value = operation()
    value["spec"]["coordination"]["protocolVersion"] = protocol
    assert not admitted(CONSUMER_A, "sandboxoperations", "CREATE", value)


@pytest.mark.parametrize("resource", ["sandboxoperations", "sandboxcontrols"])
@pytest.mark.parametrize("actor", [CONSUMER_A, CONSUMER_B])
def test_specs_are_immutable_and_status_is_controller_only(resource, actor):
    previous = operation()
    changed = operation()
    changed["spec"]["podUID"] = "replaced"
    assert not admitted(CONTROLLER, resource, "UPDATE", changed, old=previous)
    assert not admitted(actor, resource, "UPDATE", previous, subresource="status", old=previous)
    assert admitted(CONTROLLER, resource, "UPDATE", previous, subresource="status", old=previous)


@pytest.mark.parametrize("verb", ["CREATE", "UPDATE", "DELETE"])
@pytest.mark.parametrize("actor", ["cluster-admin", CONSUMER_A, CONSUMER_B])
def test_ledger_writes_remain_controller_owned(verb, actor):
    control = {
        "spec": {"podName": "demo", "podUID": "exact"},
        "status": {"ownership": "known", "holds": [], "runtime": {"state": "running"}},
    }
    assert not admitted(actor, "sandboxcontrols", verb, control, old=control)
    assert admitted(CONTROLLER, "sandboxcontrols", verb, control, old=control)
    if verb == "DELETE":
        control["status"]["holds"] = [{"id": "protected"}]
        assert not admitted(CONTROLLER, "sandboxcontrols", verb, control, old=control)


@pytest.mark.parametrize(
    "action,release,accepted",
    [
        ("pause", False, True),
        ("pause", True, False),
        ("resume", False, False),
        ("resume", True, True),
        ("snapshot", False, False),
    ],
)
def test_crd_coordination_action_rules(action, release, accepted):
    schema = yaml.safe_load((ASSETS / "sandbox-operation-crd.yaml").read_text())
    rules = schema["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"][
        "x-kubernetes-validations"
    ]
    spec = operation()["spec"]
    spec["action"] = action
    if release:
        spec["coordination"]["releaseHoldID"] = "hold"
    assert (
        all(evaluate(rule["rule"], {"self": spec, "oldSelf": spec}) for rule in rules) == accepted
    )


def test_ledger_revision_and_binding_transitions_cannot_regress_or_retarget():
    schema = yaml.safe_load((ASSETS / "sandbox-control-crd.yaml").read_text())
    rules = schema["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"][
        "x-kubernetes-validations"
    ]
    previous = {
        "revision": 3,
        "bindingGeneration": 1,
        "nodeName": "node-one",
        "sandboxID": "b" * 64,
        "holds": [],
        "ownership": "known",
    }
    assert all(
        evaluate(rule["rule"], {"self": {**previous, "revision": 4}, "oldSelf": previous})
        for rule in rules
    )
    for changes in (
        {"revision": 2},
        {"nodeName": "node-two"},
        {"sandboxID": "c" * 64},
        {"ownership": "unknown"},
        {"holds": [{"id": "new-hold"}]},
    ):
        assert not all(
            evaluate(rule["rule"], {"self": {**previous, **changes}, "oldSelf": previous})
            for rule in rules
        )
