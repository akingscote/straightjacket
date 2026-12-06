import copy
from pathlib import Path

import pytest
import yaml
from straightjacket_profiles.analysis import (
    DENY_KEY,
    DNS_KEY,
    cidr_peer,
    peer_covers,
    peer_overlap,
    process_profile,
)

ASSETS = Path(__file__).parents[1] / "assets"


def network(
    name, *, action="egress", namespace="workloads", app="client", port="443", protocol="TCP"
):
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "sj-profile-" + name, "namespace": namespace},
        "spec": {
            "endpointSelector": {"matchLabels": {"app": app}},
            action: [
                {
                    "toEndpoints": [{"matchLabels": {"app": "server"}}],
                    "toPorts": [{"ports": [{"port": port, "protocol": protocol}]}],
                }
            ],
        },
    }


def analyze(*documents):
    return process_profile(list(documents), platform={}, observations={}).report


def web_profile():
    deny = yaml.safe_load((ASSETS / "policies/workloads/default-deny.yaml").read_text())
    dns = yaml.safe_load((ASSETS / "policies/workloads/dns-https-allowlist.yaml").read_text())
    http = yaml.safe_load((ASSETS / "policies/cilium/external-http.yaml").read_text())
    ports = yaml.safe_load((ASSETS / "policies/cilium/external-port-deny.yaml").read_text())
    return [deny, dns, http, ports], {DENY_KEY: deny, DNS_KEY: dns}


def test_deny_wins_over_matching_allow_with_traceable_source_paths():
    allow, deny = network("allow"), network("deny", action="egressDeny")
    report = analyze(allow, deny)
    assert report["state"] == "conflicting" and not report["restricted_web"]["confirmed"]
    finding = next(item for item in report["findings"] if item["code"] == "allow-deny-overlap")
    assert finding["rules"] == [
        "CiliumNetworkPolicy/workloads/sj-profile-allow#/spec/egress/0/toPorts/0",
        "CiliumNetworkPolicy/workloads/sj-profile-deny#/spec/egressDeny/0/toPorts/0",
    ]
    assert report["rules"][0]["outcome"] == "denied"
    assert report["live_verified"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"namespace": "other"},
        {"app": "other"},
        {"port": "8443"},
        {"protocol": "UDP"},
    ],
)
def test_disjoint_selectors_namespaces_and_ports_do_not_invent_conflicts(change):
    report = analyze(network("allow"), network("deny", action="egressDeny", **change))
    assert report["state"] == "supported"
    assert not report["findings"]
    assert report["rules"][0]["outcome"] == "declared"


def test_narrower_deny_is_partial_and_selector_contradiction_is_detected():
    allow, deny = network("allow"), network("deny", action="egressDeny")
    deny["spec"]["endpointSelector"]["matchLabels"]["role"] = "batch"
    result = analyze(allow, deny)
    assert result["rules"][0]["outcome"] == "partially-denied"
    deny["spec"]["endpointSelector"]["matchExpressions"] = [
        {
            "key": "app",
            "operator": "NotIn",
            "values": ["client"],
        }
    ]
    result = analyze(allow, deny)
    assert any(item["code"] == "empty-selector" for item in result["findings"])
    assert not any(item["code"] == "allow-deny-overlap" for item in result["findings"])


def test_cidr_exceptions_remove_overlap_and_ipv4_ipv6_stay_separate():
    broad = cidr_peer("10.0.0.0/8", ["10.1.0.0/16"])
    excluded = cidr_peer("10.1.2.0/24", [])
    included = cidr_peer("10.2.0.0/16", [])
    assert peer_overlap(broad, excluded) is False
    assert peer_covers(broad, included)
    assert peer_overlap(broad, cidr_peer("2001:db8::/32", [])) is False
    with pytest.raises(ValueError, match="contained"):
        cidr_peer("10.0.0.0/8", ["192.0.2.0/24"])


def test_same_peer_selector_in_different_explicit_namespaces_does_not_overlap():
    allow, deny = network("allow"), network("deny", action="egressDeny")
    for policy, namespace in ((allow, "api"), (deny, "db")):
        direction = "egress" if policy is allow else "egressDeny"
        policy["spec"][direction][0]["toEndpoints"][0]["matchLabels"][
            "k8s:io.kubernetes.pod.namespace"
        ] = namespace
    assert analyze(allow, deny)["state"] == "supported"


def test_complete_reviewed_web_profile_has_backend_derived_headline_and_no_mutation():
    documents, platform = web_profile()
    before = copy.deepcopy(documents)
    processed = process_profile(
        documents,
        platform=platform,
        observations={},
        dns_rules=[{"matchName": "akingscote.co.uk"}],
    )
    assert documents == before
    assert processed.report["state"] == "supported"
    assert processed.report["restricted_web"] == {
        "confirmed": True,
        "domains": ["akingscote.co.uk"],
        "services": ["HTTP (TCP 80)", "Inspected HTTPS (TCP 443)"],
    }
    assert len(processed.report["input_digest"]) == 64


def test_dns_permission_is_checked_after_composition_not_assumed_from_web_rules():
    documents, platform = web_profile()
    result = process_profile(
        documents,
        platform=platform,
        observations={},
        dns_rules=[{"matchName": "other.example"}],
    ).report
    assert result["state"] == "conflicting"
    assert any(item["code"] == "missing-dns-grant" for item in result["findings"])
    assert not result["restricted_web"]["confirmed"]
    unfiltered = process_profile(
        documents,
        platform=platform,
        observations={},
        dns_rules=[{"matchPattern": "*"}],
    ).report
    assert unfiltered["restricted_web"]["domains"] == ["akingscote.co.uk"]


def test_external_deny_overlap_needs_dns_resolution_and_is_never_claimed_clear():
    documents, platform = web_profile()
    deny = copy.deepcopy(documents[-1])
    deny["metadata"]["name"] = "sj-profile-block-https"
    deny["spec"]["egressDeny"][0]["toPorts"][0]["ports"] = [{"port": "443", "protocol": "TCP"}]
    report = process_profile(
        documents + [deny],
        platform=platform,
        observations={},
        dns_rules=[{"matchName": "akingscote.co.uk"}],
    ).report
    assert report["state"] == "indeterminate"
    assert any(item["code"] == "possible-deny-overlap" for item in report["findings"])
    assert not report["restricted_web"]["confirmed"]


def test_uninspected_overlap_cannot_inherit_another_rules_tls_claim():
    documents, platform = web_profile()
    uninspected = copy.deepcopy(documents[2])
    uninspected["metadata"]["name"] = "sj-profile-uninspected"
    uninspected["spec"]["egress"][0]["toPorts"] = [{"ports": [{"port": "443", "protocol": "TCP"}]}]
    report = process_profile(
        documents + [uninspected],
        platform=platform,
        observations={},
        dns_rules=[{"matchName": "akingscote.co.uk"}],
    ).report
    assert report["state"] == "invalid"
    assert {item["code"] for item in report["findings"]} >= {"native-validation", "tls-overlap"}
    assert not report["restricted_web"]["confirmed"]


def test_custom_cel_is_native_validated_but_its_meaning_is_not_guessed():
    policy = {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": "sj-profile-label"},
        "spec": {
            "failurePolicy": "Fail",
            "validationActions": ["Deny"],
            "matchConstraints": {
                "namespaceSelector": {
                    "matchExpressions": [
                        {
                            "key": "kubernetes.io/metadata.name",
                            "operator": "In",
                            "values": ["workloads"],
                        }
                    ]
                },
                "resourceRules": [{"resources": ["pods"], "scope": "Namespaced"}],
            },
            "validations": [{"expression": "has(object.metadata.labels)"}],
        },
    }
    report = analyze(policy)
    assert report["state"] == "indeterminate"
    assert [item["code"] for item in report["findings"]] == ["custom-cel"]


def test_aliases_named_ports_and_unknown_protocol_conditions_never_pass_as_proven():
    named = network("named", port="https")
    report = analyze(named)
    assert any(item["code"] == "named-port" for item in report["findings"])
    alias = network("alias")
    alias["spec"]["endpointSelector"]["matchLabels"] = {"k8s:app": "client"}
    assert any(item["severity"] == "unknown" for item in analyze(alias)["findings"])
    unknown = network("authentication")
    unknown["spec"]["egress"][0]["authentication"] = {"mode": "required"}
    report = analyze(unknown)
    assert not report["restricted_web"]["confirmed"]
    assert any(item["code"] == "unsupported-rule" for item in report["findings"])


def test_input_order_does_not_hide_a_dns_deny_or_change_the_analysis_status():
    documents, platform = web_profile()
    deny = network("dns-block", action="egressDeny", port="53", protocol="UDP")
    deny["spec"]["egressDeny"][0]["toEndpoints"] = [
        {
            "matchLabels": {
                "k8s:io.kubernetes.pod.namespace": "kube-system",
                "k8s:k8s-app": "kube-dns",
            }
        }
    ]
    # Native safety rejects this custom system-peer deny; analysis must still expose the overlap.
    inputs = documents + [deny]
    reports = [
        process_profile(
            order, platform=platform, observations={}, dns_rules=[{"matchName": "akingscote.co.uk"}]
        ).report
        for order in (inputs, list(reversed(inputs)))
    ]
    assert reports[0]["state"] == reports[1]["state"]
    assert {item["code"] for item in reports[0]["findings"]} == {
        item["code"] for item in reports[1]["findings"]
    }
    assert not any(report["restricted_web"]["confirmed"] for report in reports)


def test_missing_changed_and_duplicate_platform_policies_are_not_trusted():
    documents, platform = web_profile()
    wrong_api = copy.deepcopy(documents)
    wrong_api[0]["apiVersion"] = "unreviewed.invalid/v1"
    report = process_profile(wrong_api, platform=platform, observations={}).report
    assert report["state"] == "invalid"
    assert any(item["code"] == "platform-changed" for item in report["findings"])
    missing = process_profile(documents[1:], platform=platform, observations={}).report
    assert any(item["code"] == "platform-missing" for item in missing["findings"])
    duplicate = process_profile(
        documents + [documents[0]], platform=platform, observations={}
    ).report
    assert any(item["code"] == "duplicate-policy" for item in duplicate["findings"])


def test_rule_budget_is_visible_and_never_produces_a_complete_access_claim():
    policy = network("large")
    policy["spec"]["egress"] *= 257
    report = analyze(policy)
    assert any("bound" in item["message"] for item in report["findings"])
    assert report["state"] != "supported" and not report["restricted_web"]["confirmed"]
