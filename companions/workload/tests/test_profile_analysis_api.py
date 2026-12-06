import yaml
from test_profiles import network


def test_analysis_reports_a_missing_dns_prerequisite_without_changing_the_profile(client):
    profile = client.get("/api/policy-profiles").json()[0]
    path = f"/api/policy-profiles/{profile['id']}"
    report = client.get(path + "/analysis", params={"revision": profile["revision"]})
    assert report.status_code == 200, report.text
    value = report.json()
    assert value["state"] == "conflicting"
    assert any(item["code"] == "missing-dns-grant" for item in value["findings"])
    assert value["profile_revision"] == profile["revision"]
    assert not value["restricted_web"]["confirmed"]
    assert client.get("/api/policy-profiles").json()[0] == profile
    assert client.get(path + "/analysis?revision=999").status_code == 409
    updated = client.put(
        path,
        json={
            "name": profile["name"],
            "source": profile["id"],
            "revision": profile["revision"],
            "policies": profile["policies"],
            "dns": {**profile["dns"], "additional_domains": ["akingscote.co.uk"]},
        },
    )
    assert updated.status_code == 200, updated.text
    report = client.get(path + "/analysis?revision=2").json()
    summary = client.get(path + "/summary?revision=2").json()
    assert report == summary["analysis"]
    assert report["state"] == "supported"
    assert report["restricted_web"]["confirmed"]


def test_summary_attaches_overlap_decisions_to_the_exact_declared_rule(client):
    profile = client.get("/api/policy-profiles").json()[0]
    allow = network("traffic")
    allow["spec"].pop("ingress")
    allow["spec"]["egress"][0]["toPorts"] = [{"ports": [{"port": "8080", "protocol": "TCP"}]}]
    deny = network("traffic-deny")
    deny["spec"].pop("ingress")
    deny["spec"]["endpointSelector"] = allow["spec"]["endpointSelector"]
    deny["spec"]["egressDeny"] = allow["spec"]["egress"]
    deny["spec"].pop("egress")
    saved = client.post(
        "/api/policy-profiles",
        json={
            "name": "Overlapping grants",
            "source": profile["id"],
            "revision": profile["revision"],
            "policies": profile["policies"] + [yaml.safe_dump(allow), yaml.safe_dump(deny)],
            "dns": {**profile["dns"], "additional_domains": ["akingscote.co.uk"]},
        },
    )
    assert saved.status_code == 201, saved.text
    summary = client.get(f"/api/policy-profiles/{saved.json()['id']}/summary?revision=1").json()
    row = next(item for item in summary["traffic"] if item["policy"] == "sj-profile-traffic")
    assert row["outcome"] == "denied"
    assert row["rule_id"].endswith("#/spec/egress/0/toPorts/0")
    assert summary["analysis"]["state"] == "conflicting"
    assert not summary["analysis"]["restricted_web"]["confirmed"]
