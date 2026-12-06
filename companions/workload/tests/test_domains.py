import copy
import hashlib
import json

import pytest
from conftest import REPOSITORY, fake_contexts
from fastapi.testclient import TestClient
from straightjacket_profiles.dns import effective_domains, matches_domain, normalize_domain

from straightjacket_companion.app import create_app


def save_dns(client, source, settings, name=None):
    response = client.request(
        "POST" if name else "PUT",
        "/api/policy-profiles" + ("" if name else "/" + source["id"]),
        json={
            "name": name or source["name"],
            "source": source["id"],
            "revision": source["revision"],
            "policies": source["policies"],
            "dns": settings,
        },
    )
    assert response.is_success, response.text
    return response.json()


def test_recursive_domains_prune_covered_entries_but_retain_apex_and_label_boundaries():
    effective, redundant = effective_domains(
        [
            "*.hello.test.com",
            "api.hello.test.com",
            "*.test.com",
            "TEST.COM.",
            "eviltest.com",
        ]
    )
    assert set(effective) == {"*.test.com", "test.com", "eviltest.com"}
    assert {item["domain"] for item in redundant} == {"*.hello.test.com", "api.hello.test.com"}
    assert all(item["covered_by"] == "*.test.com" for item in redundant)
    assert matches_domain("*.test.com", "api.hello.test.com")
    assert not matches_domain("*.test.com", "test.com")
    assert not matches_domain("*.test.com", "eviltest.com")


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "**.example.com",
        "test..com",
        "-test.com",
        "192.0.2.1",
        "*.192.0.2.1",
        "éxample.com",
    ],
)
def test_invalid_domain_syntax_is_rejected(value):
    with pytest.raises(ValueError):
        normalize_domain(value)


def test_domain_lists_publish_immutable_versions_and_bump_only_following_profiles(client):
    lists = client.get("/api/domain-lists").json()
    assert {"Azure", "AWS", "Google Cloud", "OpenRouter", "OpenAI"} <= {
        item["name"] for item in lists
    }
    assert not {"Example application", "Example partner"} & {item["name"] for item in lists}
    value = {"name": "Team endpoints", "domains": ["*.test.com"], "revision": 0}
    created = client.post("/api/domain-lists", json=value)
    assert created.status_code == 201
    shared = created.json()
    base = client.get("/api/policy-profiles").json()[0]
    settings = {**base["dns"], "baselines": [{"id": shared["id"], "version": None}]}
    following = save_dns(client, base, settings)
    pinned = save_dns(
        client,
        following,
        {**settings, "baselines": [{"id": shared["id"], "version": 1}]},
        "Pinned endpoints",
    )
    original_digest = following["digest"]
    response = client.put(
        "/api/domain-lists/" + shared["id"],
        json={**value, "revision": 1, "domains": ["*.test.com", "another.example"]},
    )
    assert response.is_success, response.text
    assert response.json()["version"] == 2
    assert response.json()["updated_profiles"] == ["development"]
    profiles = {item["id"]: item for item in client.get("/api/policy-profiles").json()}
    assert profiles[following["id"]]["version"] == 3
    assert profiles[following["id"]]["digest"] != original_digest
    assert {"matchName": "another.example"} in profiles[following["id"]]["dns_rules"]
    assert profiles[pinned["id"]]["revision"] == 1
    assert profiles[pinned["id"]]["resolved_domain_lists"][0]["version"] == 1
    historical = client.get("/api/domain-lists/" + shared["id"], params={"version": 1}).json()
    assert historical["domains"] == ["*.test.com"]
    assert (
        client.put("/api/domain-lists/" + shared["id"], json={**value, "revision": 1}).status_code
        == 409
    )


def test_development_defaults_to_provider_lists_without_offering_retired_lab_list(client):
    profile = client.get("/api/policy-profiles").json()[0]
    assert profile["id"] == "development"
    assert {item["id"] for item in profile["dns"]["baselines"]} == {
        "openai",
        "openrouter",
        "azure",
        "fireworks",
    }
    assert all(item["version"] is None for item in profile["dns"]["baselines"])
    assert {"matchName": "api.openai.com"} in profile["dns_rules"]
    assert {"matchName": "openrouter.ai"} in profile["dns_rules"]
    assert {"matchName": "api.fireworks.ai"} in profile["dns_rules"]
    assert {"matchPattern": "**.azure.com"} in profile["dns_rules"]
    assert all(item["id"] != "lab" for item in client.get("/api/domain-lists").json())


def test_retired_lab_snapshot_remains_editable_in_historical_custom_profiles(client):
    raw = (REPOSITORY / "assets/profiles/development/v1.json").read_bytes()
    imported = client.post(
        "/api/policy-profiles/import",
        json={
            "format": "straightjacket.profile-export/v1",
            "name": "Historical lab profile",
            "digest": hashlib.sha256(raw).hexdigest(),
            "bundle": json.loads(raw),
        },
    )
    assert imported.status_code == 201, imported.text
    profile = imported.json()
    settings = {**profile["dns"], "additional_domains": ["api.team.example"]}
    preview = client.post(
        "/api/networking/dns-preview",
        json={"profile": profile["id"], "revision": profile["revision"], "settings": settings},
    )
    assert preview.is_success, preview.text
    assert "akingscote.co.uk" in preview.json()["domains"]
    saved = save_dns(client, profile, settings)
    assert saved["dns"]["additional_domains"] == ["api.team.example"]
    assert saved["resolved_domain_lists"] == profile["resolved_domain_lists"]
    assert all(item["id"] != "lab" for item in client.get("/api/domain-lists").json())


def test_dns_preview_union_off_and_profile_only_additions_are_separate_from_lists(client):
    baseline = client.get("/api/policy-profiles").json()[0]
    settings = {
        **baseline["dns"],
        "baselines": [{"id": "azure", "version": 1}, {"id": "openai", "version": 1}],
        "additional_domains": ["*.test.com", "*.hello.test.com", "test.com"],
    }
    request = {"settings": settings, "test_domain": "api.hello.test.com"}
    preview = client.post("/api/networking/dns-preview", json=request).json()
    assert preview["test"] == {
        "domain": "api.hello.test.com",
        "allowed": True,
        "matched_by": "*.test.com",
    }
    assert {"matchPattern": "**.test.com"} in preview["dns_rules"]
    assert {"domain": "*.hello.test.com", "covered_by": "*.test.com"} in preview["redundant"]
    saved = save_dns(client, baseline, settings)
    assert (
        saved["version"] == 2
        and saved["dns"]["additional_domains"] == settings["additional_domains"]
    )
    assert "*.test.com" not in client.get("/api/domain-lists/azure").json()["domains"]
    disabled = {**settings, "enabled": False, "baselines": [], "additional_domains": []}
    response = client.post(
        "/api/networking/dns-preview",
        json={"settings": disabled, "test_domain": "elsewhere.example"},
    ).json()
    assert response["dns_rules"] == [{"matchPattern": "*"}] and response["test"]["allowed"]
    assert (
        client.post(
            "/api/networking/dns-preview", json={"settings": {**disabled, "enabled": True}}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/networking/dns-preview",
            json={"settings": settings, "profile": baseline["id"], "revision": 1},
        ).status_code
        == 409
    )


def test_profile_export_import_is_portable_frozen_and_rejects_tampering(
    client, tmp_path, monkeypatch
):
    shared = client.post(
        "/api/domain-lists",
        json={
            "name": "Private team list",
            "domains": ["*.team.example"],
            "revision": 0,
        },
    ).json()
    baseline = client.get("/api/policy-profiles").json()[0]
    source = save_dns(
        client,
        baseline,
        {**baseline["dns"], "baselines": [{"id": shared["id"], "version": None}]},
        "Portable endpoints",
    )
    exported = client.get("/api/policy-profiles/" + source["id"] + "/export").json()
    monkeypatch.setenv("STRAIGHTJACKET_PROFILE_DIRECTORY", str(tmp_path / "other/assets/profiles"))
    with TestClient(
        create_app(tmp_path / "other.db", REPOSITORY, context_reader=fake_contexts),
        base_url="http://localhost",
    ) as other:
        imported = other.post(
            "/api/policy-profiles/import",
            json={
                **exported,
                "name": "Imported endpoints",
            },
        )
        assert imported.status_code == 201, imported.text
        profile = imported.json()
        assert profile["id"] != source["id"] and not profile["baseline"]
        assert profile["dns"]["baselines"] == [{"id": shared["id"], "version": 1}]
        assert not any(item["id"] == shared["id"] for item in other.get("/api/domain-lists").json())
        preview = other.post(
            "/api/networking/dns-preview",
            json={
                "profile": profile["id"],
                "revision": 1,
                "settings": profile["dns"],
                "test_domain": "api.team.example",
            },
        )
        assert preview.is_success and preview.json()["test"]["allowed"]
        tampered = copy.deepcopy(exported)
        tampered["bundle"]["name"] = "Tampered"
        assert (
            other.post(
                "/api/policy-profiles/import", json={**tampered, "name": "Bad checksum"}
            ).status_code
            == 422
        )
        tampered["bundle"]["policies"].append(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: not-a-policy\n"
        )
        tampered["digest"] = hashlib.sha256(
            (json.dumps(tampered["bundle"], indent=2, sort_keys=True) + "\n").encode()
        ).hexdigest()
        assert (
            other.post(
                "/api/policy-profiles/import", json={**tampered, "name": "Secret rejected"}
            ).status_code
            == 422
        )
        assert len(other.get("/api/policy-profiles").json()) == 2
