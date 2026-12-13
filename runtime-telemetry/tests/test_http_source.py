import asyncio
import base64
import copy
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from straightjacket_telemetry import http_source
from straightjacket_telemetry.egress import EGRESS_SCOPE, SCOPE_EXCLUSION
from straightjacket_telemetry.http_capture import BASELINE_PATH, LABEL, REPOSITORY, HttpCapture
from straightjacket_telemetry.kubernetes import Kubernetes
from straightjacket_telemetry.processes import OperationError, Processes


def resource_path(document):
    kind, namespace = document["kind"], document["metadata"]["namespace"]
    group = {
        "ConfigMap": "/api/v1",
        "Role": "/apis/rbac.authorization.k8s.io/v1",
        "RoleBinding": "/apis/rbac.authorization.k8s.io/v1",
        "CiliumNetworkPolicy": "/apis/cilium.io/v2",
        "CiliumEnvoyConfig": "/apis/cilium.io/v2",
    }[kind]
    plural = {
        "ConfigMap": "configmaps",
        "Role": "roles",
        "RoleBinding": "rolebindings",
        "CiliumNetworkPolicy": "ciliumnetworkpolicies",
        "CiliumEnvoyConfig": "ciliumenvoyconfigs",
    }[kind]
    return f"{group}/namespaces/{namespace}/{plural}/{document['metadata']['name']}"


def make_pod(name="demo"):
    return {
        "metadata": {
            "namespace": "payments",
            "name": name,
            "uid": name + "-uid",
            "resourceVersion": "1",
            "labels": {"app": name},
        },
        "spec": {"nodeName": "shared-node", "runtimeClassName": "gvisor"},
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "containerID": "containerd://" + "a" * 64,
                    "state": {"running": {}},
                }
            ],
        },
    }


class FakeKubernetes(Kubernetes):
    def __init__(self):
        super().__init__("/synthetic/kubectl", "synthetic", None, "https://synthetic.invalid")
        self.base += ["--server", "https://synthetic.invalid"]
        self.cluster_uid = "synthetic-cluster"
        baseline = yaml.safe_load(
            (REPOSITORY / "assets/policies/workloads/dns-https-allowlist.yaml").read_text()
        )
        baseline["metadata"].update(uid="baseline-uid", generation=1)
        self.resources = {
            BASELINE_PATH: baseline,
            "/api/v1/namespaces/kube-system": {"metadata": {"uid": self.cluster_uid}},
            "/api/v1/namespaces/payments": {
                "metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}
            },
            "/api/v1/namespaces/payments/pods/demo": make_pod(),
            "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer": {
                "metadata": {"uid": "installer-owner"},
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "env": [
                                        {
                                            "name": "SYSTEM_NAMESPACES",
                                            "value": json.dumps(
                                                [
                                                    "kube-system",
                                                    "straightjacket-runtime",
                                                    "straightjacket-system",
                                                ]
                                            ),
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                },
            },
            "/api/v1/namespaces/straightjacket-runtime/pods/installer": {
                "metadata": {
                    "name": "installer",
                    "namespace": "straightjacket-runtime",
                    "ownerReferences": [{"kind": "DaemonSet", "uid": "installer-owner"}],
                },
                "spec": {"nodeName": "shared-node"},
                "status": {"phase": "Running"},
            },
        }
        self.calls = []
        self.wait = False
        self.reading = asyncio.Event()
        self.cleanup_failed = False
        body = b"full\x00body" * 12_000
        self.observation = json.dumps(
            {
                "observability_mode": True,
                "request_body": {"body": base64.b64encode(body).decode(), "end_of_stream": True},
            }
        ).encode()
        parts = (len(self.observation) + 16383) // 16384
        self.records = [
            {
                "kind": "record-chunk",
                "trace": 1,
                "message": 1,
                "part": part,
                "parts": parts,
                "data": base64.b64encode(self.observation[offset : offset + 16384]).decode(),
            }
            for part, offset in enumerate(range(0, len(self.observation), 16384))
        ] + [
            {"kind": "trace-end", "trace": 1, "messages": 1},
            {"kind": "trace-error", "trace": 2, "messages": 0},
            {"kind": "health", "dropped": 7, "traces": 2},
        ]

    async def raw(self, path):
        parsed = urlsplit(path)
        if parsed.path in self.resources:
            return copy.deepcopy(self.resources[parsed.path])
        query = parse_qs(parsed.query)
        if parsed.path.endswith("/ciliumendpoints"):
            pod = self.resources["/api/v1/namespaces/payments/pods/demo"]
            return {
                "items": [
                    {
                        "metadata": {"ownerReferences": [{"uid": pod["metadata"]["uid"]}]},
                        "status": {
                            "state": "ready",
                            "identity": {
                                "labels": ["k8s:" + LABEL + "=" + pod["metadata"]["labels"][LABEL]],
                            },
                        },
                    }
                ],
                "metadata": {"resourceVersion": "1"},
            }
        if "limit" in query:
            items = [
                copy.deepcopy(value)
                for key, value in self.resources.items()
                if key.rsplit("/", 1)[0] == parsed.path
            ]
            for selector in query.get("fieldSelector", []):
                key, value = selector.split("=", 1)
                section, field = key.split(".")
                items = [item for item in items if item.get(section, {}).get(field) == value]
            return {"items": items, "metadata": {"resourceVersion": "1"}}
        raise OperationError("Unrecognized fixture resource: " + path, 404)


class FakeProcesses(Processes):
    def __init__(self, kube):
        super().__init__()
        self.kube = kube

    async def capture(self, argv, **kwargs):
        self.kube.calls.append(argv)
        if "create" in argv:
            document = json.loads(Path(argv[argv.index("-f") + 1]).read_text())
            document["metadata"].update(uid=document["metadata"]["name"] + "-uid")
            if "--dry-run=server" not in argv:
                self.kube.resources[resource_path(document)] = copy.deepcopy(document)
            return json.dumps(document).encode()
        if "patch" in argv:
            target = argv[argv.index("pod") + 1]
            pod = self.kube.resources["/api/v1/namespaces/payments/pods/" + target]
            patches = json.loads(argv[argv.index("-p") + 1])
            if patches[-1]["op"] == "remove":
                if self.kube.cleanup_failed:
                    raise OperationError("Fixture route restoration failed")
                del pod["metadata"]["labels"][LABEL]
            else:
                pod["metadata"]["labels"][LABEL] = patches[-1]["value"]
            return b"{}"
        if "delete" in argv:
            path = next(arg.removeprefix("--raw=") for arg in argv if arg.startswith("--raw="))
            uid = self.kube.resources[path]["metadata"]["uid"]
            del self.kube.resources[path]
            self.kube.resources = {
                key: value
                for key, value in self.kube.resources.items()
                if not any(
                    owner.get("uid") == uid
                    for owner in value.get("metadata", {}).get("ownerReferences", [])
                )
            }
        return b"{}"

    async def lines(self, argv, **kwargs):
        self.kube.calls.append(argv)
        lease = argv[argv.index("-lease") + 1]
        yield json.dumps({"kind": "ready", "lease": lease, "pid": 42, "start_ticks": "1"}).encode()
        await asyncio.sleep(0)
        self.kube.reading.set()
        if self.kube.wait:
            await asyncio.Event().wait()
        for value in self.kube.records:
            yield json.dumps(value).encode()
        yield json.dumps({"kind": "lease-end", "reason": "expired"}).encode()


@pytest.fixture
def source(monkeypatch, tmp_path):
    kube = FakeKubernetes()
    monkeypatch.setattr(http_source, "Processes", lambda: FakeProcesses(kube))

    async def binary(self):
        return tmp_path / "fake-binary"

    monkeypatch.setattr(HttpCapture, "binary", binary)
    return kube


async def resolve(name):
    return "/synthetic/" + name


def test_source_preserves_full_observations_and_loss_without_payload_files(source, tmp_path):
    published = []

    async def publish(value):
        published.append(value)

    asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    kinds = {record["kind"] for record in source.records}
    observed = [record for record in published if record["kind"] in kinds]
    assert [
        {key: record[key] for key in original}
        for record, original in zip(observed, source.records, strict=True)
    ] == source.records
    data = b"".join(
        base64.b64decode(record["data"]) for record in observed if record["kind"] == "record-chunk"
    )
    assert data == source.observation
    assert all(
        record["source"] == "tls-http" and record["pod_uid"] == "demo-uid" for record in published
    )

    states = [record["state"] for record in published if record["kind"] == "capture-state"]
    assert "ready" in states and states[-1] == "expired"
    assert any(
        "gap" in record["message"] for record in published if record["kind"] == "capture-state"
    )
    assert not list(tmp_path.rglob("*.jsonl"))
    assert not list(tmp_path.rglob("*.json"))
    assert (
        LABEL not in source.resources["/api/v1/namespaces/payments/pods/demo"]["metadata"]["labels"]
    )
    assert not any("sj-capture-" in path for path in source.resources)
    writes = [args for args in source.calls if "create" in args]
    assert len(writes) == 10 and all("--dry-run=server" in args for args in writes[:5])


def install_scoped_egress(source):
    baseline = source.resources[BASELINE_PATH]
    baseline["spec"]["endpointSelector"]["matchExpressions"].append(SCOPE_EXCLUSION)
    pod = source.resources["/api/v1/namespaces/payments/pods/demo"]
    pod["metadata"]["labels"][EGRESS_SCOPE] = "restricted"
    policy = yaml.safe_load((Path(__file__).parent / "fixtures/scoped-egress.yaml").read_text())
    policy["metadata"].update(namespace="payments", uid="scoped-uid", generation=1)
    policy["spec"]["endpointSelector"]["matchLabels"]["k8s:app"] = "demo"
    path = resource_path(policy)
    source.resources[path] = policy
    http = yaml.safe_load((REPOSITORY / "assets/policies/cilium/external-http.yaml").read_text())
    http["metadata"].update(uid="http-uid", generation=1)
    http["spec"]["endpointSelector"]["matchExpressions"].append(SCOPE_EXCLUSION)
    source.resources[
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/sj-profile-external-http"
    ] = http
    return pod, policy, path


def test_scoped_http_capture_never_restores_shared_domains_or_http(source, tmp_path):
    pod, policy, path = install_scoped_egress(source)
    created = []
    original_capture = source.calls

    async def publish(value):
        if value["kind"] == "capture-start":
            created.extend(
                copy.deepcopy(resource)
                for resource in source.resources.values()
                if resource.get("kind") == "CiliumNetworkPolicy"
                and resource["metadata"].get("labels", {}).get(LABEL)
            )
            assert value["domains"] == ["api.example.com"]

    asyncio.run(http_source.follow_http(source, pod, tmp_path, resolve, publish))
    assert len(created) == 1
    dns, https = created[0]["spec"]["egress"]
    assert dns["toPorts"][0]["rules"]["dns"] == [{"matchName": "api.example.com"}]
    assert https["toFQDNs"] == [{"matchName": "api.example.com"}]
    port = https["toPorts"][0]
    assert port["ports"] == [{"port": "443", "protocol": "TCP"}]
    assert port["serverNames"] == ["api.example.com"]
    assert source.resources[path] == policy
    assert pod["metadata"]["labels"][EGRESS_SCOPE] == "restricted"
    assert LABEL not in pod["metadata"]["labels"]
    assert any("-egress-policy-version" in args for args in original_capture)
    assert not any("sj-capture-" in key for key in source.resources)


@pytest.mark.parametrize(
    "change",
    [
        "old-baseline",
        "old-http",
        "dns",
        "tls",
        "wildcard",
        "grant",
        "ambiguous",
        "missing",
        "networkpolicy",
    ],
)
def test_scoped_capture_refuses_broadening_and_unsupported_grants(source, tmp_path, change):
    pod, policy, path = install_scoped_egress(source)
    if change == "old-baseline":
        source.resources[BASELINE_PATH]["spec"]["endpointSelector"]["matchExpressions"].remove(
            SCOPE_EXCLUSION
        )
    elif change == "old-http":
        source.resources[
            "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/sj-profile-external-http"
        ]["spec"]["endpointSelector"]["matchExpressions"].remove(SCOPE_EXCLUSION)
    elif change == "dns":
        policy["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"].append({"matchPattern": "*"})
    elif change == "tls":
        del policy["spec"]["egress"][1]["toPorts"][0]["originatingTLS"]
    elif change == "wildcard":
        policy["spec"]["egress"][1]["toPorts"][0]["serverNames"] = ["*.example.com"]
    elif change == "grant":
        policy["spec"]["egress"].append({"toEntities": ["world"]})
    elif change == "ambiguous":
        duplicate = copy.deepcopy(policy)
        duplicate["metadata"]["name"] = "duplicate"
        source.resources[resource_path(duplicate)] = duplicate
    elif change == "missing":
        del source.resources[path]
    else:
        source.resources["/apis/networking.k8s.io/v1/namespaces/payments/networkpolicies/extra"] = {
            "metadata": {"name": "extra"},
            "spec": {"egress": [{}]},
        }

    async def publish(value):
        pass

    with pytest.raises((RuntimeError, ValueError)):
        asyncio.run(http_source.follow_http(source, pod, tmp_path, resolve, publish))
    assert not source.calls


def test_scoped_policy_revision_change_after_review_aborts_before_writes(
    source, tmp_path, monkeypatch
):
    pod, policy, _ = install_scoped_egress(source)
    original = HttpCapture.plan

    async def plan(self, *args, **kwargs):
        result = await original(self, *args, **kwargs)
        policy["metadata"]["generation"] += 1
        return result

    monkeypatch.setattr(HttpCapture, "plan", plan)

    async def publish(value):
        pass

    with pytest.raises(RuntimeError, match="Scoped egress changed"):
        asyncio.run(http_source.follow_http(source, pod, tmp_path, resolve, publish))
    assert all("--dry-run=server" in args for args in source.calls if "create" in args)


@pytest.mark.parametrize("changed", [False, True])
@pytest.mark.parametrize(
    "asset", ["processing/default-deny", "policies/workloads/shared-egress-denies"]
)
def test_exact_platform_deny_is_compatible_but_modified_policy_is_not(
    source, tmp_path, changed, asset
):
    policy = yaml.safe_load((REPOSITORY / f"assets/{asset}.yaml").read_text())
    if changed:
        policy["spec"]["endpointSelector"] = {}
    source.resources[
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + policy["metadata"]["name"]
    ] = policy

    async def publish(value):
        pass

    if changed:
        with pytest.raises(RuntimeError, match="standard baseline"):
            asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
        assert not source.calls
    else:
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))


@pytest.mark.parametrize(
    "change", ["none", "wildcard", "other-domain", "extra-port", "capture-label"]
)
def test_only_stable_dns_to_existing_https_origins_can_coexist(source, tmp_path, change):
    baseline = source.resources[BASELINE_PATH]
    dns = copy.deepcopy(baseline["spec"]["egress"][0])
    baseline["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] = [{"matchName": "api.openai.com"}]
    policy = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "owned-origin-dns", "namespace": "payments"},
        "spec": {"endpointSelector": {"matchLabels": {"k8s:app": "demo"}}, "egress": [dns]},
    }
    if change == "wildcard":
        dns["toPorts"][0]["rules"]["dns"] = [{"matchPattern": "*"}]
    elif change == "other-domain":
        dns["toPorts"][0]["rules"]["dns"] = [{"matchName": "unapproved.invalid"}]
    elif change == "extra-port":
        dns["toPorts"][0]["ports"].append({"port": "443", "protocol": "TCP"})
    elif change == "capture-label":
        policy["spec"]["endpointSelector"]["matchLabels"] = {"k8s:" + LABEL: "forged"}
    path = "/apis/cilium.io/v2/namespaces/payments/ciliumnetworkpolicies/owned-origin-dns"
    source.resources[path] = copy.deepcopy(policy)

    async def publish(value):
        pass

    if change == "none":
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
        assert source.resources[path] == policy
        assert baseline["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] == [
            {"matchName": "api.openai.com"}
        ]
    else:
        with pytest.raises(RuntimeError, match="compatibility review"):
            asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
        assert not source.calls


def install_other_capture(kube, name="other"):
    pod = make_pod(name)
    kube.resources["/api/v1/namespaces/payments/pods/" + name] = pod
    controller = HttpCapture(None)
    documents = controller.documents(
        {
            "pod": pod,
            "baseline": kube.resources[BASELINE_PATH],
            "domains": ["akingscote.co.uk"],
        },
        "b" * 24,
    )
    documents[0]["metadata"]["uid"] = "other-lease-uid"
    for document in documents[1:]:
        document["metadata"]["ownerReferences"] = [
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": "sj-capture-" + "b" * 24,
                "uid": "other-lease-uid",
                "blockOwnerDeletion": True,
            }
        ]
    for document in documents:
        kube.resources[resource_path(document)] = document
    pod["metadata"]["labels"][LABEL] = "b" * 24
    return documents


def test_other_verified_capture_in_same_namespace_and_node_is_preserved(source, tmp_path):
    documents = install_other_capture(source)

    async def publish(value):
        pass

    asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    assert all(resource_path(document) in source.resources for document in documents)
    assert (
        source.resources["/api/v1/namespaces/payments/pods/other"]["metadata"]["labels"][LABEL]
        == "b" * 24
    )


@pytest.mark.parametrize("activated", [False, True])
def test_same_pod_lease_is_exclusive_before_and_after_activation(source, tmp_path, activated):
    documents = install_other_capture(source, "demo")
    if not activated:
        del source.resources["/api/v1/namespaces/payments/pods/demo"]["metadata"]["labels"][LABEL]

    async def publish(value):
        pass

    with pytest.raises(RuntimeError, match="already has a body-capture lease"):
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    assert not any("create" in args for args in source.calls)
    assert all(resource_path(document) in source.resources for document in documents)


@pytest.mark.parametrize(
    "change", ["label-only", "owner", "expired", "spec", "extra-specs", "listener", "pod"]
)
def test_foreign_or_modified_capture_policies_are_rejected(source, tmp_path, change):
    documents = install_other_capture(source)
    if change == "label-only":
        del source.resources[resource_path(documents[0])]
    elif change == "owner":
        documents[-1]["metadata"]["ownerReferences"][0]["uid"] = "foreign-owner"
    elif change == "expired":
        documents[0]["data"]["expires_at"] = str(time.time() - 1)
    elif change == "spec":
        documents[-1]["spec"]["egress"].append({"toEntities": ["world"]})
    elif change == "extra-specs":
        documents[-1]["specs"] = [{"egress": [{"toEntities": ["world"]}]}]
    elif change == "listener":
        documents[-2]["spec"]["resources"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"
        ]["virtual_hosts"][0]["domains"] = ["*"]
    elif change == "pod":
        source.resources["/api/v1/namespaces/payments/pods/other"]["metadata"]["uid"] = "replaced"

    async def publish(value):
        pass

    with pytest.raises(RuntimeError):
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    assert not any("create" in args for args in source.calls)


@pytest.mark.parametrize("fail_cleanup", [False, True])
def test_cancellation_restores_route_and_partial_cleanup_is_an_error(
    source, tmp_path, fail_cleanup
):
    source.wait = True
    source.cleanup_failed = fail_cleanup
    published = []

    async def publish(value):
        published.append(value)

    async def run():
        task = asyncio.create_task(
            http_source.follow_http(source, make_pod(), tmp_path, resolve, publish)
        )
        await source.reading.wait()
        task.cancel()
        with pytest.raises(RuntimeError if fail_cleanup else asyncio.CancelledError):
            await task

    asyncio.run(run())
    labels = source.resources["/api/v1/namespaces/payments/pods/demo"]["metadata"]["labels"]
    assert (LABEL in labels) == fail_cleanup
    assert published[-1]["state"] == ("failed" if fail_cleanup else "stopped")
    if fail_cleanup:
        assert published[-1]["cleanup_error"] == "Fixture route restoration failed"
    else:
        assert not any("sj-capture-" in path for path in source.resources)


@pytest.mark.parametrize("change", ["insecure", "system", "replaced", "unowned", "unrestricted"])
def test_source_rejects_unverified_targets_before_writes(source, tmp_path, change):
    pod = make_pod()
    if change == "insecure":
        source.base.append("--insecure-skip-tls-verify")
    elif change == "system":
        pod["metadata"]["namespace"] = "kube-system"
    elif change == "replaced":
        pod["metadata"]["uid"] = "old-uid"
    elif change == "unowned":
        source.resources["/api/v1/namespaces/straightjacket-runtime/pods/installer"]["metadata"][
            "ownerReferences"
        ] = []
    elif change == "unrestricted":
        source.resources["/api/v1/namespaces/payments"]["metadata"]["labels"] = {}

    async def publish(value):
        pass

    with pytest.raises(RuntimeError):
        asyncio.run(http_source.follow_http(source, pod, tmp_path, resolve, publish))
    assert not source.calls


def test_independent_http_source_imports_without_companion():
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; import straightjacket_telemetry.http_source; "
            "assert not any(name.startswith('straightjacket_companion') for name in sys.modules)",
        ],
        check=True,
    )


def test_http_publish_storage_failure_is_fatal_not_a_reconnectable_source_error(source, tmp_path):
    failed = False

    async def publish(value):
        nonlocal failed
        if not failed:
            failed = True
            raise OSError("Replay disk reserve exhausted")

    with pytest.raises(OSError, match="disk reserve"):
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    assert not any("create" in args for args in source.calls)


@pytest.mark.parametrize("enabled", [False, True])
def test_capture_preserves_only_the_present_reviewed_http80_allowance(source, tmp_path, enabled):
    extension = yaml.safe_load(
        (REPOSITORY / "assets/policies/cilium/external-http.yaml").read_text()
    )
    extension["metadata"].update(uid="http-policy-uid", generation=3)
    if enabled:
        source.resources[
            "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/sj-profile-external-http"
        ] = extension
    active_policy = None

    async def publish(value):
        nonlocal active_policy
        if value["kind"] == "capture-start":
            active_policy = copy.deepcopy(
                next(
                    item
                    for path, item in source.resources.items()
                    if "/ciliumnetworkpolicies/" in path
                )
            )

    asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    egress = active_policy["spec"]["egress"]
    assert egress[2:] == (extension["spec"]["egress"] if enabled else [])
    assert "listener" in egress[1]["toPorts"][0]
    collector_args = next(args for args in source.calls if "-http-policy-version" in args)
    assert collector_args[collector_args.index("-http-policy-version") + 1] == (
        "http-policy-uid:3" if enabled else ""
    )


def test_http80_change_after_review_never_applies_stale_allowances(source, tmp_path, monkeypatch):
    original_plan = HttpCapture.plan
    extension = yaml.safe_load(
        (REPOSITORY / "assets/policies/cilium/external-http.yaml").read_text()
    )
    extension["metadata"].update(uid="http-policy-uid", generation=3)
    path = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/sj-profile-external-http"
    source.resources[path] = extension

    async def plan(self, *args):
        result = await original_plan(self, *args)
        del source.resources[path]
        return result

    async def publish(value):
        pass

    monkeypatch.setattr(HttpCapture, "plan", plan)
    with pytest.raises(RuntimeError, match="HTTP/80 policy changed"):
        asyncio.run(http_source.follow_http(source, make_pod(), tmp_path, resolve, publish))
    assert not any("create" in args and "--dry-run=server" not in args for args in source.calls)
