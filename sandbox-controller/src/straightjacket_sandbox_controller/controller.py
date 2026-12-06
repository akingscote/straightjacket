"""Bounded node-side gVisor lifecycle controller using only the standard library."""

import base64
import copy
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock, local
from typing import Any
from xml.etree import ElementTree

API_GROUP = "sandbox.straightjacket.dev"
API_VERSION = "v1alpha1"
RUNSC = "/opt/straightjacket/gvisor/current/runsc"
RUNSC_ROOT = "/run/containerd/runsc/k8s.io"
OPERATIONS = f"/apis/{API_GROUP}/{API_VERSION}/sandboxoperations"
CONTROLS = f"/apis/{API_GROUP}/{API_VERSION}/sandboxcontrols"
PROTOCOL_ANNOTATION = "sandbox.straightjacket.dev/coordination-protocol"
NATIVE_LOCK = local()
MAX_DECISIONS = 256
MAX_CONTROL_WORKERS = 8
EXPECTED_FILES = ("checkpoint.img", "pages.img", "pages_meta.img")
STATE_DIRECTORY = Path("/host/run/straightjacket-sandbox-controller")
BLOCK_SIZE = 8 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024 * 1024
READY_FILE = Path("/tmp/sandbox-controller-ready")


def utc_now() -> datetime:
    return datetime.now(UTC)


def timestamp(value: datetime, *, timespec: str = "seconds") -> str:
    return value.isoformat(timespec=timespec).replace("+00:00", "Z")


class ControllerError(RuntimeError):
    pass


class OperationGone(ControllerError):
    pass


class ControllerBusy(ControllerError):
    pass


class KubernetesError(ControllerError):
    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


class Kubernetes:
    def __init__(self) -> None:
        directory = Path("/var/run/secrets/kubernetes.io/serviceaccount")
        self.token_path = directory / "token"
        self.context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
        self.base = (
            f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:"
            f"{os.environ.get('KUBERNETES_SERVICE_PORT_HTTPS', '443')}"
        )

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={
                "Authorization": "Bearer " + self.token_path.read_text().strip(),
                "Content-Type": (
                    "application/merge-patch+json" if method == "PATCH" else "application/json"
                ),
            },
        )
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=20) as response:
                raw = response.read(16 * 1024 * 1024)
        except urllib.error.HTTPError as error:
            detail = error.read(2000).decode(errors="replace")
            raise KubernetesError(
                f"Kubernetes API {method} {path} failed: {error.code} {detail}", error.code
            ) from error
        except urllib.error.URLError as error:
            raise ControllerError(
                f"Kubernetes API {method} {path} is unavailable: {error}"
            ) from error
        return json.loads(raw) if raw else None

    def pod(self, namespace: str, name: str) -> dict[str, Any]:
        return self.request("GET", f"/api/v1/namespaces/{namespace}/pods/{name}")

    def operations(self) -> list[dict[str, Any]]:
        return self.items(OPERATIONS)

    def control_path(self, namespace: str, pod_uid: str) -> str:
        name = "pod-" + pod_uid
        if not re.fullmatch(r"[a-z0-9][-a-z0-9]{0,248}[a-z0-9]", name):
            name = "pod-" + hashlib.sha256(pod_uid.encode()).hexdigest()
        return f"/apis/{API_GROUP}/{API_VERSION}/namespaces/{namespace}/sandboxcontrols/{name}"

    def control(self, namespace: str, pod_uid: str) -> dict[str, Any] | None:
        try:
            return self.request("GET", self.control_path(namespace, pod_uid))
        except KubernetesError as error:
            if error.status_code == 404:
                return None
            raise

    def create_control(self, operation: dict[str, Any]) -> dict[str, Any]:
        metadata, spec = operation["metadata"], operation["spec"]
        path = self.control_path(metadata["namespace"], spec["podUID"])
        return self.request(
            "POST",
            path.rsplit("/", 1)[0],
            {
                "apiVersion": f"{API_GROUP}/{API_VERSION}",
                "kind": "SandboxControl",
                "metadata": {
                    "name": path.rsplit("/", 1)[1],
                    "namespace": metadata["namespace"],
                    "annotations": {PROTOCOL_ANNOTATION: "1"},
                },
                "spec": {"podName": spec["podName"], "podUID": spec["podUID"]},
            },
        )

    def control_status(self, control: dict[str, Any], status: dict[str, Any]) -> dict[str, Any]:
        return self.request(
            "PUT",
            self.control_path(control["metadata"]["namespace"], control["spec"]["podUID"])
            + "/status",
            {
                "apiVersion": f"{API_GROUP}/{API_VERSION}",
                "kind": "SandboxControl",
                "metadata": {
                    "name": control["metadata"]["name"],
                    "namespace": control["metadata"]["namespace"],
                    "uid": control["metadata"]["uid"],
                    "resourceVersion": control["metadata"]["resourceVersion"],
                },
                "spec": control["spec"],
                "status": status,
            },
        )

    def delete_control(self, control: dict[str, Any]) -> None:
        self.request(
            "DELETE",
            self.control_path(control["metadata"]["namespace"], control["spec"]["podUID"]),
            {
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": {
                    "uid": control["metadata"]["uid"],
                    "resourceVersion": control["metadata"]["resourceVersion"],
                },
            },
        )

    def pods(self, node: str) -> list[dict[str, Any]]:
        return self.items("/api/v1/pods", {"fieldSelector": "spec.nodeName=" + node})

    def items(self, path: str, filters: dict[str, str] | None = None) -> list[dict[str, Any]]:
        operations: list[dict[str, Any]] = []
        continuation = ""
        for _ in range(20):
            query = urllib.parse.urlencode(
                {"limit": 200, "continue": continuation, **(filters or {})}
            )
            page = self.request("GET", path + "?" + query)
            operations.extend(page["items"])
            continuation = page.get("metadata", {}).get("continue", "")
            if not continuation:
                return operations
        raise ControllerError("Resource inventory exceeds the bounded 4000-object limit.")

    def status(self, operation: dict[str, Any], status: dict[str, Any]) -> None:
        self.patch_status(operation, status, terminal=False)

    def observation(self, operation: dict[str, Any], runtime: dict[str, Any]) -> None:
        self.patch_status(operation, {"runtime": runtime}, terminal=True)

    def patch_status(
        self, operation: dict[str, Any], status: dict[str, Any], *, terminal: bool
    ) -> None:
        namespace = operation["metadata"]["namespace"]
        name = operation["metadata"]["name"]
        path = (
            f"{OPERATIONS.replace('/sandboxoperations', '')}/namespaces/"
            f"{namespace}/sandboxoperations/{name}"
        )
        try:
            current = self.request("GET", path)
        except KubernetesError as error:
            if error.status_code == 404:
                raise OperationGone("The sandbox operation was deleted.") from error
            raise
        if (
            current["metadata"]["uid"] != operation["metadata"]["uid"]
            or current["spec"] != operation["spec"]
        ):
            raise OperationGone("The operation was replaced or changed before its status update.")
        completed = (current.get("status") or {}).get("phase") in ("Succeeded", "Failed")
        if completed != terminal:
            return
        operation["metadata"].update(current["metadata"])
        updated = self.request(
            "PATCH",
            path + "/status",
            {
                "metadata": {
                    "uid": operation["metadata"]["uid"],
                    "resourceVersion": operation["metadata"]["resourceVersion"],
                },
                "status": status,
            },
        )
        operation["metadata"].update(updated["metadata"])


class BlobStore:
    """Azure Blob REST client for small manifests and bounded block uploads."""

    def __init__(self, endpoint: str, container: str) -> None:
        parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
        if parsed.scheme != "https" or not parsed.netloc or parsed.path:
            raise ControllerError("Storage endpoint must be an HTTPS account origin.")
        self.endpoint = endpoint.rstrip("/")
        self.container = container
        self._token: str | None = None
        self._expires = 0.0

    def bearer(self) -> str:
        now = time.time()
        if self._token and now + 300 < self._expires:
            return self._token
        tenant = os.environ["AZURE_TENANT_ID"]
        client = os.environ["AZURE_CLIENT_ID"]
        assertion = Path(os.environ["AZURE_FEDERATED_TOKEN_FILE"]).read_text().strip()
        fields = urllib.parse.urlencode(
            {
                "client_id": client,
                "client_assertion_type": ("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                "client_assertion": assertion,
                "grant_type": "client_credentials",
                "scope": "https://storage.azure.com/.default",
            }
        ).encode()
        request = urllib.request.Request(
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data=fields,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                value = json.load(response)
        except (urllib.error.URLError, KeyError, json.JSONDecodeError) as error:
            raise ControllerError("Azure Blob token acquisition failed.") from error
        self._token = value["access_token"]
        self._expires = now + int(value.get("expires_in", 3600))
        return self._token

    def request(
        self,
        method: str,
        name: str,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        query: dict[str, str] | None = None,
        expected: set[int] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        target = urllib.parse.urlsplit(self.endpoint)
        if target.hostname is None:
            raise ControllerError("Storage endpoint has no hostname.")
        path = f"{target.path}/{urllib.parse.quote(self.container, safe='')}/" + urllib.parse.quote(
            name, safe="/"
        )
        if query:
            path += "?" + urllib.parse.urlencode(query)
        request_headers = {
            "Authorization": "Bearer " + self.bearer(),
            "x-ms-date": datetime.now(UTC).strftime("%a, %d %b %Y %H:%M:%S GMT"),
            "x-ms-version": "2023-11-03",
            **(headers or {}),
        }
        connection = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=120)
        try:
            connection.request(method, path, body, request_headers)
            response = connection.getresponse()
            data = response.read(2 * 1024 * 1024)
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            if expected is not None and response.status not in expected:
                raise ControllerError(
                    f"Blob {method} {name} failed with HTTP {response.status}: "
                    + data[:1000].decode(errors="replace")
                )
            return response.status, response_headers, data
        except (OSError, http.client.HTTPException) as error:
            raise ControllerError(f"Blob {method} {name} transport failed: {error}") from error
        finally:
            connection.close()

    def upload(self, name: str, source: Path) -> None:
        digest = hashlib.md5(usedforsecurity=False)
        size = 0
        blocks: list[str] = []
        with source.open("rb") as handle:
            while chunk := handle.read(BLOCK_SIZE):
                size += len(chunk)
                if size > MAX_SNAPSHOT_BYTES:
                    raise ControllerError("Snapshot exceeds the 32 GiB upload limit.")
                digest.update(chunk)
                block = base64.b64encode(os.urandom(24)).decode()
                blocks.append(block)
                self.request(
                    "PUT",
                    name,
                    chunk,
                    {
                        "Content-Length": str(len(chunk)),
                        "Content-MD5": base64.b64encode(
                            hashlib.md5(chunk, usedforsecurity=False).digest()
                        ).decode(),
                    },
                    {"comp": "block", "blockid": block},
                    {201},
                )
        root = ElementTree.Element("BlockList")
        for block in blocks:
            ElementTree.SubElement(root, "Uncommitted").text = block
        payload = ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)
        status, _, _ = self.request(
            "PUT",
            name,
            payload,
            {
                "Content-Length": str(len(payload)),
                "Content-MD5": base64.b64encode(
                    hashlib.md5(payload, usedforsecurity=False).digest()
                ).decode(),
                "If-None-Match": "*",
                "x-ms-blob-content-type": "application/octet-stream",
                "x-ms-blob-content-md5": base64.b64encode(digest.digest()).decode(),
            },
            {"comp": "blocklist"},
            {201, 412},
        )
        if status == 412:
            _, properties, _ = self.request("HEAD", name, expected={200})
            expected_md5 = base64.b64encode(digest.digest()).decode()
            if (
                int(properties["content-length"]) != source.stat().st_size
                or properties.get("content-md5") != expected_md5
            ):
                raise ControllerError(f"Existing blob {name} has different contents.")


def host_command(arguments: list[str], timeout: int = 120) -> str:
    result = subprocess.run(
        ["chroot", "/host", *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        pass_fds=getattr(NATIVE_LOCK, "descriptors", ()),
    )
    if result.returncode:
        raise ControllerError(result.stderr.strip()[-2000:] or "Node command failed.")
    if len(result.stdout) > 2 * 1024 * 1024:
        raise ControllerError("Node command exceeded its output limit.")
    return result.stdout


class Controller:
    def __init__(self, kube: Kubernetes) -> None:
        self.kube = kube
        self.node = os.environ["NODE_NAME"]
        self.system_namespaces = frozenset(json.loads(os.environ.get("SYSTEM_NAMESPACES", "[]")))
        if not self.system_namespaces:
            raise ControllerError("Explicit system namespace exclusions are required.")
        self.blob = BlobStore(
            os.environ["SNAPSHOT_STORAGE_ENDPOINT"], os.environ["SNAPSHOT_STORAGE_CONTAINER"]
        )
        STATE_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
        STATE_DIRECTORY.chmod(0o700)
        self.release = host_command([RUNSC, "--version"]).splitlines()[0]
        expected = os.environ["GVISOR_RELEASE"]
        if self.release != f"runsc version release-{expected}":
            raise ControllerError(f"Sandbox controller requires pinned runsc release {expected}.")
        self.snapshot_workers = ThreadPoolExecutor(max_workers=1, thread_name_prefix="snapshot")
        self.control_workers = ThreadPoolExecutor(
            max_workers=MAX_CONTROL_WORKERS, thread_name_prefix="sandbox-control"
        )
        self.control_inflight: dict[str, Future[None]] = {}
        self.sandbox_locks: dict[str, Lock] = {}
        self.inflight: dict[
            str, tuple[Future[dict[str, Any]], dict[str, Any], str, str, list[str]]
        ] = {}
        self.last_observation = 0.0
        if os.environ.get("SANDBOX_COORDINATION_PROTOCOL", "1") != "1":
            raise ControllerError("This controller requires pause ownership protocol 1.")
        self.coordination_enabled = True
        self.controller_epoch = str(uuid.uuid4())

    def identity(
        self, operation: dict[str, Any], *, timeout: int = 120
    ) -> tuple[dict[str, Any], str, str, list[str]]:
        spec = operation["spec"]
        namespace = operation["metadata"]["namespace"]
        if namespace in self.system_namespaces:
            raise ControllerError("Sandbox operations cannot target a system namespace.")
        action = spec["action"]
        if action not in ("pause", "resume", "snapshot"):
            raise ControllerError("Unsupported sandbox action.")
        pod = self.kube.pod(namespace, spec["podName"])
        metadata = pod.get("metadata", {})
        pod_spec = pod.get("spec", {})
        status = pod.get("status", {})
        if (
            metadata.get("uid") != spec["podUID"]
            or metadata.get("deletionTimestamp")
            or pod_spec.get("nodeName") != self.node
            or pod_spec.get("runtimeClassName") != "gvisor"
            or status.get("phase") != "Running"
        ):
            raise ControllerError(
                "Pod UID, node, runtime or running state no longer matches this operation."
            )
        running = [
            item
            for item in status.get("containerStatuses", [])
            if "running" in item.get("state", {})
        ]
        if not running:
            raise ControllerError("The Pod has no running application container.")
        container_ids = [item["containerID"].removeprefix("containerd://") for item in running]
        for container_id in container_ids:
            if not re.fullmatch(r"[a-f0-9]{64}", container_id):
                raise ControllerError("CRI returned an invalid container ID.")
        crictl = next(
            (
                path
                for path in ("/usr/local/bin/crictl", "/usr/bin/crictl")
                if Path("/host" + path).exists()
            ),
            None,
        )
        if crictl is None:
            raise ControllerError("The node CRI inspection tool is unavailable.")
        info = json.loads(
            host_command(
                [
                    crictl,
                    "--runtime-endpoint",
                    "unix:///run/containerd/containerd.sock",
                    "inspect",
                    container_ids[0],
                ],
                timeout,
            )
        )
        labels = info.get("status", {}).get("labels", {})
        if (
            labels.get("io.kubernetes.pod.uid") != spec["podUID"]
            or labels.get("io.kubernetes.pod.namespace") != namespace
            or labels.get("io.kubernetes.pod.name") != spec["podName"]
            or info.get("info", {}).get("runtimeType") != "io.containerd.runsc.v1"
        ):
            raise ControllerError("CRI Pod identity or runtime no longer matches.")
        sandbox = str(info.get("info", {}).get("sandboxID", ""))
        if not re.fullmatch(r"[a-f0-9]{64}", sandbox):
            raise ControllerError("CRI returned an invalid gVisor sandbox ID.")
        return pod, sandbox, container_ids[0], container_ids

    @contextmanager
    def runtime_guard(self, sandbox: str) -> Iterator[None]:
        if not re.fullmatch(r"[a-f0-9]{64}", sandbox):
            raise ControllerError("Invalid sandbox lock identity.")
        lock = self.sandbox_locks.setdefault(sandbox, Lock())
        if not lock.acquire(blocking=False):
            raise ControllerBusy(
                "Another lifecycle action is using this sandbox. Retry after it completes."
            )
        try:
            directory = STATE_DIRECTORY / "locks"
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Never unlink lock files: replacement inodes would split the native fence.
            with (directory / sandbox).open("a+b") as handle:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise ControllerBusy("Another node controller owns this sandbox.") from error
                previous = getattr(NATIVE_LOCK, "descriptors", ())
                NATIVE_LOCK.descriptors = (*previous, handle.fileno())
                try:
                    yield
                finally:
                    NATIVE_LOCK.descriptors = previous
                    # Closing, rather than LOCK_UN, keeps a surviving runsc child's fence.
        finally:
            lock.release()

    def save_control(self, control: dict[str, Any], status: dict[str, Any]) -> dict[str, Any]:
        updated = copy.deepcopy(status)
        updated["revision"] = control.get("status", {}).get("revision", 0) + 1
        return self.kube.control_status(control, updated)

    def control_for(self, operation: dict[str, Any], sandbox: str) -> dict[str, Any]:
        """Called only under the host native fence; never infer lost ownership."""
        spec = operation["spec"]
        namespace = operation["metadata"]["namespace"]
        control = self.kube.control(namespace, spec["podUID"])
        markers = STATE_DIRECTORY / "bindings"
        markers.mkdir(mode=0o700, parents=True, exist_ok=True)
        marker = markers / hashlib.sha256(f"{namespace}/{spec['podUID']}".encode()).hexdigest()
        if control is None:
            if spec.get("coordination"):
                raise ControllerError("SandboxControl is absent; enroll and inspect before acting.")
            control = self.kube.create_control(operation)
        if control["spec"] != {"podName": spec["podName"], "podUID": spec["podUID"]}:
            raise ControllerError("SandboxControl Pod binding does not match.")
        if control["metadata"].get("deletionTimestamp"):
            raise ControllerError("SandboxControl is being deleted; ownership is unknown.")
        previous_uid = marker.read_text() if marker.exists() else None
        status = control.get("status") or {}
        if not status:
            runtime = self.runtime_observation(operation, sandbox)
            unknown = previous_uid is not None or runtime["state"] != "running"
            status = {
                "protocolVersion": 1,
                "bindingGeneration": 1,
                "nodeName": self.node,
                "sandboxID": sandbox,
                "ownership": "unknown" if unknown else "known",
                "runtime": runtime,
                "holds": (
                    [
                        {
                            "id": "unknown-" + control["metadata"]["uid"],
                            "kind": "unknown",
                            "requestedBy": "unknown",
                            "state": "unknown",
                        }
                    ]
                    if unknown
                    else []
                ),
                "decisions": [],
            }
            control = self.save_control(control, status)
        elif (
            status["nodeName"] != self.node
            or status["sandboxID"] != sandbox
            or (previous_uid is not None and previous_uid != control["metadata"]["uid"])
        ):
            status = copy.deepcopy(status)
            status["ownership"] = "unknown"
            status["runtime"] = {
                "state": "unknown",
                "observedAt": timestamp(utc_now()),
                "podUID": spec["podUID"],
                "nodeName": self.node,
                "sandboxID": sandbox,
                "message": "Runtime binding or ledger UID changed; fresh enrollment is required.",
            }
            self.save_control(control, status)
            raise ControllerError(status["runtime"]["message"])
        if previous_uid is None:
            # Persist the tombstone before any hold/action; loss of API state cannot re-enroll.
            with marker.open("x") as handle:
                handle.write(control["metadata"]["uid"])
                handle.flush()
                os.fsync(handle.fileno())
            descriptor = os.open(markers, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return control

    @staticmethod
    def decision(operation: dict[str, Any]) -> dict[str, Any]:
        spec = operation["spec"]
        coordination = spec.get("coordination") or {}
        return {
            "operationUID": operation["metadata"]["uid"],
            "operationName": operation["metadata"].get("name", ""),
            "action": spec["action"],
            "decisionID": coordination.get("decisionID", operation["metadata"]["uid"]),
            "incidentID": coordination.get("incidentID", ""),
            "requestedBy": coordination.get("requestedBy", "manual"),
            "releaseHoldID": coordination.get("releaseHoldID", ""),
            "expectedRevision": coordination.get("expectedRevision", -1),
        }

    def complete_control(
        self, control: dict[str, Any], pending: dict[str, Any], runtime: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        status = copy.deepcopy(control["status"])
        hold_id = pending["holdID"]
        if pending["action"] == "pause":
            for hold in status["holds"]:
                if hold["id"] == hold_id:
                    hold["state"] = "active"
            effect = "hold-acquired"
        else:
            release_ids = pending.get("releaseHoldIDs", [hold_id])
            status["holds"] = [hold for hold in status["holds"] if hold["id"] not in release_ids]
            effect = "hold-released-still-paused" if status["holds"] else "resumed"
        receipt = {
            **pending["decision"],
            "holdID": hold_id,
            "effect": effect,
            "ledgerRevision": status["revision"] + 1,
        }
        status["decisions"].append(receipt)
        status["pendingAction"] = None
        status["runtime"] = runtime
        control = self.save_control(control, status)
        return control, receipt

    def recover_control(self, operation: dict[str, Any], control: dict[str, Any]) -> dict[str, Any]:
        status = copy.deepcopy(control["status"])
        pending = status.get("pendingAction")
        runtime = self.runtime_observation(operation, status["sandboxID"])
        if pending:
            if pending["action"] == "pause" and pending.get("state") != "unknown":
                try:
                    if runtime["state"] != "paused":
                        self.runsc("pause", status["sandboxID"])
                        runtime = self.runtime_observation(operation, status["sandboxID"])
                except (ControllerError, OSError, ValueError, subprocess.SubprocessError) as error:
                    self.control_failure(control, operation, error)
                    raise
                if runtime["state"] == "paused":
                    return self.complete_control(control, pending, runtime)[0]
            # Recovery may confirm a previously requested resume, but NEVER initiates one.
            elif pending["action"] == "resume":
                releases = pending.get("releaseHoldIDs", [pending["holdID"]])
                remaining = [hold for hold in status["holds"] if hold["id"] not in releases]
                target = "paused" if remaining else "running"
                if runtime["state"] == target:
                    return self.complete_control(control, pending, runtime)[0]
            pending["state"] = "unknown"
            status["ownership"] = "unknown"
            runtime["message"] = "Interrupted native action; ownership requires explicit review."
        elif status["holds"] and runtime["state"] != "paused":
            status["ownership"] = "unknown"
            runtime["message"] = "Active holds disagree with native state; release is refused."
        elif not status["holds"] and runtime["state"] == "paused":
            status["ownership"] = "unknown"
            status["holds"].append(
                {
                    "id": "unknown-" + control["metadata"]["uid"],
                    "kind": "unknown",
                    "requestedBy": "unknown",
                    "state": "unknown",
                }
            )
            runtime["message"] = "An external pause has no authenticated owner."
        # Observations do not consume ownership revisions, but are still resourceVersion fenced.
        status["runtime"] = runtime
        if (
            status["ownership"] != control["status"]["ownership"]
            or status["holds"] != control["status"]["holds"]
            or status.get("pendingAction") != control["status"].get("pendingAction")
        ):
            return self.save_control(control, status)
        return self.kube.control_status(control, status)

    def control_failure(
        self, control: dict[str, Any], operation: dict[str, Any], error: Exception
    ) -> None:
        status = copy.deepcopy(control["status"])
        status["ownership"] = "unknown"
        if status.get("pendingAction"):
            status["pendingAction"]["state"] = "unknown"
        status["runtime"] = {
            "state": "unknown",
            "observedAt": timestamp(utc_now(), timespec="microseconds"),
            "podUID": operation["spec"]["podUID"],
            "nodeName": self.node,
            "sandboxID": status["sandboxID"],
            "message": str(error)[-2000:],
        }
        for hold in status["holds"]:
            if hold["state"] != "active":
                hold["state"] = "unknown"
        operation.setdefault("status", {}).update(
            {
                "effect": "unknown",
                "controlUID": control["metadata"]["uid"],
                "bindingGeneration": status["bindingGeneration"],
                "ledgerRevision": status["revision"],
                "holdID": (status.get("pendingAction") or {}).get("holdID", ""),
                "runtime": status["runtime"],
            }
        )
        updated = self.save_control(control, status)
        operation["status"]["ledgerRevision"] = updated["status"]["revision"]

    def owned_action(self, operation: dict[str, Any], sandbox: str) -> dict[str, Any]:
        control = self.control_for(operation, sandbox)
        control = self.recover_control(operation, control)
        status = copy.deepcopy(control["status"])
        coordination = operation["spec"].get("coordination")
        decision = self.decision(operation)
        operation.setdefault("status", {}).update(
            self.control_result(
                control,
                {
                    "effect": "failed",
                    "holdID": decision["releaseHoldID"] or decision["operationUID"],
                },
            )
        )
        if coordination:
            if (
                coordination.get("protocolVersion") != 1
                or coordination.get("controlUID") != control["metadata"]["uid"]
                or coordination.get("bindingGeneration") != status["bindingGeneration"]
            ):
                raise ControllerError("Coordination protocol or SandboxControl binding changed.")
        for receipt in status["decisions"]:
            if (
                receipt["requestedBy"] == decision["requestedBy"]
                and receipt["decisionID"] == decision["decisionID"]
            ):
                if any(
                    receipt[key] != decision[key]
                    for key in (
                        "action",
                        "incidentID",
                        "releaseHoldID",
                        "expectedRevision",
                    )
                ):
                    raise ControllerError("Decision ID was already used with a different request.")
                return self.control_result(control, receipt)
        if coordination and coordination.get("expectedRevision") != status["revision"]:
            raise ControllerError("SandboxControl revision conflict; inspect again.")
        if status["ownership"] != "known" or status.get("pendingAction"):
            raise ControllerError("Sandbox ownership is unknown or unresolved; release is refused.")
        if len(status["decisions"]) >= MAX_DECISIONS:
            raise ControllerError("Sandbox decision ledger is full; no decision was discarded.")
        action = operation["spec"]["action"]
        hold_id = operation["metadata"]["uid"]
        release_ids: list[str] = []
        if action == "pause":
            if len(status["holds"]) >= 128:
                raise ControllerError("Sandbox active hold limit reached.")
            if len(status["decisions"]) + len(status["holds"]) + 2 > MAX_DECISIONS:
                raise ControllerError("Decision capacity is reserved for releasing existing holds.")
            status["holds"].append(
                {
                    "id": hold_id,
                    "kind": "coordinated" if coordination else "manual",
                    "requestedBy": decision["requestedBy"],
                    "decisionID": decision["decisionID"],
                    "incidentID": decision["incidentID"],
                    "state": "pending",
                }
            )
        else:
            if coordination:
                hold_id = coordination.get("releaseHoldID", "")
                hold = next((item for item in status["holds"] if item["id"] == hold_id), None)
                if (
                    hold is None
                    or hold["kind"] != "coordinated"
                    or hold["requestedBy"] != decision["requestedBy"]
                ):
                    raise ControllerError("The named hold is absent or belongs to another actor.")
            else:
                if any(hold["kind"] != "manual" for hold in status["holds"]):
                    raise ControllerError(
                        "Protected pause holds exist; an unqualified resume is forbidden."
                    )
                # Legacy manual controls release only the aggregate manual ownership.
                hold_id = "manual"
                release_ids = [hold["id"] for hold in status["holds"]]
            if coordination:
                release_ids = [hold_id]
            for hold in status["holds"]:
                if hold["id"] in release_ids:
                    hold["state"] = "releasing"
        pending = {
            "action": action,
            "holdID": hold_id,
            "decision": decision,
            "state": "pending",
            "controllerEpoch": self.controller_epoch,
            "releaseHoldIDs": release_ids,
        }
        status["pendingAction"] = pending
        operation.setdefault("status", {})["effect"] = "unknown"
        # A committed CAS intent is a prerequisite of EVERY coordinated native write.
        control = self.save_control(control, status)
        operation["status"]["ledgerRevision"] = control["status"]["revision"]
        try:
            _, current, _, _ = self.identity(operation)
            if current != sandbox:
                raise ControllerError("Runtime identity changed after committing the intent.")
            target = "paused" if action == "pause" else "running"
            if action == "resume" and any(
                hold["id"] not in release_ids for hold in status["holds"]
            ):
                target = "paused"
            if self.state(sandbox) != target:
                self.runsc("pause" if target == "paused" else "resume", sandbox)
            runtime = self.runtime_observation(operation, sandbox)
            if runtime["state"] != target:
                raise ControllerError("Native state did not confirm the requested hold effect.")
            control, receipt = self.complete_control(control, pending, runtime)
        except (ControllerError, OSError, ValueError, subprocess.SubprocessError) as error:
            self.control_failure(control, operation, error)
            raise
        return self.control_result(control, receipt)

    def observe_controls(self) -> None:
        pods = sorted(self.kube.pods(self.node), key=lambda pod: pod["metadata"]["uid"])
        cursor = getattr(self, "control_cursor", 0)
        started = time.monotonic()
        for offset in range(min(20, len(pods))):
            if offset and time.monotonic() - started > 5:
                break
            index = (cursor + offset) % len(pods)
            self.control_cursor = index + 1
            pod = pods[index]
            metadata = pod["metadata"]
            if (
                metadata["namespace"] in self.system_namespaces
                or metadata.get("deletionTimestamp")
                or pod.get("spec", {}).get("runtimeClassName") != "gvisor"
                or pod.get("status", {}).get("phase") != "Running"
            ):
                continue
            operation = {
                "metadata": metadata,
                "spec": {"podName": metadata["name"], "podUID": metadata["uid"], "action": "pause"},
            }
            control = None
            try:
                _, sandbox, _, _ = self.identity(operation, timeout=10)
                with self.runtime_guard(sandbox):
                    control = self.control_for(operation, sandbox)
                    self.recover_control(operation, control)
            except ControllerBusy:
                continue
            except (ControllerError, OSError, ValueError, subprocess.SubprocessError) as error:
                # Do not write outside the native fence. Stale observations remain visibly stale.
                print(f"Sandbox control observation failed: {error}", file=sys.stderr, flush=True)

    def prune_unheld_controls(self) -> None:
        controls = sorted(self.kube.items(CONTROLS), key=lambda item: item["metadata"]["uid"])
        cursor = getattr(self, "cleanup_cursor", 0)
        started = time.monotonic()
        for offset in range(min(20, len(controls))):
            if offset and time.monotonic() - started > 5:
                break
            index = (cursor + offset) % len(controls)
            self.cleanup_cursor = index + 1
            item = controls[index]
            status = item.get("status") or {}
            if status.get("nodeName") != self.node or not status.get("sandboxID"):
                continue
            try:
                with self.runtime_guard(status["sandboxID"]):
                    control = self.kube.control(
                        item["metadata"]["namespace"], item["spec"]["podUID"]
                    )
                    if control is None:
                        continue
                    status = control.get("status") or {}
                    if (
                        status.get("ownership") != "known"
                        or status.get("holds")
                        or status.get("pendingAction")
                        or status.get("runtime", {}).get("state") != "running"
                    ):
                        continue
                    try:
                        pod = self.kube.pod(
                            control["metadata"]["namespace"], control["spec"]["podName"]
                        )
                    except KubernetesError as error:
                        if error.status_code != 404:
                            raise
                        pod = {}
                    if pod.get("metadata", {}).get("uid") == control["spec"]["podUID"]:
                        continue
                    # Keep the host tombstone. Only absent, fully released bindings are GC'd.
                    self.kube.delete_control(control)
            except ControllerBusy:
                continue

    def snapshot_intent(self, operation: dict[str, Any], sandbox: str) -> dict[str, Any] | None:
        if not getattr(self, "coordination_enabled", False):
            return None
        control = self.control_for(operation, sandbox)
        control = self.recover_control(operation, control)
        status = copy.deepcopy(control["status"])
        if status["holds"] or status["ownership"] != "known" or status.get("pendingAction"):
            raise ControllerError(
                "Snapshot cannot bypass protected, manual or unknown pause holds."
            )
        status["pendingAction"] = {
            "action": "snapshot",
            "operationUID": operation["metadata"]["uid"],
            "state": "pending",
        }
        return self.save_control(control, status)

    @staticmethod
    def control_result(control: dict[str, Any], receipt: dict[str, Any]) -> dict[str, Any]:
        return {
            "effect": receipt["effect"],
            "holdID": receipt["holdID"],
            "controlUID": control["metadata"]["uid"],
            "bindingGeneration": control["status"]["bindingGeneration"],
            "ledgerRevision": control["status"]["revision"],
            "runtime": control["status"]["runtime"],
        }

    def state(self, sandbox: str) -> str:
        value = json.loads(
            host_command([RUNSC, "--root=" + RUNSC_ROOT, "state", sandbox], timeout=10)
        )
        if value.get("id") != sandbox or value.get("status") not in ("running", "paused"):
            raise ControllerError("The exact sandbox is no longer running or paused.")
        return str(value["status"])

    def runtime_observation(self, operation: dict[str, Any], sandbox: str) -> dict[str, Any]:
        return {
            "state": self.state(sandbox),
            "observedAt": timestamp(utc_now(), timespec="microseconds"),
            "podUID": operation["spec"]["podUID"],
            "nodeName": self.node,
            "sandboxID": sandbox,
        }

    def observe(self, operations: list[dict[str, Any]]) -> None:
        pods = {
            pod["metadata"]["uid"]
            for pod in self.kube.pods(self.node)
            if pod["metadata"]["namespace"] not in self.system_namespaces
            and not pod["metadata"].get("deletionTimestamp")
            and pod.get("spec", {}).get("runtimeClassName") == "gvisor"
            and pod.get("status", {}).get("phase") == "Running"
        }
        latest: dict[str, dict[str, Any]] = {}
        for operation in operations:
            status = operation.get("status") or {}
            uid = operation["spec"]["podUID"]
            if (
                uid not in pods
                or status.get("nodeName") != self.node
                or status.get("phase") not in ("Succeeded", "Failed")
                or not status.get("sandboxID")
            ):
                continue
            previous = latest.get(uid)
            if (
                previous is None
                or operation["metadata"]["creationTimestamp"]
                > previous["metadata"]["creationTimestamp"]
            ):
                latest[uid] = operation
        candidates = sorted(
            latest.values(),
            key=lambda operation: (
                (operation.get("status") or {}).get("runtime", {}).get("observedAt", "")
            ),
        )
        started = time.monotonic()
        for operation in candidates[:20]:
            if time.monotonic() - started > 5:
                break
            sandbox = operation["status"]["sandboxID"]
            try:
                _, current, _, _ = self.identity(operation, timeout=10)
                if current != sandbox:
                    raise ControllerError("The Pod sandbox was replaced after this operation.")
                with self.runtime_guard(sandbox):
                    runtime = self.runtime_observation(operation, sandbox)
            except (
                ControllerError,
                KeyError,
                ValueError,
                OSError,
                subprocess.SubprocessError,
            ) as error:
                runtime = {
                    "state": "unknown",
                    "observedAt": timestamp(utc_now(), timespec="microseconds"),
                    "podUID": operation["spec"]["podUID"],
                    "nodeName": self.node,
                    "sandboxID": sandbox,
                    "message": str(error)[-2000:],
                }
                print(f"Sandbox observation failed: {error}", file=sys.stderr, flush=True)
            self.kube.observation(operation, runtime)

    def runsc(self, action: str, sandbox: str, directory: Path | None = None) -> None:
        base = [
            RUNSC,
            "--root=" + RUNSC_ROOT,
            "--platform=systrap",
            "--network=sandbox",
        ]
        if action == "snapshot":
            if directory is None:
                raise ControllerError("Snapshot directory is required.")
            host_directory = str(directory).removeprefix("/host")
            host_command(
                [
                    *base,
                    "checkpoint",
                    "--image-path=" + host_directory,
                    "--leave-running",
                    sandbox,
                ],
                600,
            )
            return
        if action not in ("pause", "resume"):
            raise ControllerError("Unsupported runsc action.")
        host_command([*base, action, sandbox], 120)

    def prefix(self, operation: dict[str, Any], cluster_uid: str) -> str:
        metadata = operation["metadata"]
        safe_cluster = re.sub(r"[^A-Za-z0-9._-]", "_", cluster_uid)
        safe_namespace = re.sub(r"[^A-Za-z0-9._-]", "_", metadata["namespace"])
        safe_pod = re.sub(r"[^A-Za-z0-9._-]", "_", operation["spec"]["podUID"])
        safe_operation = re.sub(r"[^A-Za-z0-9._-]", "_", metadata["uid"])
        return "/".join((safe_cluster, safe_namespace, safe_pod, safe_operation))

    def snapshot(
        self,
        operation: dict[str, Any],
        pod: dict[str, Any],
        sandbox: str,
        container_id: str,
        cluster_uid: str,
    ) -> dict[str, Any]:
        uid = operation["metadata"]["uid"]
        operation_fence = hashlib.sha256(("snapshot/" + uid).encode()).hexdigest()
        with self.runtime_guard(operation_fence):
            try:
                return self._snapshot(operation, pod, sandbox, container_id, cluster_uid)
            except Exception as error:
                directory = STATE_DIRECTORY / "snapshots" / uid
                if directory.exists():
                    try:
                        shutil.rmtree(directory)
                    except OSError as cleanup_error:
                        raise ControllerError(
                            f"{error}; local snapshot cleanup failed: {cleanup_error}"
                        ) from error
                raise

    def _snapshot(
        self,
        operation: dict[str, Any],
        pod: dict[str, Any],
        sandbox: str,
        container_id: str,
        cluster_uid: str,
    ) -> dict[str, Any]:
        uid = operation["metadata"]["uid"]
        directory = STATE_DIRECTORY / "snapshots" / uid
        checkpoint_identity = {
            "operationUID": uid,
            "podUID": pod["metadata"]["uid"],
            "sandboxID": sandbox,
            "containerID": container_id,
        }
        prefix = self.prefix(operation, cluster_uid)
        manifest_name = prefix + "/manifest.json"
        existing_status, _, existing = self.blob.request("GET", manifest_name, expected={200, 404})
        if existing_status == 200:
            manifest = json.loads(existing)
            if manifest.get("operation", {}).get("uid") == uid:
                if directory.exists():
                    shutil.rmtree(directory)
                return manifest
            raise ControllerError("Snapshot prefix contains another operation.")
        complete = all((directory / name).is_file() for name in EXPECTED_FILES)
        identity_path = directory / "identity.json"
        completion_path = directory / "checkpoint-complete.json"
        if complete and (
            not identity_path.is_file()
            or json.loads(identity_path.read_text()) != checkpoint_identity
        ):
            raise ControllerError(
                "The retained checkpoint belongs to a different sandbox instance."
            )
        if complete and (
            not completion_path.is_file()
            or json.loads(completion_path.read_text()) != checkpoint_identity
        ):
            raise ControllerError("Retained checkpoint completion is unconfirmed; not publishing.")
        if not complete:
            if directory.exists():
                shutil.rmtree(directory)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
            identity_path.write_text(json.dumps(checkpoint_identity))
            with self.runtime_guard(sandbox):
                _, current_sandbox, current_container, _ = self.identity(operation)
                if current_sandbox != sandbox or current_container != container_id:
                    raise ControllerError("The sandbox changed while the snapshot was queued.")
                if self.state(sandbox) != "running":
                    raise ControllerError("Resume the paused sandbox before taking a snapshot.")
                control = self.snapshot_intent(operation, sandbox)
                checkpoint_error: Exception | None = None
                try:
                    self.runsc("snapshot", sandbox, directory)
                except (ControllerError, OSError, ValueError, subprocess.SubprocessError) as error:
                    checkpoint_error = error
                    if control is not None:
                        self.control_failure(control, operation, error)
                    raise
                finally:
                    # A timed-out RPC may still be executing inside Sentry. Keep its durable
                    # fence unresolved rather than letting a later pause race checkpoint restore.
                    if control is None or checkpoint_error is None:
                        _, current_sandbox, _, _ = self.identity(operation)
                        if current_sandbox != sandbox:
                            raise ControllerError(
                                "Sandbox changed during checkpoint; not resuming."
                            )
                        if self.state(sandbox) == "paused":
                            self.runsc("resume", sandbox)
                        if control is not None:
                            status = copy.deepcopy(control["status"])
                            status["pendingAction"] = None
                            status["runtime"] = self.runtime_observation(operation, sandbox)
                            if status["runtime"]["state"] != "running":
                                raise ControllerError("Checkpoint runtime recovery is unknown.")
                            self.save_control(control, status)
                with completion_path.open("w") as handle:
                    json.dump(checkpoint_identity, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
        else:
            directory.chmod(0o700)
        files = []
        total = 0
        for name in EXPECTED_FILES:
            path = directory / name
            if not path.is_file():
                raise ControllerError(f"runsc did not create {name}.")
            size = path.stat().st_size
            total += size
            if size <= 0 or total > MAX_SNAPSHOT_BYTES:
                raise ControllerError("Snapshot files exceed configured bounds.")
            with path.open("rb") as handle:
                sha256 = hashlib.file_digest(handle, "sha256").hexdigest()
            files.append(
                {
                    "name": name,
                    "bytes": size,
                    "sha256": sha256,
                }
            )
        for file in files:
            self.blob.upload(prefix + "/" + file["name"], directory / file["name"])
        created_at = timestamp(utc_now())
        manifest = {
            "schemaVersion": 1,
            "operation": {
                "uid": uid,
                "name": operation["metadata"]["name"],
                "createdAt": created_at,
            },
            "pod": {
                "name": pod["metadata"]["name"],
                "namespace": pod["metadata"]["namespace"],
                "uid": pod["metadata"]["uid"],
                "node": self.node,
            },
            "runtime": {
                "runtimeClass": "gvisor",
                "release": self.release,
                "sandboxID": sandbox,
                "containerID": container_id,
                "checkpointMode": "leave-running",
            },
            "artifact": {
                "endpoint": self.blob.endpoint,
                "container": self.blob.container,
                "prefix": prefix,
                "files": files,
            },
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(manifest_bytes)
        try:
            self.blob.upload(manifest_name, temporary)
        finally:
            temporary.unlink(missing_ok=True)
        shutil.rmtree(directory)
        return manifest

    def process(self, operation: dict[str, Any], cluster_uid: str) -> None:
        status = operation.get("status") or {}
        if status.get("phase") in ("Succeeded", "Failed"):
            return
        if operation["metadata"]["uid"] in self.inflight:
            return
        action = operation["spec"]["action"]
        if operation["spec"].get("coordination") and (
            not getattr(self, "coordination_enabled", False) or action == "snapshot"
        ):
            raise ControllerError(
                "This operation does not support the requested coordination protocol."
            )
        if action == "snapshot" and len(self.inflight) >= 4:
            return
        pod, sandbox, container_id, containers = self.identity(operation)
        now = utc_now()
        self.kube.status(
            operation,
            {
                "phase": "Running",
                "observedGeneration": operation["metadata"]["generation"],
                "nodeName": self.node,
                "sandboxID": sandbox,
                "startedAt": status.get("startedAt") or timestamp(now),
            },
        )
        operation.setdefault("status", {}).update({"nodeName": self.node, "sandboxID": sandbox})
        if action == "snapshot":
            started = status.get("startedAt") or timestamp(now)
            future = self.snapshot_workers.submit(
                self.snapshot, operation, pod, sandbox, container_id, cluster_uid
            )
            self.inflight[operation["metadata"]["uid"]] = (
                future,
                operation,
                started,
                sandbox,
                containers,
            )
            return
        with self.runtime_guard(sandbox):
            _, current, _, _ = self.identity(operation)
            if current != sandbox:
                raise ControllerError("Sandbox changed while acquiring the native fence.")
            result: dict[str, Any] = {}
            if getattr(self, "coordination_enabled", False):
                result = self.owned_action(operation, sandbox)
                runtime = result["runtime"]
            else:
                target = "paused" if action == "pause" else "running"
                if self.state(sandbox) != target:
                    self.runsc(action, sandbox)
                runtime = self.runtime_observation(operation, sandbox)
                if runtime["state"] != target:
                    raise ControllerError(
                        f"The sandbox did not enter the requested {target} state."
                    )
        self.kube.status(
            operation,
            {
                "phase": "Succeeded",
                "observedGeneration": operation["metadata"]["generation"],
                "nodeName": self.node,
                "sandboxID": sandbox,
                "startedAt": status.get("startedAt") or timestamp(now),
                "completedAt": timestamp(utc_now()),
                "result": {"state": runtime["state"]},
                "runtime": runtime,
                **result,
            },
        )

    def reconcile_snapshots(self) -> None:
        for uid, (future, operation, started_at, sandbox, containers) in list(
            self.inflight.items()
        ):
            if not future.done():
                continue
            try:
                snapshot = future.result()
                status = {
                    "phase": "Succeeded",
                    "observedGeneration": operation["metadata"]["generation"],
                    "nodeName": self.node,
                    "sandboxID": sandbox,
                    "startedAt": started_at,
                    "completedAt": timestamp(utc_now()),
                    "result": {"snapshot": snapshot, "containerIDs": containers},
                }
            except ControllerBusy:
                del self.inflight[uid]
                continue
            except (
                ControllerError,
                KeyError,
                OSError,
                ValueError,
                subprocess.SubprocessError,
                urllib.error.URLError,
                http.client.HTTPException,
            ) as error:
                status = {
                    "phase": "Failed",
                    "observedGeneration": operation["metadata"]["generation"],
                    "nodeName": self.node,
                    "sandboxID": sandbox,
                    "startedAt": started_at,
                    "completedAt": timestamp(utc_now()),
                    "message": str(error)[-2000:],
                }
            try:
                self.kube.status(operation, status)
            except OperationGone as error:
                print(
                    f"Snapshot finished without a status target: {error}",
                    file=sys.stderr,
                    flush=True,
                )
            except ControllerError as error:
                print(f"Snapshot status update failed: {error}", file=sys.stderr, flush=True)
                continue
            del self.inflight[uid]

    def operation_failure(self, operation: dict[str, Any], error: Exception) -> None:
        try:
            self.kube.status(
                operation,
                {
                    "phase": "Failed",
                    "nodeName": self.node,
                    "completedAt": timestamp(utc_now()),
                    "message": str(error)[-2000:],
                    "effect": (operation.get("status") or {}).get("effect", "failed"),
                    **{
                        key: operation["status"][key]
                        for key in (
                            "controlUID",
                            "bindingGeneration",
                            "ledgerRevision",
                            "holdID",
                        )
                        if key in (operation.get("status") or {})
                    },
                    "runtime": (operation.get("status") or {}).get("runtime")
                    or {
                        "state": "unknown",
                        "observedAt": timestamp(utc_now()),
                        "podUID": operation["spec"]["podUID"],
                        "nodeName": self.node,
                        "sandboxID": (operation.get("status") or {}).get("sandboxID", ""),
                        "message": str(error)[-2000:],
                    },
                },
            )
        except ControllerError as status_error:
            print(
                f"Operation failed: {error}; status update failed: {status_error}",
                file=sys.stderr,
                flush=True,
            )

    def run_control(self, operation: dict[str, Any], cluster_uid: str) -> None:
        try:
            self.process(operation, cluster_uid)
        except ControllerBusy:
            return
        except (
            ControllerError,
            KeyError,
            ValueError,
            OSError,
            subprocess.SubprocessError,
            urllib.error.URLError,
        ) as error:
            self.operation_failure(operation, error)

    def queue_control(self, operation: dict[str, Any], cluster_uid: str) -> bool:
        if operation["spec"]["action"] not in ("pause", "resume"):
            raise ControllerError("Only pause/resume use control workers.")
        uid = operation["metadata"]["uid"]
        if uid in self.control_inflight or len(self.control_inflight) >= MAX_CONTROL_WORKERS:
            return False
        self.control_inflight[uid] = self.control_workers.submit(
            self.run_control, copy.deepcopy(operation), cluster_uid
        )
        return True

    def reconcile_controls(self) -> None:
        for uid, future in list(self.control_inflight.items()):
            if future.done():
                # Unexpected worker failures must escape, not become silent retries.
                future.result()
                del self.control_inflight[uid]

    def close(self) -> None:
        self.control_workers.shutdown(wait=True, cancel_futures=True)
        self.snapshot_workers.shutdown(wait=True, cancel_futures=True)

    def loop(self) -> None:
        cluster_uid = self.kube.request("GET", "/api/v1/namespaces/kube-system")["metadata"]["uid"]
        while True:
            self.reconcile_controls()
            self.reconcile_snapshots()
            try:
                operations = self.kube.operations()
            except (ControllerError, OSError, ValueError) as error:
                print(f"Operation inventory failed: {error}", file=sys.stderr, flush=True)
                time.sleep(2)
                continue
            READY_FILE.touch()
            for operation in operations:
                try:
                    if (operation.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
                        continue
                    if operation["metadata"]["uid"] in self.control_inflight:
                        continue
                    namespace = operation["metadata"]["namespace"]
                    pod = self.kube.pod(namespace, operation["spec"]["podName"])
                    if pod.get("spec", {}).get("nodeName") != self.node:
                        continue
                    if operation["spec"]["action"] in ("pause", "resume"):
                        self.queue_control(operation, cluster_uid)
                    else:
                        self.process(operation, cluster_uid)
                except ControllerBusy:
                    continue
                except (
                    ControllerError,
                    KeyError,
                    OSError,
                    ValueError,
                    subprocess.SubprocessError,
                    urllib.error.URLError,
                ) as error:
                    self.operation_failure(operation, error)
            if time.monotonic() - self.last_observation >= 5:
                self.last_observation = time.monotonic()
                try:
                    if getattr(self, "coordination_enabled", False):
                        self.observe_controls()
                        self.prune_unheld_controls()
                    self.observe(operations)
                except (ControllerError, KeyError, ValueError, OSError) as error:
                    print(
                        f"Sandbox inventory observation failed: {error}",
                        file=sys.stderr,
                        flush=True,
                    )
            time.sleep(2)


def main() -> None:
    if sys.argv[1:] == ["check"]:
        if not READY_FILE.exists() or time.time() - READY_FILE.stat().st_mtime > 90:
            raise SystemExit(1)
        return
    controller = Controller(Kubernetes())
    try:
        controller.loop()
    finally:
        controller.close()


if __name__ == "__main__":
    main()
