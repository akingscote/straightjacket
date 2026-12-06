"""Audience-bound Kubernetes authentication, independent of companion localhost trust."""

import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx


@dataclass(frozen=True)
class Principal:
    actor: str
    permissions: frozenset[str]


class Authenticator(Protocol):
    def authenticate(self, bearer: str) -> Principal: ...


class Kubernetes:
    def __init__(
        self,
        *,
        server: str | None = None,
        ca_file: Path | None = None,
        token_file: Path | None = None,
    ) -> None:
        if server is None and ca_file is None and token_file is None:
            directory = Path("/var/run/secrets/kubernetes.io/serviceaccount")
            host = os.environ["KUBERNETES_SERVICE_HOST"]
            host = f"[{host}]" if ":" in host else host
            server = f"https://{host}:{os.environ.get('KUBERNETES_SERVICE_PORT_HTTPS', '443')}"
            ca_file, token_file = directory / "ca.crt", directory / "token"
        if server is None or ca_file is None or token_file is None:
            raise ValueError("Explicit Kubernetes transport requires server, CA and token file.")
        parsed = urlsplit(server)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Kubernetes transport requires an explicit verified HTTPS API origin.")
        self.base, self.token_file = server.rstrip("/"), token_file
        self.context = ssl.create_default_context(cafile=str(ca_file))

    def request(
        self, method: str, path: str, value: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        token = self.token_file.read_text().strip()
        if not token or len(token) > 16_384:
            raise PermissionError("Kubernetes credential is missing or invalid.")
        with httpx.Client(verify=self.context, timeout=15, follow_redirects=False) as client:
            response = client.request(
                method,
                self.base + path,
                json=value,
                headers={"Authorization": "Bearer " + token},
            )
        response.raise_for_status()
        if len(response.content) > 4_194_304:
            raise ValueError("Kubernetes response exceeds its bounded size.")
        return response.json()


class TokenReview:
    def __init__(self, kube: Kubernetes, audience: str, namespace: str) -> None:
        self.kube, self.audience = kube, audience
        prefix = f"system:serviceaccount:{namespace}:"
        self.roles = {
            prefix + "engine-bridge": frozenset({"ingest"}),
            prefix + "engine-replay": frozenset({"ingest"}),
            prefix + "engine-reader": frozenset({"read"}),
            prefix + "engine-operator": frozenset({"read", "decide", "evidence"}),
        }

    def verify_engine(self, expected_uid: str) -> None:
        current = self.kube.request("GET", "/api/v1/namespaces/kube-system")["metadata"]["uid"]
        if not expected_uid or current != expected_uid:
            raise PermissionError(
                "Ingestion authentication is bound to a different engine cluster."
            )

    def authenticate(self, bearer: str) -> Principal:
        if not 1 <= len(bearer) <= 16_384:
            raise PermissionError("Invalid bearer credential.")
        result = self.kube.request(
            "POST",
            "/apis/authentication.k8s.io/v1/tokenreviews",
            {
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": {"token": bearer, "audiences": [self.audience]},
            },
        )["status"]
        actor = result.get("user", {}).get("username")
        if (
            result.get("authenticated") is not True
            or self.audience not in result.get("audiences", [])
            or actor not in self.roles
        ):
            raise PermissionError("Credential is invalid or has no engine role.")
        return Principal(actor, self.roles[actor])
