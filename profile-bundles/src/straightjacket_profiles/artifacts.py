"""Atomic, append-only JSON artifacts shared by deployment and the companion."""

import fcntl
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class ArtifactError(ValueError):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code


class ArtifactFiles:
    def __init__(self, root: Path) -> None:
        self.root = root

    def directory(self, identifier: str) -> Path:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", identifier):
            raise ArtifactError(422, "Invalid bundle identifier.")
        directory = self.root / identifier
        if directory.is_symlink():
            raise ValueError("Bundle directories must not be symbolic links.")
        return directory

    @contextmanager
    def lock(self) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        with (self.root / ".lock").open("a") as source:
            fcntl.flock(source, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(source, fcntl.LOCK_UN)

    @staticmethod
    def read(path: Path) -> tuple[dict[str, Any], str]:
        if path.is_symlink():
            raise ValueError("Bundle files must not be symbolic links.")
        raw = path.read_bytes()
        if len(raw) > 2_097_152:
            raise ValueError("Bundle exceeds the 2 MiB limit.")
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("Bundle must contain a JSON object.")
        return value, hashlib.sha256(raw).hexdigest()

    def get(
        self, identifier: str, version: int | None = None, *, include_deleted: bool = False
    ) -> dict[str, Any]:
        directory = self.directory(identifier)
        head = directory / "latest.json"
        if (directory / "deleted.json").exists() and not include_deleted or not head.exists():
            raise ArtifactError(404, "Versioned bundle not found.")
        pointer, _ = self.read(head)
        current = pointer.get("version")
        if (
            type(current) is not int
            or current < 1
            or not isinstance(pointer.get("digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", pointer["digest"])
        ):
            raise ValueError("Bundle latest pointer has an invalid version.")
        selected = current if version is None else version
        if type(selected) is not int or not 1 <= selected <= current:
            raise ArtifactError(404, "Bundle version not found.")
        digests = pointer.get("digests", {str(current): pointer["digest"]})
        if (
            not isinstance(digests, dict)
            or digests.get(str(current)) != pointer["digest"]
            or any(
                not re.fullmatch(r"[1-9][0-9]*", key)
                or int(key) > current
                or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                for key, digest in digests.items()
            )
        ):
            raise ValueError("Bundle history has invalid version checksums.")
        if str(selected) not in digests:
            raise ArtifactError(404, "Bundle version was not published.")
        source = directory / f"v{selected}.json"
        if not source.exists():
            raise ArtifactError(404, "Bundle version not found.")
        value, digest = self.read(source)
        if (
            value.get("id") != identifier
            or value.get("version") != selected
            or digest != digests[str(selected)]
        ):
            raise ValueError("Bundle identity/digest mismatch. Do not edit published versions.")
        return {**value, "digest": digest}

    def list(self) -> list[dict[str, Any]]:
        return [
            self.get(path.parent.name)
            for path in sorted(self.root.glob("*/latest.json"))
            if not (path.parent / "deleted.json").exists()
        ]

    @staticmethod
    def atomic(path: Path, data: bytes) -> None:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".publish-", delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
                file.close()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)

    def publish(
        self,
        identifier: str,
        data: dict[str, Any],
        expected: int,
        *,
        initial_version: int = 1,
        source: tuple[str, int] | None = None,
        release: str | None = None,
        latest_release: str | None = None,
    ) -> dict[str, Any]:
        with self.lock():
            directory = self.directory(identifier)
            if (directory / "deleted.json").exists():
                raise ArtifactError(409, "This bundle was deleted. Create a new copy.")
            current = self.get(identifier) if (directory / "latest.json").exists() else None
            if (current["version"] if current else 0) != expected:
                raise ArtifactError(409, "The bundle changed. Reload before publishing.")
            if source and self.get(source[0])["version"] != source[1]:
                raise ArtifactError(409, "The source profile changed. Reload before saving.")
            if any(
                item["id"] != identifier and item["name"] == data["name"] for item in self.list()
            ):
                raise ArtifactError(409, "A bundle with that name already exists.")
            pointer = self.read(directory / "latest.json")[0] if current else {}
            if release is not None and (
                not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", release)
                or release in pointer.get("releases", {})
            ):
                raise ArtifactError(409, "This release is invalid or already published.")
            if latest_release is not None and latest_release not in {
                *pointer.get("releases", {}),
                release,
            }:
                raise ValueError("The latest release must reference a published version.")
            directory.mkdir(parents=True, exist_ok=True)
            version = (
                max(
                    [int(path.stem[1:]) for path in directory.glob("v[0-9]*.json")]
                    + [initial_version - 1]
                )
                + 1
            )
            value = {
                **data,
                "id": identifier,
                "version": version,
                "updated_at": datetime.now(UTC).isoformat(),
            }
            raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
            if len(raw) > 2_097_152:
                raise ValueError("Bundle exceeds the 2 MiB limit.")
            path = directory / f"v{version}.json"
            with path.open("xb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            digest = hashlib.sha256(raw).hexdigest()
            digests = pointer.get(
                "digests", {str(current["version"]): current["digest"]} if current else {}
            )
            digests[str(version)] = digest
            head = {"version": version, "digest": digest, "digests": digests}
            if release is not None:
                head.update(
                    latest=latest_release or release,
                    releases={**pointer.get("releases", {}), release: version},
                )
            self.atomic(
                directory / "latest.json",
                (json.dumps(head, indent=2) + "\n").encode(),
            )
            return {**value, "digest": digest}

    def delete(self, identifier: str, expected: int) -> None:
        with self.lock():
            current = self.get(identifier)
            if current["version"] != expected:
                raise ArtifactError(409, "The profile changed. Reload before deleting.")
            self.atomic(
                self.directory(identifier) / "deleted.json",
                (json.dumps({"version": expected, "name": current["name"]}) + "\n").encode(),
            )
