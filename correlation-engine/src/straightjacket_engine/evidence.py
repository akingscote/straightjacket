"""Content-addressed durable evidence; callers cannot select filesystem paths."""

import hashlib
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path


class Evidence:
    def __init__(
        self,
        directory: Path,
        byte_limit: int,
        *,
        read_only: bool = False,
        reserve: Callable[[str, int], None] | None = None,
        locate: Callable[[str], tuple[str, int, int] | None] | None = None,
        link: Callable[[list[tuple[str, str, int, int]]], None] | None = None,
    ) -> None:
        if directory.is_symlink():
            raise ValueError("Evidence directory must not be a symlink.")
        if not read_only:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
        elif not directory.is_dir():
            raise OSError("Read-only evidence volume is unavailable.")
        self.directory, self.byte_limit = directory.resolve(), byte_limit
        self.read_only = read_only
        self.reserve = reserve
        self.locate, self.link = locate, link

    def inventory(self) -> list[tuple[str, int]]:
        result = []
        with os.scandir(self.directory) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode):
                    raise OSError("Evidence inventory contains an unsupported file type.")
                reference = (
                    entry.name
                    if re.fullmatch(r"[a-f0-9]{64}", entry.name)
                    else ("legacy:" + entry.name)
                )
                result.append((reference, info.st_size))
        return result

    def path(self, reference: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{64}", reference):
            raise ValueError("Invalid evidence reference.")
        return self.directory / reference

    def read(self, reference: str) -> bytes:
        path = self.path(reference)
        offset, length = 0, None
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            location = self.locate(reference) if self.locate is not None else None
            if location is None:
                raise
            blob, offset, length = location
            if not 0 <= offset <= 4_194_304 or not 0 <= length <= 4_194_304:
                raise ValueError("Invalid evidence pack location.") from None
            descriptor = os.open(self.path(blob), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as file:
            if length is not None:
                if os.fstat(file.fileno()).st_size < offset + length:
                    raise ValueError("Evidence pack is incomplete.")
                file.seek(offset)
            content = file.read(length if length is not None else 4_194_305)
        if len(content) > 4_194_304 or hashlib.sha256(content).hexdigest() != reference:
            raise ValueError("Evidence integrity or size check failed.")
        return content

    def put(self, content: bytes) -> str:
        return self.put_many([content])[0]

    def put_many(self, contents: list[bytes]) -> list[str]:
        if self.read_only:
            raise PermissionError("This service cannot write evidence.")
        if not contents:
            return []
        if len(contents) > 64 or sum(map(len, contents)) > 4_194_304:
            raise ValueError("Evidence pack exceeds the bounded ingress batch.")
        if self.link is None:
            raise RuntimeError("Evidence writes require durable location metadata.")
        references = [hashlib.sha256(content).hexdigest() for content in contents]
        blob = self._publish(b"".join(contents))
        locations = []
        offset = 0
        for reference, content in zip(references, contents, strict=True):
            locations.append((reference, blob, offset, len(content)))
            offset += len(content)
        self.link(locations)
        return references

    def _publish(self, content: bytes) -> str:
        if self.read_only:
            raise PermissionError("This service cannot write evidence.")
        if len(content) > 4_194_304:
            raise ValueError("Evidence object exceeds 4 MiB.")
        reference = hashlib.sha256(content).hexdigest()
        destination = self.path(reference)
        if self.reserve is None:
            raise RuntimeError("Evidence writes require durable quota reservation.")
        self.reserve(reference, len(content))
        if destination.exists():
            if self.read(reference) != content:
                raise ValueError("Evidence integrity conflict.")
            return reference
        temporary = self.directory / (".pending-" + reference)
        descriptor = os.open(
            temporary, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        try:
            with os.fdopen(descriptor, "wb") as file:
                file.write(content)
                file.flush()
                os.fsync(file.fileno())
            # Ingress serializes writers in PostgreSQL. AzureFiles supports rename, not hardlinks.
            os.replace(temporary, destination)
            directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)
        return reference
