"""Companion HTTP errors for the shared immutable-artifact protocol."""

from pathlib import Path
from typing import Any

from fastapi import HTTPException
from straightjacket_profiles.artifacts import ArtifactError, ArtifactFiles


class RevisionFiles(ArtifactFiles):
    def directory(self, identifier: str) -> Path:
        try:
            return super().directory(identifier)
        except ArtifactError as error:
            raise HTTPException(error.status_code, str(error)) from error

    def get(
        self, identifier: str, version: int | None = None, *, include_deleted: bool = False
    ) -> dict[str, Any]:
        try:
            return super().get(identifier, version, include_deleted=include_deleted)
        except ArtifactError as error:
            raise HTTPException(error.status_code, str(error)) from error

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
        try:
            return super().publish(
                identifier,
                data,
                expected,
                initial_version=initial_version,
                source=source,
                release=release,
                latest_release=latest_release,
            )
        except ArtifactError as error:
            raise HTTPException(error.status_code, str(error)) from error

    def delete(self, identifier: str, expected: int) -> None:
        try:
            super().delete(identifier, expected)
        except ArtifactError as error:
            raise HTTPException(error.status_code, str(error)) from error
