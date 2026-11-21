"""The seam between the OS-neutral pipeline and one operating system's support."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Protocol

from pyrsistencesniper.core.models import Finding, SourceRecord


class ScanContext(ABC):
    """What one scan reads from, whichever operating system the image holds."""

    # The platform name, which a check carries to run against this context
    platform: ClassVar[str]
    root: Path

    @property
    @abstractmethod
    def hostname(self) -> str:
        """Return the scanned host's name, empty when the image does not say."""

    @abstractmethod
    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return what became of every evidence source this scan expected."""

    @abstractmethod
    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""

    @abstractmethod
    def timestamp(self, finding: Finding) -> Finding:
        """Return the finding with its change columns filled from time evidence."""

    def path_key(self, path: str) -> str:
        """Return the form in which two spellings of one artifact path are equal."""
        return path


class ContextBuilder(Protocol):
    """Builds the scan context of one platform for a scan target."""

    def __call__(
        self, path: Path, hostname: str, metadata_file: Path | None
    ) -> ScanContext:
        """Return the context for a target, a hostname override and a metadata file."""
        ...


@dataclass(frozen=True, slots=True)
class Platform:
    """One operating system as the scanner sees it."""

    name: str
    default_profile: Path
    detects: Callable[[Path], bool]
    build_context: ContextBuilder
    # The command line option that names this system's file-metadata record,
    # the one artifact holding what collected copies of files cannot
    metadata_option: str
    # How a report explains this system's Last Change column
    change_basis: str
    # The artifacts whose absence leaves that column empty
    change_artifacts: str
    # Downloads this system's reference data and returns a line saying what it stored
    refresh_data: Callable[[], str] | None = None
