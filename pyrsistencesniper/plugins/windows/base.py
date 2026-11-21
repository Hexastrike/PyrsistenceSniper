"""Base class of the Windows persistence checks."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import ClassVar

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins.base import PersistencePlugin
from pyrsistencesniper.windows.context import WindowsContext
from pyrsistencesniper.windows.engine import RegistryTarget, read_targets

_SHELL_METADATA_FILE = "desktop.ini"


class WindowsPlugin(PersistencePlugin):
    """Base class for checks that read a Windows image."""

    platform = WindowsContext.platform
    context: WindowsContext
    definition: ClassVar[CheckDefinition[RegistryTarget]]

    def __init__(self, context: WindowsContext) -> None:
        super().__init__(context)
        self.registry = context.registry
        self.filesystem = context.filesystem

    def run(self) -> list[Finding]:
        """Report every value the declared targets select; override for more."""
        return [
            self.make_finding(path=hit.path, value=hit.value, access=hit.access)
            for hit in read_targets(self.definition.targets, self.context)
        ]

    # A folder whose every file runs is attacker-sized, so it is read to a
    # limit, and the files left out are recorded as coverage the scan lost.
    def _folder_files(self, folder: Path | None, limit: int) -> list[Path]:
        """List the files of an image folder by name, examining at most limit."""
        if folder is None:
            return []
        files = [
            entry
            for entry in self.filesystem.files(folder)
            if entry.name.lower() != _SHELL_METADATA_FILE
        ]
        if len(files) > limit:
            record_artifact_failure(
                self.definition.id,
                self.filesystem.image_relative(folder),
                f"folder holds {len(files)} files, only the first {limit} were "
                "examined; a folder this large is itself an anomaly",
            )
        return files[:limit]

    # One file can be reached by more than one route, through a redirected
    # folder or a second spelling of its path, and is still one finding.
    def _file_findings(
        self, artifacts: Iterable[str], access: AccessLevel
    ) -> list[Finding]:
        """Report each file as its own finding, once however often it is named."""
        distinct: dict[str, str] = {}
        for artifact in artifacts:
            distinct.setdefault(artifact.casefold(), artifact)
        return [
            self.make_finding(
                path=artifact, value=artifact, access=access, resolve_target=artifact
            )
            for artifact in distinct.values()
        ]
