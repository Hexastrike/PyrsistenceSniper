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
from pyrsistencesniper.windows.paths import ascii_lower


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
        """Report each string the declared targets select; override for more."""
        return [
            self.make_finding(path=hit.path, value=hit.value, access=hit.access)
            for hit in read_targets(self.definition.targets, self.context)
        ]

    def _folder_files(self, folder: Path | None, limit: int) -> list[Path]:
        """List a folder's files by name up to limit, recording a cut as a failure."""
        if folder is None:
            return []
        files = [
            entry
            for entry in self.filesystem.files(folder)
            if ascii_lower(entry.name) != "desktop.ini"
        ]
        if len(files) > limit:
            record_artifact_failure(
                self.definition.id,
                self.filesystem.image_relative(folder),
                f"folder holds {len(files)} files, only the first {limit} were "
                "examined; a folder this large is itself an anomaly",
            )
        return files[:limit]

    def _file_findings(
        self, artifacts: Iterable[str], access: AccessLevel
    ) -> list[Finding]:
        """Report each file once, counting paths that differ in ASCII case as one."""
        distinct: dict[str, str] = {}
        for artifact in artifacts:
            distinct.setdefault(ascii_lower(artifact), artifact)
        return [
            self.make_finding(
                path=artifact, value=artifact, access=access, resolve_target=artifact
            )
            for artifact in distinct.values()
        ]
