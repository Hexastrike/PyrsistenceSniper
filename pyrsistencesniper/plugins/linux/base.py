"""Base class of the Linux persistence checks."""

from __future__ import annotations

from typing import ClassVar

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.engine import FileHit, FileTarget, read_targets
from pyrsistencesniper.plugins.base import PersistencePlugin


class LinuxPlugin(PersistencePlugin):
    """Base class for checks that read a Linux image."""

    platform = LinuxContext.platform
    context: LinuxContext
    definition: ClassVar[CheckDefinition[FileTarget]]

    def __init__(self, context: LinuxContext) -> None:
        super().__init__(context)
        self.filesystem = context.filesystem

    def run(self) -> list[Finding]:
        """Report every file the declared targets select; override for more."""
        return [
            self._hit_finding(hit)
            for hit in read_targets(self.definition.targets, self.context)
        ]

    def _hit_finding(self, hit: FileHit) -> Finding:
        """Return the finding for a selected file, valued by the path it resolves to."""
        return self.make_finding(
            path=hit.path,
            value=hit.resolved,
            access=hit.access,
            resolve_target=hit.resolved,
            time_evidence=(FileWriteTime(path=hit.path),),
        )

    def _read_text(self, image_path: str, limit: int) -> str:
        """Return a file's text or empty, recording a failed read under this check."""
        return self.context.read_text(image_path, limit, self.definition.id)

    def _read_bytes(self, image_path: str, limit: int) -> bytes:
        """Return a file's bytes or empty, recording a failed read under this check."""
        return self.context.read_bytes(image_path, limit, self.definition.id)
