"""Base class shared by the persistence checks of every operating system."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    Finding,
    TimeEvidence,
)
from pyrsistencesniper.core.platform import ScanContext


class PersistencePlugin(ABC):
    """Base class for checks, each reading the images of the platform it names."""

    definition: ClassVar[CheckDefinition[Any]]
    platform: ClassVar[str]

    def __init__(self, context: ScanContext) -> None:
        self.context = context

    def make_finding(
        self,
        path: str,
        value: str,
        access: AccessLevel,
        *,
        description: str = "",
        command: str | None = None,
        resolve_target: str = "",
        time_evidence: tuple[TimeEvidence, ...] = (),
    ) -> Finding:
        """Build a finding with the check's metadata and the host's name filled in."""
        definition = self.definition
        return Finding(
            path=path,
            value=value,
            technique=definition.technique,
            mitre_id=definition.mitre_id,
            description=description or definition.description,
            access_gained=access,
            hostname=self.context.hostname,
            check_id=definition.id,
            references=definition.reference_links,
            command=command,
            resolve_target=resolve_target,
            time_evidence=time_evidence,
        )

    @abstractmethod
    def run(self) -> list[Finding]:
        """Report every persistence entry; the profile ranks the known-good ones."""
