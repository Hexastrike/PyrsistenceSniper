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

# Plugins filter at two levels, and the split is load-bearing.
#   run(): reject values that are not valid findings at all - garbage data,
#     non-executable flags, wrong value types. This is data quality, and nothing
#     dropped here can be recovered with --min-severity.
#   Detection profile allow/block rules: suppress values that are valid
#     persistence entries but known-good defaults (explorer.exe for
#     winlogon_shell). This is policy, and --min-severity info shows it again.
# Suppress inside run() only when no evidence could make the value a finding.


class PersistencePlugin(ABC):
    """Base class for persistence detection plugins."""

    definition: ClassVar[CheckDefinition[Any]]
    # The platform whose images this check reads, set by each OS base class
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
        """Create a Finding populated with this plugin's definition metadata."""
        check = self.definition
        return Finding(
            path=path,
            value=value,
            technique=check.technique,
            mitre_id=check.mitre_id,
            description=description or check.description,
            access_gained=access,
            hostname=self.context.hostname,
            check_id=check.id,
            references=check.reference_links,
            command=command,
            resolve_target=resolve_target,
            time_evidence=time_evidence,
        )

    @abstractmethod
    def run(self) -> list[Finding]:
        """Return the findings this check produces for the scanned image."""
