"""Detection for systemd system services."""

from __future__ import annotations

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.systemd import (
    EXEC_KEYS,
    SYSTEM_UNIT_DIRECTORIES,
    UnitSearch,
    command_of,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_SERVICE_SECTION = "Service"

_ENABLED = " This unit is pulled in at boot through {directory}."
_NOT_ENABLED = " No .wants link pulls this unit in; something else must start it."


@register_plugin
class SystemdSystemService(LinuxPlugin):
    """Detects the commands systemd system services run."""

    definition = CheckDefinition(
        id="systemd_system_service",
        technique="Systemd System Service",
        mitre_id="T1543.002",
        description=(
            "Each Exec setting of a system service unit, or of a drop-in file "
            "that extends one, is a command systemd runs for that service."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every Exec command of every service unit in force."""
        search = UnitSearch(self.filesystem, SYSTEM_UNIT_DIRECTORIES, self._read_text)
        links = search.dependency_links()
        findings: list[Finding] = []
        for unit in filter(None, search.unit_files(".service").values()):
            in_service = [
                directive
                for directive in search.directives(unit)
                if directive.section == _SERVICE_SECTION
            ]
            users = [d.value for d in in_service if d.key == "User" and d.value]
            access = self.context.access_of(users[-1]) if users else AccessLevel.ROOT
            description = self.definition.description + self._state(unit, links)
            findings.extend(
                self.make_finding(
                    path=f"{directive.path} [{directive.key}]",
                    value=command_of(directive.value),
                    access=access,
                    description=description,
                    time_evidence=(FileWriteTime(path=directive.path),),
                )
                for directive in in_service
                if directive.key in EXEC_KEYS and directive.value
            )
        return findings

    @staticmethod
    def _state(unit: str, links: dict[str, str] | None) -> str:
        """Say whether a unit is enabled, or nothing when links were not kept."""
        if links is None:
            return ""
        directory = links.get(unit.rpartition("/")[2])
        if directory is None:
            return _NOT_ENABLED
        return _ENABLED.format(directory=directory)
