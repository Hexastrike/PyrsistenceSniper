"""Checks for the CLR profiler variables of the machine, each service and each user."""

from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import WindowsContext
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets
from pyrsistencesniper.windows.paths import ascii_upper
from pyrsistencesniper.windows.registry import registry_value_strings

COR_PROFILER_VARIABLES: tuple[str, ...] = (
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "COR_PROFILER_PATH_32",
    "COR_PROFILER_PATH_64",
    "COR_ENABLE_PROFILING",
)
_CORECLR_NOTIFICATION_PROFILER_LISTS: tuple[str, ...] = (
    "CORECLR_NOTIFICATION_PROFILERS",
    "CORECLR_NOTIFICATION_PROFILERS_32",
    "CORECLR_NOTIFICATION_PROFILERS_64",
    "CORECLR_NOTIFICATION_PROFILERS_ARM32",
    "CORECLR_NOTIFICATION_PROFILERS_ARM64",
)
_CORECLR_VARIABLES: tuple[str, ...] = (
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "CORECLR_PROFILER_PATH_32",
    "CORECLR_PROFILER_PATH_64",
    "CORECLR_PROFILER_PATH_ARM32",
    "CORECLR_PROFILER_PATH_ARM64",
    "CORECLR_ENABLE_PROFILING",
    *_CORECLR_NOTIFICATION_PROFILER_LISTS,
    "CORECLR_ENABLE_NOTIFICATION_PROFILERS",
)


def _environment_assignments(raw_value: object) -> dict[str, str]:
    """Map the variables a service Environment block sets, by ASCII upper-case name."""
    assignments: dict[str, str] = {}
    for entry in registry_value_strings(raw_value):
        name, separator, value = entry.partition("=")
        value = value.strip()
        if separator and name and value:
            assignments.setdefault(ascii_upper(name), value)
    return assignments


def service_environments(
    context: WindowsContext,
) -> Iterator[tuple[str, dict[str, str]]]:
    """Yield the reported path and the variables of each service's Environment value."""
    for service_name, service in context.services():
        yield (
            rf"{context.service_path(service_name)}\Environment",
            _environment_assignments(service.get("Environment")),
        )


class _ProfilerVariables(WindowsPlugin):
    """Base of the profiler checks: the Environment keys, then each service's block."""

    variables: ClassVar[tuple[str, ...]]
    profiler_lists: ClassVar[tuple[str, ...]] = ()

    def run(self) -> list[Finding]:
        """Report the declared Environment keys, then every service's own block."""
        findings: list[Finding] = []
        for hit in read_targets(self.definition.targets, self.context):
            variable = hit.path.rpartition("\\")[2]
            findings.extend(
                self._variable_findings(hit.path, variable, hit.value, hit.access)
            )
        for block_path, assignments in service_environments(self.context):
            for variable in self.variables:
                if variable in assignments:
                    findings.extend(
                        self._variable_findings(
                            f"{block_path}\\{variable}",
                            variable,
                            assignments[variable],
                            AccessLevel.SYSTEM,
                        )
                    )
        return findings

    def _variable_findings(
        self, path: str, variable: str, text: str, access: AccessLevel
    ) -> list[Finding]:
        """Report a variable as one row, and a profiler list as one row per entry."""
        if variable not in self.profiler_lists:
            return [self.make_finding(path=path, value=text, access=access)]
        return [
            self.make_finding(
                path=path,
                value=entry.strip(),
                access=access,
                command="",
                resolve_target=entry.partition("=")[0].strip(),
            )
            for entry in text.split(";")
            if entry.strip()
        ]


@register_plugin
class CorProfiler(_ProfilerVariables):
    """Reports the COR_ profiler variables of the machine, services and users."""

    variables = COR_PROFILER_VARIABLES
    definition = CheckDefinition(
        id="cor_profiler",
        technique=".NET CLR Profiler Hijack",
        mitre_id="T1574.012",
        description=(
            "COR_PROFILER environment variables name a profiler DLL the .NET Framework "
            "CLR loads into every managed process that inherits them. They can be set "
            "machine-wide, per user, or per service, the documented way to attach a "
            "profiler to a single service such as W3SVC."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=COR_PROFILER_VARIABLES,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path="Environment",
                values=COR_PROFILER_VARIABLES,
                scope=HiveScope.HKU,
            ),
        ),
    )


@register_plugin
class CoreClrProfiler(_ProfilerVariables):
    """Reports the CORECLR_ profiler variables of the machine, services and users."""

    variables = _CORECLR_VARIABLES
    profiler_lists = _CORECLR_NOTIFICATION_PROFILER_LISTS
    definition = CheckDefinition(
        id="coreclr_profiler",
        technique=".NET Core CLR Profiler Hijack",
        mitre_id="T1574.012",
        description=(
            "CORECLR_PROFILER and CORECLR_NOTIFICATION_PROFILERS environment "
            "variables name profiler DLLs the .NET Core/5+ runtime loads into every "
            "managed process that inherits them, set machine-wide, per user or per "
            "service."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=_CORECLR_VARIABLES,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path="Environment",
                values=_CORECLR_VARIABLES,
                scope=HiveScope.HKU,
            ),
        ),
    )
