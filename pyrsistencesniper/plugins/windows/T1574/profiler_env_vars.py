"""Checks for the CLR profiler variables of the machine, each service and each user."""

from __future__ import annotations

from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.registry import registry_value_strings

_COR_VARIABLES = ("COR_PROFILER", "COR_PROFILER_PATH", "COR_ENABLE_PROFILING")
_CORECLR_VARIABLES = (
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "CORECLR_ENABLE_PROFILING",
)
_SERVICE_ENVIRONMENT_VALUE = "Environment"


def _environment_assignments(raw_value: object) -> dict[str, str]:
    """Map each variable a service Environment block sets, name folded, to its value."""
    assignments: dict[str, str] = {}
    for entry in registry_value_strings(raw_value):
        name, separator, value = entry.partition("=")
        if separator and name.strip() and value.strip():
            assignments.setdefault(name.strip().casefold(), value.strip())
    return assignments


# The machine and the per-user Environment keys are plain values and are read
# as declared targets. A service's variables are the NAME=VALUE strings of one
# multi-string value, which no target can select by name, so they are read here.
class _ProfilerVariables(WindowsPlugin):
    """Base for one runtime's profiler variables: adds those set for one service."""

    variables: ClassVar[tuple[str, ...]]

    def run(self) -> list[Finding]:
        """Report the declared Environment keys, then every service's own block."""
        return [*super().run(), *self._service_findings()]

    def _service_findings(self) -> list[Finding]:
        """Report the variables the service control manager sets for one service."""
        findings: list[Finding] = []
        for service_name, service in self.context.services():
            assignments = _environment_assignments(
                service.get(_SERVICE_ENVIRONMENT_VALUE)
            )
            block_path = (
                f"{self.context.service_path(service_name)}"
                f"\\{_SERVICE_ENVIRONMENT_VALUE}"
            )
            findings.extend(
                self.make_finding(
                    path=f"{block_path}\\{variable}",
                    value=assignments[variable.casefold()],
                    access=AccessLevel.SYSTEM,
                )
                for variable in self.variables
                if variable.casefold() in assignments
            )
        return findings


@register_plugin
class CorProfiler(_ProfilerVariables):
    """Reports the COR_ profiler variables of the machine, services and users."""

    variables = _COR_VARIABLES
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
                values=_COR_VARIABLES,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=r"Environment",
                values=_COR_VARIABLES,
                scope=HiveScope.HKU,
            ),
        ),
    )


@register_plugin
class CoreClrProfiler(_ProfilerVariables):
    """Reports the CORECLR_ profiler variables of the machine, services and users."""

    variables = _CORECLR_VARIABLES
    definition = CheckDefinition(
        id="coreclr_profiler",
        technique=".NET Core CLR Profiler Hijack",
        mitre_id="T1574.012",
        description=(
            "CORECLR_PROFILER environment variables name a profiler DLL the .NET "
            "Core/5+ runtime loads into every managed process that inherits them, set "
            "machine-wide, per user or per service."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=_CORECLR_VARIABLES,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=r"Environment",
                values=_CORECLR_VARIABLES,
                scope=HiveScope.HKU,
            ),
        ),
    )
