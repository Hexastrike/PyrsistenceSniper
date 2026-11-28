"""Check for the DOTNET_STARTUP_HOOKS variable of the machine, each service and user."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.plugins.windows.T1574.profiler_env_vars import (
    service_environments,
)
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets

_STARTUP_HOOKS_VARIABLE = "DOTNET_STARTUP_HOOKS"


@register_plugin
class DotNetStartupHooks(WindowsPlugin):
    """Reports each DOTNET_STARTUP_HOOKS assembly of the machine, services and users."""

    definition = CheckDefinition(
        id="dotnet_startup_hooks",
        technique="DOTNET_STARTUP_HOOKS",
        mitre_id="T1574.012",
        description=(
            "DOTNET_STARTUP_HOOKS lists assemblies loaded at application startup, "
            "before the Main entry point, by .NET Core 3.0 and later applications "
            "that inherit the variable."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=_STARTUP_HOOKS_VARIABLE,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path="Environment",
                values=_STARTUP_HOOKS_VARIABLE,
                scope=HiveScope.HKU,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report each semicolon-separated assembly of every hook list as a row."""
        hook_lists = [
            (hit.path, hit.value, hit.access)
            for hit in read_targets(self.definition.targets, self.context)
        ]
        hook_lists.extend(
            (
                rf"{block_path}\{_STARTUP_HOOKS_VARIABLE}",
                assignments[_STARTUP_HOOKS_VARIABLE],
                AccessLevel.SYSTEM,
            )
            for block_path, assignments in service_environments(self.context)
            if _STARTUP_HOOKS_VARIABLE in assignments
        )
        return [
            self.make_finding(path=path, value=assembly, access=access)
            for path, hooks, access in hook_lists
            for assembly in hooks.split(";")
            if assembly.strip()
        ]
