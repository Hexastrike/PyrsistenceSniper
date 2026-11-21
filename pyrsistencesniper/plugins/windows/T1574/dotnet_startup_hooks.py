"""Check for the DOTNET_STARTUP_HOOKS variable of the machine and of each user."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class DotNetStartupHooks(WindowsPlugin):
    """Reports DOTNET_STARTUP_HOOKS in the machine and the per-user Environment key."""

    definition = CheckDefinition(
        id="dotnet_startup_hooks",
        technique="DOTNET_STARTUP_HOOKS",
        mitre_id="T1574.012",
        description=(
            "DOTNET_STARTUP_HOOKS lists assemblies loaded at .NET application startup, "
            "before the Main entry point, in every .NET 5+ application that inherits "
            "the variable."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values="DOTNET_STARTUP_HOOKS",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=r"Environment",
                values="DOTNET_STARTUP_HOOKS",
                scope=HiveScope.HKU,
            ),
        ),
    )
