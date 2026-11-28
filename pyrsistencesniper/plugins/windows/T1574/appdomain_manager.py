"""Check for the environment variables that inject an AppDomainManager into .NET."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_APPDOMAIN_MANAGER_VARIABLES: tuple[str, ...] = (
    "APPDOMAIN_MANAGER_ASM",
    "APPDOMAIN_MANAGER_TYPE",
)


@register_plugin
class AppDomainManagerInjection(WindowsPlugin):
    """Reports the APPDOMAIN_MANAGER variables of the machine and of each user."""

    definition = CheckDefinition(
        id="appdomain_manager",
        technique="AppDomainManager Injection",
        mitre_id="T1574.014",
        description=(
            "APPDOMAIN_MANAGER_ASM and APPDOMAIN_MANAGER_TYPE environment variables "
            "make the .NET Framework CLR load a custom AppDomainManager assembly "
            "before a .NET Framework application's own code runs."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=_APPDOMAIN_MANAGER_VARIABLES,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path="Environment",
                values=_APPDOMAIN_MANAGER_VARIABLES,
                scope=HiveScope.HKU,
            ),
        ),
    )
