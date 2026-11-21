"""Check for the environment variables that inject an AppDomainManager into .NET."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class AppDomainManagerInjection(WindowsPlugin):
    """Reports the APPDOMAIN_MANAGER variables of the machine and of each user."""

    definition = CheckDefinition(
        id="appdomain_manager",
        technique="AppDomainManager Injection",
        mitre_id="T1574.014",
        description=(
            "APPDOMAIN_MANAGER_ASM and APPDOMAIN_MANAGER_TYPE environment variables "
            "make the .NET CLR load a custom AppDomainManager assembly before a .NET "
            "application's own code runs."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\Environment",
                values=("APPDOMAIN_MANAGER_ASM", "APPDOMAIN_MANAGER_TYPE"),
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=r"Environment",
                values=("APPDOMAIN_MANAGER_ASM", "APPDOMAIN_MANAGER_TYPE"),
                scope=HiveScope.HKU,
            ),
        ),
    )
