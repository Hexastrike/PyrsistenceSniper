"""Check for the command a service is configured to run when it fails."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class ServiceFailureCommand(WindowsPlugin):
    """Reports the FailureCommand value of every service that sets one."""

    definition = CheckDefinition(
        id="service_failure_command",
        technique="Service Failure Command",
        mitre_id="T1543.003",
        description=(
            "The FailureCommand value names a program the service control "
            "manager runs when the service fails, so a crash triggers it."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Services",
                values="FailureCommand",
                recurse=True,
                scope=HiveScope.HKLM,
            ),
        ),
    )
