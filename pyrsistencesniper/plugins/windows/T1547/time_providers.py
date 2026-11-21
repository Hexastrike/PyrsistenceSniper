"""Detection for Time Providers."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class TimeProviders(WindowsPlugin):
    """Reports the DllName of every W32Time time provider."""

    definition = CheckDefinition(
        id="time_providers",
        technique="Time Providers",
        mitre_id="T1547.003",
        description=(
            "Time provider DLLs are loaded by the W32Time service at startup. The "
            "defaults are NtpClient, NtpServer and VMICTimeProvider (Hyper-V)."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Services\W32Time\TimeProviders",
                values="DllName",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )
