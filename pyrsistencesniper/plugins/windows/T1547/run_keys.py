"""Detection for the Run keys and the other lists of programs started at logon."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class RunKeys(WindowsPlugin):
    """Reports each Run key command, RunOnceEx ones from their sections."""

    definition = CheckDefinition(
        id="run_keys",
        technique="Registry Run Keys",
        mitre_id="T1547.001",
        description=(
            "The Run, RunOnce and RunOnceEx keys and the Policies\\Explorer\\Run key "
            "start the programs they list at user logon."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
                scope=HiveScope.BOTH,
                include_wow64=True,
                sections=True,
            ),
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                scope=HiveScope.BOTH,
            ),
        ),
    )
