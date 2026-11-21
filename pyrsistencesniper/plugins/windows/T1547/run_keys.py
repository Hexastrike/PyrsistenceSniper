"""Detection for Registry Run Keys."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


# RunEx and RunOnceEx keep their commands in section subkeys. The values of
# the key itself hold the title and flags of a progress dialog.
@register_plugin
class RunKeys(WindowsPlugin):
    """Reports the commands of the Run, RunOnce, RunEx, RunOnceEx and policy keys."""

    definition = CheckDefinition(
        id="run_keys",
        technique="Registry Run Keys",
        mitre_id="T1547.001",
        description=(
            "Run, RunOnce, RunEx and RunOnceEx keys, and the Policies\\Explorer\\Run "
            "override, start the listed programs at user logon."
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
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx",
                scope=HiveScope.BOTH,
                sections=True,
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
