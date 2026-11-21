"""Command Processor AutoRun: the command every cmd.exe start runs first."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class CmdAutoRun(WindowsPlugin):
    """Reports the AutoRun command of the machine, its 32-bit view and each user."""

    definition = CheckDefinition(
        id="cmd_autorun",
        technique="Command Processor AutoRun",
        mitre_id="T1546",
        description=(
            "The Command Processor AutoRun value runs a command every time cmd.exe "
            "starts, interactively or from a script."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Command Processor",
                values="AutoRun",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
        ),
    )
