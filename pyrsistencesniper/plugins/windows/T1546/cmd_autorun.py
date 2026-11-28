"""Command Processor AutoRun: the command cmd.exe runs first unless started with /D."""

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
            "The Command Processor AutoRun value holds a command cmd.exe runs first "
            "each time it starts without /D, interactively or from a script. A 32-bit "
            "cmd.exe reads the machine key's Wow6432Node copy."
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
