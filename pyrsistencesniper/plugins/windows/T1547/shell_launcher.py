"""Detection for the policy and system.ini values that replace the logon shell."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


# The public id says shell_launcher, yet the configuration of the Shell
# Launcher feature is not what this check reads.
@register_plugin
class ShellOverride(WindowsPlugin):
    """Reports the Shell value of the System policy key and the system.ini mapping."""

    definition = CheckDefinition(
        id="shell_launcher",
        technique="Shell Launcher Override",
        mitre_id="T1547.001",
        description=(
            "The Shell value under Policies\\System and the IniFileMapping boot\\Shell "
            "entry replace the default Windows shell, explorer.exe, with the program "
            "they name at every logon. The configuration of the Shell Launcher "
            "feature is not read by this check."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Policies\Microsoft\Windows\System",
                values="Shell",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=(
                    r"SOFTWARE\Microsoft\Windows NT"
                    r"\CurrentVersion\IniFileMapping"
                    r"\system.ini\boot"
                ),
                values="Shell",
                scope=HiveScope.HKLM,
            ),
        ),
    )
