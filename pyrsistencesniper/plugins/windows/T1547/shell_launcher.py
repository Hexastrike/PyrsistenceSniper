"""The Custom User Interface shell policy and the system.ini shell= mapping."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets

_BOOT_SHELL_MAPPING = RegistryTarget(
    path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\system.ini\boot",
    values="Shell",
    scope=HiveScope.HKLM,
)


@register_plugin
class ShellOverride(WindowsPlugin):
    """Reports each user's Custom User Interface shell and the system.ini mapping."""

    definition = CheckDefinition(
        id="shell_launcher",
        technique="Shell Launcher Override",
        mitre_id="T1547.001",
        description=(
            "The Shell value of a user's System policy key, the Custom User "
            "Interface policy, names the program userinit starts as that user's "
            "shell, overriding the Winlogon Shell. The IniFileMapping entry "
            "system.ini boot\\Shell sends the shell= line of system.ini to a "
            "registry key, the Winlogon key on a stock system."
        ),
        targets=(
            _BOOT_SHELL_MAPPING,
            RegistryTarget(
                path=r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                values="Shell",
                scope=HiveScope.HKU,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report the policy shells as commands and the boot mapping as a key name."""
        return [
            self.make_finding(
                path=hit.path,
                value=hit.value,
                access=hit.access,
                command="" if target is _BOOT_SHELL_MAPPING else None,
            )
            for target in self.definition.targets
            for hit in read_targets((target,), self.context)
        ]
