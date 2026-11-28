"""Winlogon helper values: the programs and DLLs set under the Winlogon key."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets

_WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


def _listed_programs(program_list: str) -> list[str]:
    """Return the programs a comma-delimited list names, blank entries left out."""
    programs = (program.strip() for program in program_list.split(","))
    return [program for program in programs if program]


class ProgramListPlugin(WindowsPlugin):
    """Base of the checks whose registry value is a comma-delimited list of programs."""

    def run(self) -> list[Finding]:
        """Report each program of the list as a row of its own, so each one resolves."""
        return [
            self.make_finding(path=hit.path, value=program, access=hit.access)
            for hit in read_targets(self.definition.targets, self.context)
            for program in _listed_programs(hit.value)
        ]


@register_plugin
class WinlogonShell(ProgramListPlugin):
    """Reports each program the Winlogon Shell value starts after authentication."""

    definition = CheckDefinition(
        id="winlogon_shell",
        technique="Winlogon Shell",
        mitre_id="T1547.004",
        description=(
            "The Winlogon Shell value is a comma-delimited list of programs started "
            "as the shell after authentication. The default is 'explorer.exe' alone."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="Shell",
                scope=HiveScope.BOTH,
            ),
        ),
    )


@register_plugin
class WinlogonUserinit(ProgramListPlugin):
    """Reports each program the Winlogon Userinit value runs after authentication."""

    definition = CheckDefinition(
        id="winlogon_userinit",
        technique="Winlogon Userinit",
        mitre_id="T1547.004",
        description=(
            "The Userinit value is a comma-delimited list of programs run immediately "
            "after user authentication. The default is userinit.exe alone."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="Userinit",
                scope=HiveScope.BOTH,
            ),
        ),
    )


@register_plugin
class WinlogonMPNotify(WindowsPlugin):
    """Reports the program the mpnotify value starts after authentication."""

    definition = CheckDefinition(
        id="winlogon_mpnotify",
        technique="Winlogon MPNotify",
        mitre_id="T1547.004",
        description=(
            "The mpnotify value names the notification program Winlogon starts after "
            "authentication. The value is rarely set."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="mpnotify",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class WinlogonNotifyPackages(WindowsPlugin):
    """Reports the DllName of every package subkey of the Winlogon Notify key."""

    definition = CheckDefinition(
        id="winlogon_notify_packages",
        technique="Winlogon Notify Packages",
        mitre_id="T1547.004",
        description=(
            "Up to Windows Server 2003, Winlogon loads each Winlogon\\Notify subkey's "
            "DllName into its SYSTEM process and calls it on logon, logoff, lock and "
            "unlock. Windows Vista and later load none of these notification packages."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_WINLOGON_KEY}\Notify",
                values="DllName",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )


@register_plugin
class WinlogonAppSetup(ProgramListPlugin):
    """Reports each AppSetup program userinit.exe runs at logon under TSAppCompat."""

    definition = CheckDefinition(
        id="winlogon_appsetup",
        technique="Winlogon AppSetup",
        mitre_id="T1547.004",
        description=(
            "AppSetup holds a comma-delimited list of programs userinit.exe runs in "
            "the user's session at logon when Terminal Server application "
            "compatibility (TSAppCompat) is on."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="AppSetup",
                scope=HiveScope.BOTH,
            ),
        ),
    )


@register_plugin
class WinlogonSystem(ProgramListPlugin):
    """Reports each program the Winlogon System value starts at initialization."""

    definition = CheckDefinition(
        id="winlogon_system",
        technique="Winlogon System",
        mitre_id="T1547.004",
        description=(
            "The System value holds a comma-delimited list of programs Winlogon starts "
            "in the system context during initialization, and is empty on a default "
            "installation."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="System",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class WinlogonTaskman(WindowsPlugin):
    """Reports the program the Taskman value starts in place of Task Manager."""

    definition = CheckDefinition(
        id="winlogon_taskman",
        technique="Winlogon Taskman",
        mitre_id="T1547.004",
        description=(
            "Taskman names the executable launched in place of Task Manager. It is "
            "unset by default."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="Taskman",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class WinlogonVMApplet(WindowsPlugin):
    """Reports the program userinit.exe runs from VMApplet to repair the paging file."""

    definition = CheckDefinition(
        id="winlogon_vmapplet",
        technique="Winlogon VMApplet",
        mitre_id="T1547.004",
        description=(
            "VMApplet names the program userinit.exe runs in the user's session at "
            "logon when Windows started with a temporary paging file."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="VMApplet",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class WinlogonGinaDll(WindowsPlugin):
    """Reports the GinaDLL value, the logon library Windows before Vista loaded."""

    definition = CheckDefinition(
        id="winlogon_gina_dll",
        technique="Winlogon GinaDLL",
        mitre_id="T1547.004",
        description=(
            "GinaDLL replaces the Graphical Identification and "
            "Authentication library Winlogon loads. Windows Vista and "
            "later ignore it, so any value on a modern image is a "
            "leftover or a credential-capture attempt."
        ),
        targets=(
            RegistryTarget(
                path=_WINLOGON_KEY,
                values="GinaDLL",
                scope=HiveScope.HKLM,
            ),
        ),
    )
