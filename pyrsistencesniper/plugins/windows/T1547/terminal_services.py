"""Terminal Services autostarts: session programs, shadow Run keys and RDP DLLs."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.plugins.windows.T1547.winlogon import ProgramListPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_INSTALL_SHADOW_KEY = (
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install"
    r"\Software\Microsoft\Windows\CurrentVersion"
)


@register_plugin
class TsInitialProgram(WindowsPlugin):
    """Reports the InitialProgram policy and the Terminal Server Install Run keys."""

    definition = CheckDefinition(
        id="ts_initial_program",
        technique="Terminal Services Initial Program",
        mitre_id="T1547.001",
        description=(
            "The Terminal Services InitialProgram value replaces the default shell for "
            "every incoming RDP session. The Terminal Server Install key holds a "
            "shadow copy of the Run, RunOnce and RunOnceEx keys."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
                values="InitialProgram",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=rf"{_INSTALL_SHADOW_KEY}\Run",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=rf"{_INSTALL_SHADOW_KEY}\Runonce",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=rf"{_INSTALL_SHADOW_KEY}\RunOnceEx",
                scope=HiveScope.HKLM,
                sections=True,
            ),
        ),
    )


@register_plugin
class RdpWdsStartupPrograms(ProgramListPlugin):
    """Reports each program the rdpwd StartupPrograms value starts in RDP sessions."""

    definition = CheckDefinition(
        id="rdp_wds_startup",
        technique="RDP WDS Startup Programs",
        mitre_id="T1547.001",
        description=(
            "The WDS StartupPrograms value is a comma-delimited list of programs "
            "started in every RDP session. The default is 'rdpclip' alone."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Terminal Server\Wds\rdpwd",
                values="StartupPrograms",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class RdpClxDll(WindowsPlugin):
    """Reports the DLL the ClxDllPath value of DefaultUserConfiguration names."""

    definition = CheckDefinition(
        id="rdp_clx_dll",
        technique="RDP Client Extension DLL",
        mitre_id="T1547.001",
        description=(
            "The ClxDllPath value under Terminal Server "
            "DefaultUserConfiguration specifies a DLL loaded during RDP "
            "connection initialization."
        ),
        targets=(
            RegistryTarget(
                path=(
                    r"SYSTEM\{controlset}\Control\Terminal Server"
                    r"\DefaultUserConfiguration"
                ),
                values="ClxDllPath",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class RdpVirtualChannel(WindowsPlugin):
    """Reports the DLL each RDP virtual channel add-in names in its Name value."""

    definition = CheckDefinition(
        id="rdp_virtual_channel",
        technique="RDP Virtual Channel DLL",
        mitre_id="T1547.001",
        description=(
            "RDP virtual channel add-in DLLs are loaded by the Remote Desktop client "
            "during a session."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Terminal Server Client\Default\AddIns",
                values="Name",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )
