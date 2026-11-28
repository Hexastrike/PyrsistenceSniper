"""Detections for the programs and DLLs Windows runs before user logon."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_SESSION_MANAGER_KEY = r"SYSTEM\{controlset}\Control\Session Manager"


@register_plugin
class BootExecute(WindowsPlugin):
    """Reports the programs both BootExecute values run before the subsystems start."""

    definition = CheckDefinition(
        id="boot_execute",
        technique="Boot Execute",
        mitre_id="T1547.001",
        description=(
            "Session Manager BootExecute and BootExecuteNoPnpSync programs run before "
            "the Windows subsystem starts. The default of BootExecute is "
            "'autocheck autochk *'."
        ),
        targets=(
            RegistryTarget(
                path=_SESSION_MANAGER_KEY,
                values=("BootExecute", "BootExecuteNoPnpSync"),
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SetupExecute(WindowsPlugin):
    """Reports the programs both SetupExecute values run during early boot."""

    definition = CheckDefinition(
        id="setup_execute",
        technique="Setup Execute",
        mitre_id="T1547.001",
        description=(
            "SetupExecute and SetupExecuteNoPnpSync programs run during early boot, "
            "before the graphical shell. Windows sets SetupExecute while it is being "
            "installed, and to a poqexec.exe command while updates are pending."
        ),
        targets=(
            RegistryTarget(
                path=_SESSION_MANAGER_KEY,
                values=("SetupExecute", "SetupExecuteNoPnpSync"),
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class PlatformExecute(WindowsPlugin):
    """Reports the programs the PlatformExecute value runs during early boot."""

    definition = CheckDefinition(
        id="platform_execute",
        technique="Platform Execute",
        mitre_id="T1547.001",
        description=(
            "PlatformExecute programs run during early boot for hardware-specific "
            "initialization. The value is rarely set."
        ),
        targets=(
            RegistryTarget(
                path=_SESSION_MANAGER_KEY,
                values="PlatformExecute",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SessionManagerExecute(WindowsPlugin):
    """Reports the programs the Session Manager Execute value runs before logon."""

    definition = CheckDefinition(
        id="session_manager_execute",
        technique="Session Manager Execute",
        mitre_id="T1547.001",
        description=(
            "The Session Manager Execute value lists programs run during session "
            "initialization, before user logon."
        ),
        targets=(
            RegistryTarget(
                path=_SESSION_MANAGER_KEY,
                values="Execute",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class S0InitialCommand(WindowsPlugin):
    """Reports the program the S0InitialCommand value runs when Session 0 starts."""

    definition = CheckDefinition(
        id="s0_initial_command",
        technique="S0 Initial Command",
        mitre_id="T1547.001",
        description=(
            "S0InitialCommand names a program run during Session 0 initialization, "
            "before interactive logon. The value is rarely set."
        ),
        targets=(
            RegistryTarget(
                path=_SESSION_MANAGER_KEY,
                values="S0InitialCommand",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class ServiceControlManagerExtension(WindowsPlugin):
    """Reports every DLL registered as a service control manager extension."""

    definition = CheckDefinition(
        id="scm_extension",
        technique="Service Control Manager Extension",
        mitre_id="T1547.001",
        description=(
            "ServiceControlManagerExtension values name DLLs the service control "
            "manager loads during boot, inside its own SYSTEM process."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\ServiceControlManagerExtension",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SessionManagerSubSystems(WindowsPlugin):
    """Reports the subsystem server the SubSystems Windows value starts at boot."""

    definition = CheckDefinition(
        id="session_manager_subsystems",
        technique="Session Manager SubSystems",
        mitre_id="T1547",
        description=(
            "The SubSystems\\Windows value names the Windows subsystem server the "
            "Session Manager starts during boot. The default references csrss.exe."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_SESSION_MANAGER_KEY}\SubSystems",
                values="Windows",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class BootVerificationProgram(WindowsPlugin):
    """Reports the program the BootVerificationProgram ImagePath runs at boot."""

    definition = CheckDefinition(
        id="boot_verification_program",
        technique="Boot Verification Program",
        mitre_id="T1547.001",
        description=(
            "The BootVerificationProgram ImagePath names a program run at every boot "
            "to confirm the boot succeeded, as SYSTEM."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\BootVerificationProgram",
                values="ImagePath",
                scope=HiveScope.HKLM,
            ),
        ),
    )
