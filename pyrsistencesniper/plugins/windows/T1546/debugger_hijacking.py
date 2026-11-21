"""Debuggers and helper modules Windows starts on a crash: AeDebug, WER and .NET."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class AeDebug(WindowsPlugin):
    """Reports the just-in-time debugger AeDebug registers, in both registry views."""

    definition = CheckDefinition(
        id="ae_debug",
        technique="AeDebug Debugger Hijack",
        mitre_id="T1546.012",
        description=(
            "The AeDebug Debugger value names the just-in-time debugger launched when "
            "a user-mode application crashes."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug",
                values="Debugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class AeDebugProtected(WindowsPlugin):
    """Reports the debugger AeDebugProtected registers for protected processes."""

    definition = CheckDefinition(
        id="ae_debug_protected",
        technique="AeDebug Protected Process Debugger",
        mitre_id="T1546.012",
        description=(
            "The AeDebugProtected Debugger value names the debugger launched when a "
            "protected process crashes."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebugProtected",
                values="Debugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class WerDebugger(WindowsPlugin):
    """Reports the Debugger value of the Windows Error Reporting key."""

    definition = CheckDefinition(
        id="wer_debugger",
        technique="WER Debugger Hijack",
        mitre_id="T1546",
        description=(
            "The Windows Error Reporting Debugger value names a program WER launches "
            "when it handles an application crash."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
                values="Debugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class WerReflectDebugger(WindowsPlugin):
    """Reports the ReflectDebugger value of the Windows Error Reporting key."""

    definition = CheckDefinition(
        id="wer_reflect_debugger",
        technique="WER ReflectDebugger Hijack",
        mitre_id="T1546",
        description=(
            "The WER ReflectDebugger value names a program WER launches for "
            "reflection-based crash analysis."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
                values="ReflectDebugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class WerHangs(WindowsPlugin):
    """Reports the Debugger value of the Windows Error Reporting Hangs key."""

    definition = CheckDefinition(
        id="wer_hangs",
        technique="WER Hangs Debugger Hijack",
        mitre_id="T1546",
        description=(
            "The WER Hangs Debugger value names a program launched when Windows "
            "detects that an application has stopped responding."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs",
                values="Debugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class WerRuntimeException(WindowsPlugin):
    """Reports each DLL path registered as a WER runtime exception helper module."""

    definition = CheckDefinition(
        id="wer_runtime_exception",
        technique="WER Runtime Exception Modules",
        mitre_id="T1546",
        description=(
            "RuntimeExceptionHelperModules lists DLLs WER loads when it handles an "
            "unhandled exception."
        ),
        # The value name is the DLL path; the data is a flag that names nothing.
        targets=(
            RegistryTarget(
                path=(
                    r"SOFTWARE\Microsoft\Windows\Windows Error Reporting"
                    r"\RuntimeExceptionHelperModules"
                ),
                scope=HiveScope.HKLM,
                include_wow64=True,
                report_names=True,
            ),
        ),
    )


@register_plugin
class DotNetDbgManagedDebugger(WindowsPlugin):
    """Reports the DbgManagedDebugger of the machine, its 32-bit view and each user."""

    definition = CheckDefinition(
        id="dotnet_dbg_managed_debugger",
        technique=".NET DbgManagedDebugger Hijack",
        mitre_id="T1546",
        description=(
            "DbgManagedDebugger names the debugger launched when a managed (.NET) "
            "application crashes."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\.NETFramework",
                values="DbgManagedDebugger",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
        ),
    )
