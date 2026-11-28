"""Debuggers and helper modules started on a crash or hang: AeDebug, WER and .NET."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.registry import HiveProtocol, registry_key_join

_HELPER_MODULE_LIST = (
    r"Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules"
)


@register_plugin
class AeDebug(WindowsPlugin):
    """Reports the debugger AeDebug names for crashing programs, in both views."""

    definition = CheckDefinition(
        id="ae_debug",
        technique="AeDebug Debugger Hijack",
        mitre_id="T1546.012",
        description=(
            "The AeDebug Debugger value names the debugger launched when a user-mode "
            "application crashes."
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
    """Reports the debugger AeDebugProtected names for crashing protected processes."""

    definition = CheckDefinition(
        id="ae_debug_protected",
        technique="AeDebug Protected Process Debugger",
        mitre_id="T1546.012",
        description=(
            "The AeDebugProtected ProtectedDebugger value names the debugger launched "
            "when a protected process crashes."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebugProtected",
                values="ProtectedDebugger",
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
    """Reports the ReflectDebugger value of the WER Hangs key, in both views."""

    definition = CheckDefinition(
        id="wer_reflect_debugger",
        technique="WER ReflectDebugger Hijack",
        mitre_id="T1546",
        description=(
            "The ReflectDebugger value of the WER Hangs key names a program that "
            "WerFault.exe -pr launches with WerFault's process ID appended. Build "
            "17763 reads the value; build 26100 ignores it."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs",
                values="ReflectDebugger",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class WerHangs(WindowsPlugin):
    """Reports the Hangs Debugger, which WerFault reads from the 64-bit view alone."""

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
            ),
        ),
    )


@register_plugin
class WerRuntimeException(WindowsPlugin):
    """Reports each DLL a machine or user helper module list names by a DWORD value."""

    definition = CheckDefinition(
        id="wer_runtime_exception",
        technique="WER Runtime Exception Modules",
        mitre_id="T1546",
        description=(
            "RuntimeExceptionHelperModules lists the DLLs WerFault.exe loads when a "
            "program that registered one of them crashes. Build 26100 also reads "
            "each user's list; build 17763 reads only the machine's lists."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the helper modules of both machine views, then of each user."""
        findings: list[Finding] = []
        software = self.context.machine_hive("SOFTWARE")
        if software is not None:
            for key_path in (
                _HELPER_MODULE_LIST,
                rf"Wow6432Node\{_HELPER_MODULE_LIST}",
            ):
                report_path = registry_key_join("HKLM", "SOFTWARE", key_path)
                findings.extend(
                    self._module_findings(
                        software, key_path, report_path, AccessLevel.SYSTEM
                    )
                )
        user_list = rf"SOFTWARE\{_HELPER_MODULE_LIST}"
        for user_profile, ntuser in self.context.iter_user_hives():
            report_path = registry_key_join("HKU", user_profile.username, user_list)
            findings.extend(
                self._module_findings(ntuser, user_list, report_path, AccessLevel.USER)
            )
        return findings

    def _module_findings(
        self, hive: HiveProtocol, key_path: str, report_path: str, access: AccessLevel
    ) -> list[Finding]:
        """Report each named value of one list whose data WerFault reads as a DWORD."""
        modules = self.registry.open_key(hive, key_path)
        if modules is None:
            return []
        return [
            self.make_finding(
                path=rf"{report_path}\{module}", value=module, access=access
            )
            for module, registration in modules.values()
            if module and isinstance(registration, int)
        ]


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
