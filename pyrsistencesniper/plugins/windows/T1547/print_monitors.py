"""Detections for the DLLs the Print Spooler loads at startup."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class PrintMonitors(WindowsPlugin):
    """Reports the Driver DLL of every registered print monitor."""

    definition = CheckDefinition(
        id="print_monitors",
        technique="Print Monitors",
        mitre_id="T1547.010",
        description=(
            "Print monitor DLLs are loaded by the Print Spooler service (spoolsv.exe) "
            "at startup, as SYSTEM. The default monitors include Local Port, Standard "
            "TCP/IP Port, USB Monitor and WSD Port."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Print\Monitors",
                values="Driver",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )


@register_plugin
class PrintProcessors(WindowsPlugin):
    """Reports the Driver DLL of every x64 and x86 print processor."""

    definition = CheckDefinition(
        id="print_processors",
        technique="Print Processors",
        mitre_id="T1547.012",
        description=(
            "Print processor DLLs are loaded by the Print Spooler service at startup, "
            "as SYSTEM. The only default print processor is winprint (winprint.dll)."
        ),
        targets=(
            RegistryTarget(
                path=(
                    r"SYSTEM\{controlset}\Control\Print"
                    r"\Environments\Windows x64\Print Processors"
                ),
                values="Driver",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
            RegistryTarget(
                path=(
                    r"SYSTEM\{controlset}\Control\Print\Environments"
                    r"\Windows NT x86\Print Processors"
                ),
                values="Driver",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )
