"""Detections for the DLLs the Print Spooler loads at startup."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_SPOOLER_ENVIRONMENTS: tuple[str, ...] = (
    "Windows x64",
    "Windows NT x86",
    "Windows ARM64",
)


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
    """Reports the Driver DLL of every x64, x86 and ARM64 print processor."""

    definition = CheckDefinition(
        id="print_processors",
        technique="Print Processors",
        mitre_id="T1547.012",
        description=(
            "The Print Spooler service loads at startup, as SYSTEM, the print "
            "processor DLLs of the environment that matches its architecture, such as "
            "Windows x64. The only default print processor is winprint (winprint.dll)."
        ),
        targets=tuple(
            RegistryTarget(
                path=(
                    rf"SYSTEM\{{controlset}}\Control\Print\Environments\{environment}"
                    r"\Print Processors"
                ),
                values="Driver",
                scope=HiveScope.HKLM,
                recurse=True,
            )
            for environment in _SPOOLER_ENVIRONMENTS
        ),
    )
