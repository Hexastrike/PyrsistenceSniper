"""Detections for the Win9x-era RunServices auto-start keys."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class RunServices(WindowsPlugin):
    """Reports every command in the legacy RunServices key."""

    definition = CheckDefinition(
        id="run_services",
        technique="RunServices (Legacy)",
        mitre_id="T1547.001",
        description=(
            "RunServices is a deprecated Win9x-era auto-start key, empty on a clean "
            "system."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class RunServicesOnce(WindowsPlugin):
    """Reports every command in the legacy RunServicesOnce key."""

    definition = CheckDefinition(
        id="run_services_once",
        technique="RunServicesOnce (Legacy)",
        mitre_id="T1547.001",
        description=(
            "RunServicesOnce is a deprecated Win9x-era auto-start key, empty on a "
            "clean system."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
                scope=HiveScope.HKLM,
            ),
        ),
    )
