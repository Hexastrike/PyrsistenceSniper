"""Disk Cleanup handlers and the COM server DLL each one loads."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import registry_value_to_str

_VOLUME_CACHES_PATH = r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"

_UNRESOLVED_DESCRIPTION = (
    "A Disk Cleanup handler is registered whose CLSID has no InprocServer32 COM "
    "server in either registry view of the SOFTWARE hive. cleanmgr.exe still "
    "activates the class when it runs, but the DLL it loads is registered "
    "somewhere this image does not cover: a per-user class registration, or a "
    "CLSID key removed after the handler was written."
)


@register_plugin
class DiskCleanupHandler(WindowsPlugin):
    """Reports each Disk Cleanup handler by the DLL its CLSID loads."""

    definition = CheckDefinition(
        id="disk_cleanup_handler",
        technique="Disk Cleanup Handler Hijack",
        mitre_id="T1546.015",
        description=(
            "Disk Cleanup VolumeCaches handlers are COM objects cleanmgr.exe loads "
            "when it runs, each through the InprocServer32 DLL its CLSID registers."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the DLL behind every registered VolumeCaches cleanup handler."""
        handlers = self.context.machine_key("SOFTWARE", _VOLUME_CACHES_PATH)
        if handlers is None:
            return []

        findings: list[Finding] = []
        for handler, node in handlers.children():
            clsid = registry_value_to_str(node.get("(Default)")) or ""
            if not clsid.startswith("{"):
                continue
            dll_path = self.context.inproc_server(clsid)
            findings.append(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{_VOLUME_CACHES_PATH}\\{handler}",
                    value=dll_path or clsid,
                    access=AccessLevel.SYSTEM,
                    description="" if dll_path else _UNRESOLVED_DESCRIPTION,
                )
            )
        return findings
