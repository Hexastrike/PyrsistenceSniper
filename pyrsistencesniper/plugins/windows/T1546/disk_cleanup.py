"""Disk Cleanup handlers and the COM server DLL each one loads."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import (
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    registry_value_to_str,
)

_VOLUME_CACHES_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
_NATIVE_MACHINE_CLASSES, _WOW64_MACHINE_CLASSES = MACHINE_CLASS_ROOTS
_CLASS_ROOT_BY_HANDLER_LIST: dict[str, str] = {
    _VOLUME_CACHES_KEY: _NATIVE_MACHINE_CLASSES,
    rf"Wow6432Node\{_VOLUME_CACHES_KEY}": _WOW64_MACHINE_CLASSES,
}


@register_plugin
class DiskCleanupHandler(WindowsPlugin):
    """Reports each Disk Cleanup handler of both views by the DLL its CLSID loads."""

    definition = CheckDefinition(
        id="disk_cleanup_handler",
        technique="Disk Cleanup Handler Hijack",
        mitre_id="T1546.015",
        description=(
            "Disk Cleanup VolumeCaches handlers are COM objects cleanmgr.exe loads "
            "when it runs, each through the InprocServer32 DLL its CLSID registers. "
            "The 32-bit cleanmgr.exe reads the handlers and classes of the "
            "Wow6432Node view."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the DLL behind each handler of both views whose default is a CLSID."""
        software = self.context.machine_hive("SOFTWARE")
        if software is None:
            return []
        return [
            finding
            for handler_list, class_root in _CLASS_ROOT_BY_HANDLER_LIST.items()
            for finding in self._handler_findings(software, handler_list, class_root)
        ]

    def _handler_findings(
        self, software: HiveProtocol, handler_list: str, class_root: str
    ) -> list[Finding]:
        """Report the handlers of one list, each resolved in the classes of its view."""
        handlers = self.registry.open_key(software, handler_list)
        if handlers is None:
            return []
        findings: list[Finding] = []
        for handler_name, handler_key in handlers.children():
            clsid = registry_value_to_str(handler_key.get("(Default)")) or ""
            if not clsid.startswith("{"):
                continue
            dll_path = self.registry.inproc_server(clsid, [(software, class_root)])
            findings.append(
                self.make_finding(
                    path=rf"HKLM\SOFTWARE\{handler_list}\{handler_name}",
                    value=dll_path or clsid,
                    access=AccessLevel.SYSTEM,
                    description=""
                    if dll_path
                    else (
                        "This Disk Cleanup handler's CLSID has no InprocServer32 DLL "
                        "among the machine's classes of its registry view, so the row "
                        "names the CLSID. Look for a per-user registration of the "
                        "class in the UsrClass.dat hives."
                    ),
                )
            )
        return findings
