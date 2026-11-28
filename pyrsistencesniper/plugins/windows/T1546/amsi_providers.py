"""AMSI providers and the COM server DLL each one loads."""

from __future__ import annotations

import re

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import (
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    registry_value_to_str,
)

_NATIVE_MACHINE_CLASSES, _WOW64_MACHINE_CLASSES = MACHINE_CLASS_ROOTS
_VIEWS: tuple[tuple[str, str], ...] = (
    (r"Microsoft\AMSI", _NATIVE_MACHINE_CLASSES),
    (r"Wow6432Node\Microsoft\AMSI", _WOW64_MACHINE_CLASSES),
)
_BRACED_GUID = re.compile(
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
)


@register_plugin
class AmsiProviders(WindowsPlugin):
    """Reports the AMSI providers of both registry views with the DLL each one loads."""

    definition = CheckDefinition(
        id="amsi_providers",
        technique="AMSI Provider DLL",
        mitre_id="T1546.015",
        description=(
            "AMSI providers are COM DLLs the Antimalware Scan Interface loads into "
            "every process that invokes AMSI, where a provider sees every scan "
            "request."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each provider of both lists in both views with that view's DLL."""
        software = self.context.machine_hive("SOFTWARE")
        if software is None:
            return []
        findings: list[Finding] = []
        for amsi_key, class_root in _VIEWS:
            for provider_list in ("Providers", "Providers2"):
                providers_key = rf"{amsi_key}\{provider_list}"
                findings.extend(
                    self._list_findings(software, providers_key, class_root)
                )
        return findings

    def _list_findings(
        self, software: HiveProtocol, providers_key: str, class_root: str
    ) -> list[Finding]:
        """Report the providers one list names, each resolved in its view's classes."""
        providers = self.registry.open_key(software, providers_key)
        if providers is None:
            return []
        return [
            self._provider_finding(software, providers_key, class_root, name)
            for name, _provider in providers.children()
        ]

    def _provider_finding(
        self, software: HiveProtocol, providers_key: str, class_root: str, name: str
    ) -> Finding:
        """Report one provider by its DLL, or by its name when AMSI loads none."""
        path = rf"HKLM\SOFTWARE\{providers_key}\{name}"
        if not _BRACED_GUID.fullmatch(name):
            return self.make_finding(
                path=path,
                value=name,
                access=AccessLevel.SYSTEM,
                description=(
                    "An AMSI provider is registered under a name that is no braced "
                    "CLSID, so AMSI skips it and loads no DLL for it."
                ),
            )
        dll_path = self._server_dll(software, class_root, name)
        if dll_path:
            return self.make_finding(
                path=path, value=dll_path, access=AccessLevel.SYSTEM
            )
        return self.make_finding(
            path=path,
            value=name,
            access=AccessLevel.SYSTEM,
            description=(
                "An AMSI provider is registered whose CLSID has no InprocServer32 COM "
                "server stored as a string in the machine classes of its registry "
                "view, where AMSI looks it up, so AMSI loads no DLL for it."
            ),
        )

    def _server_dll(self, software: HiveProtocol, class_root: str, clsid: str) -> str:
        """Return the DLL a CLSID's InprocServer32 names, empty for a list or number."""
        server = self.registry.open_key(
            software, rf"{class_root}\CLSID\{clsid}\InprocServer32"
        )
        dll_path = None if server is None else server.get("(Default)")
        if isinstance(dll_path, list | int):
            return ""
        return registry_value_to_str(dll_path) or ""
