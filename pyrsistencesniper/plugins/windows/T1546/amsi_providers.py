"""AMSI providers and the COM server DLL each one loads."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_AMSI_PATH = r"Microsoft\AMSI\Providers"

_UNRESOLVED_DESCRIPTION = (
    "An AMSI provider is registered whose CLSID has no InprocServer32 COM "
    "server in either registry view of the SOFTWARE hive. The provider is "
    "loaded into every process that invokes AMSI, but the DLL it loads is "
    "registered somewhere this image does not cover: a per-user class "
    "registration, or a CLSID key removed after the provider was written."
)


@register_plugin
class AmsiProviders(WindowsPlugin):
    """Reports each registered AMSI provider by the DLL its CLSID loads."""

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
        """Report every registered AMSI provider with the COM server it loads."""
        providers = self.context.machine_key("SOFTWARE", _AMSI_PATH)
        if providers is None:
            return []

        findings: list[Finding] = []
        for clsid, _node in providers.children():
            dll_path = self.context.inproc_server(clsid)
            findings.append(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{_AMSI_PATH}\\{clsid}",
                    value=dll_path or clsid,
                    access=AccessLevel.SYSTEM,
                    description="" if dll_path else _UNRESOLVED_DESCRIPTION,
                )
            )
        return findings
