"""Check for the DLL every network provider service registers for logon."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import registry_value_to_str


# ProviderPath lies in the NetworkProvider subkey, two keys below Services, and
# a recurse target reads the direct subkeys only.
@register_plugin
class NetworkProviderDll(WindowsPlugin):
    """Reports the ProviderPath of every service that has a NetworkProvider subkey."""

    definition = CheckDefinition(
        id="network_provider_dll",
        technique="Network Provider DLL",
        mitre_id="T1556.008",
        description=(
            "Network provider DLLs are loaded during logon to handle network "
            "authentication, and receive the user's plaintext credentials. The default "
            "providers include LanmanWorkstation (ntlanman.dll) and webclient "
            "(davclnt.dll)."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the provider DLL of every service of the active control set."""
        findings: list[Finding] = []
        for service_name, node in self.context.services():
            provider = node.child("NetworkProvider")
            if provider is None:
                continue
            provider_path = registry_value_to_str(provider.get("ProviderPath"))
            if provider_path is None:
                continue
            findings.append(
                self.make_finding(
                    path=(
                        f"{self.context.service_path(service_name)}"
                        "\\NetworkProvider\\ProviderPath"
                    ),
                    value=provider_path,
                    access=AccessLevel.SYSTEM,
                )
            )
        return findings
