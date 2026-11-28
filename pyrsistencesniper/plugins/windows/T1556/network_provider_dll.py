"""Check for the DLL each service registers as a network provider."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import (
    ascii_lower,
    expand_env_vars,
    library_path,
    system32_library_file,
)
from pyrsistencesniper.windows.registry import registry_value_to_str


def _provider_names(provider_order: str | None) -> list[str]:
    """Return the ASCII-lowered service names of ProviderOrder, each once, in order."""
    if provider_order is None:
        return []
    names = (ascii_lower(name.strip()) for name in provider_order.split(","))
    return list(dict.fromkeys(name for name in names if name))


def _loaded_provider_dll(provider_dll: str) -> str:
    """Map a ProviderPath to the DLL LoadLibraryW opens, a relative one in System32."""
    dll_path = library_path(expand_env_vars(provider_dll))
    if provider_dll.startswith("%") and not dll_path.startswith("%"):
        return dll_path
    return system32_library_file(dll_path)


@register_plugin
class NetworkProviderDll(WindowsPlugin):
    """Reports the ProviderPath of each service that ProviderOrder names."""

    definition = CheckDefinition(
        id="network_provider_dll",
        technique="Network Provider DLL",
        mitre_id="T1556.008",
        description=(
            "Network provider DLLs named in ProviderOrder are loaded during logon to "
            "handle network authentication, and receive the user's plaintext "
            "credentials. The default providers include LanmanWorkstation "
            "(ntlanman.dll) and webclient (davclnt.dll)."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each ordered provider's DLL, resolved at the file mpnotify loads."""
        services_key = self.context.control_set_key("Services")
        if services_key is None:
            return []
        order_key = self.context.control_set_key(r"Control\NetworkProvider\Order")
        provider_order = (
            registry_value_to_str(order_key.get("ProviderOrder")) if order_key else None
        )
        findings: list[Finding] = []
        for provider_name in _provider_names(provider_order):
            service_key = services_key.child(provider_name)
            if service_key is None:
                continue
            provider_key = service_key.child("NetworkProvider")
            if provider_key is None:
                continue
            provider_dll = registry_value_to_str(provider_key.get("ProviderPath"))
            if provider_dll is None:
                continue
            service_path = self.context.service_path(service_key.name)
            findings.append(
                self.make_finding(
                    path=rf"{service_path}\NetworkProvider\ProviderPath",
                    value=provider_dll,
                    access=AccessLevel.SYSTEM,
                    command="",
                    resolve_target=_loaded_provider_dll(provider_dll),
                )
            )
        return findings
