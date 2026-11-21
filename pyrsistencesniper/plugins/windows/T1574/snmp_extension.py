"""Check for the extension agents registered with the SNMP service."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class SnmpExtensionAgent(WindowsPlugin):
    """Reports every ExtensionAgents value, each a pointer to an agent's own key."""

    definition = CheckDefinition(
        id="snmp_extension_agent",
        technique="SNMP Extension Agent DLL",
        mitre_id="T1574",
        description=(
            "SNMP ExtensionAgents values point to registry keys that name the "
            "extension agent DLLs the SNMP service loads. The defaults include "
            "inetmib1.dll, snmpmib.dll and hostmib.dll."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Services\SNMP\Parameters\ExtensionAgents",
                scope=HiveScope.HKLM,
            ),
        ),
    )
