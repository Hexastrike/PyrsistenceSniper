"""Check for the extension agents registered with the SNMP service."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets
from pyrsistencesniper.windows.paths import ascii_upper, expand_env_vars
from pyrsistencesniper.windows.registry import RegistryNode

_LOCAL_MACHINE_HIVES: frozenset[str] = frozenset(
    {"SOFTWARE", "SYSTEM", "SAM", "SECURITY"}
)


def _library_file(pathname: str) -> str:
    """Return the file LoadLibrary opens for a Pathname, searched from System32."""
    module_path = expand_env_vars(pathname).replace("/", "\\")
    last_name = module_path.rpartition("\\")[2]
    if last_name.endswith("."):
        module_path = module_path.rstrip(".")
    elif "." not in last_name:
        module_path += ".dll"
    stored = pathname.replace("/", "\\")
    if stored.startswith(("\\", "%")) or stored[1:2] == ":":
        return module_path
    return rf"Windows\System32\{module_path}"


@register_plugin
class SnmpExtensionAgent(WindowsPlugin):
    """Reports each ExtensionAgents pointer, resolved at the DLL its agent key names."""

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

    def run(self) -> list[Finding]:
        """Report each agent pointer, resolved at the DLL the SNMP service loads."""
        return [
            self.make_finding(
                path=hit.path,
                value=hit.value,
                access=hit.access,
                command="",
                resolve_target=self._agent_dll(hit.value),
            )
            for hit in read_targets(self.definition.targets, self.context)
        ]

    def _agent_dll(self, pointer: str) -> str:
        """Return the file the pointer's agent key names in Pathname, or empty."""
        agent = self._agent_key(pointer)
        pathname = agent.get("Pathname") if agent else None
        return _library_file(pathname) if isinstance(pathname, str) else ""

    def _agent_key(self, pointer: str) -> RegistryNode | None:
        """Open the HKLM key a pointer names, CurrentControlSet as the active set."""
        hive_name, _, key_path = pointer.partition("\\")
        hive_name = ascii_upper(hive_name)
        if hive_name not in _LOCAL_MACHINE_HIVES:
            return None
        control_set, _, below_control_set = key_path.partition("\\")
        if hive_name == "SYSTEM" and ascii_upper(control_set) == "CURRENTCONTROLSET":
            return self.context.control_set_key(below_control_set)
        return self.context.machine_key(hive_name, key_path)
