"""AppInit_DLLs: the DLLs loaded into every process that loads user32.dll."""

from __future__ import annotations

import re

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_WINDOWS_KEY = r"Microsoft\Windows NT\CurrentVersion\Windows"
_VIEW_KEYS: tuple[str, ...] = (_WINDOWS_KEY, rf"Wow6432Node\{_WINDOWS_KEY}")
_SPLIT_RE = re.compile(r"[,\s]+")


def _loader_switches(node: RegistryNode) -> str:
    """Summarise the switches that decide whether the DLL list is loaded."""
    parts: list[str] = []
    load = node.get("LoadAppInit_DLLs")
    if isinstance(load, int):
        label = f"LoadAppInit_DLLs={load}"
        if load == 0:
            label += " (INACTIVE)"
        parts.append(label)
    signed = node.get("RequireSignedAppInit_DLLs")
    if isinstance(signed, int):
        parts.append(f"RequireSignedAppInit_DLLs={signed}")
    return ", ".join(parts)


@register_plugin
class AppInitDlls(WindowsPlugin):
    """Reports each DLL listed in AppInit_DLLs with the switches that arm the list."""

    definition = CheckDefinition(
        id="appinit_dlls",
        technique="AppInit DLLs",
        mitre_id="T1546.010",
        description=(
            "AppInit_DLLs are loaded into every process that loads user32.dll. The "
            "mechanism is active only when LoadAppInit_DLLs is 1, and is disabled on "
            "Windows 8 and later when Secure Boot is on."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each DLL named in AppInit_DLLs, in both registry views."""
        findings: list[Finding] = []
        for key_path in _VIEW_KEYS:
            node = self.context.machine_key("SOFTWARE", key_path)
            if node is None:
                continue
            dll_list = registry_value_to_str(node.get("AppInit_DLLs"))
            if dll_list is None:
                continue
            switches = _loader_switches(node)
            findings.extend(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{key_path}\\AppInit_DLLs",
                    value=f"{dll_path} [{switches}]" if switches else dll_path,
                    access=AccessLevel.SYSTEM,
                    command=dll_path,
                )
                for dll_path in _SPLIT_RE.split(dll_list)
                if dll_path
            )
        return findings
