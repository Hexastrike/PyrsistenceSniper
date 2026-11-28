"""AppInit_DLLs: the DLLs loaded into every process that loads user32.dll."""

from __future__ import annotations

import re

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode

_WINDOWS_KEY = r"Microsoft\Windows NT\CurrentVersion\Windows"
_DLL_SEPARATORS_RE = re.compile("[ ,]+")
_UTF16_UNIT_BYTES = 2


def _reg_sz_string(data: bytes) -> str:
    """Return the string kernel32 reads from REG_SZ bytes, an odd last byte dropped."""
    whole_units = data[: len(data) - len(data) % _UTF16_UNIT_BYTES]
    return whole_units.decode("utf-16-le", "surrogatepass").partition("\0")[0]


def _listed_dlls(dll_list: object) -> list[str]:
    """Return the DLLs a REG_SZ list names, split at each space and comma."""
    if isinstance(dll_list, bytes):
        dll_list = _reg_sz_string(dll_list)
    if not isinstance(dll_list, str):
        return []
    return [dll_path for dll_path in _DLL_SEPARATORS_RE.split(dll_list) if dll_path]


def _load_switch(load: object) -> str:
    """Label the LoadAppInit_DLLs switch, which arms the list as a nonzero DWORD."""
    if load is None:
        return "LoadAppInit_DLLs unset (INACTIVE)"
    if isinstance(load, bytes):
        return "LoadAppInit_DLLs unreadable"
    if not isinstance(load, int):
        return "LoadAppInit_DLLs non-DWORD (INACTIVE)"
    if load == 0:
        return "LoadAppInit_DLLs=0 (INACTIVE)"
    return f"LoadAppInit_DLLs={load}"


def _loader_switches(node: RegistryNode) -> str:
    """Summarise the switches that decide whether and how kernel32 loads the list."""
    switches = _load_switch(node.get("LoadAppInit_DLLs"))
    signed = node.get("RequireSignedAppInit_DLLs")
    if isinstance(signed, int):
        switches += f", RequireSignedAppInit_DLLs={signed}"
    return switches


@register_plugin
class AppInitDlls(WindowsPlugin):
    """Reports each DLL listed in AppInit_DLLs with the switches that arm the list."""

    definition = CheckDefinition(
        id="appinit_dlls",
        technique="AppInit DLLs",
        mitre_id="T1546.010",
        description=(
            "AppInit_DLLs are loaded into every process that loads user32.dll. The "
            "mechanism is active only when LoadAppInit_DLLs is a nonzero DWORD, and is "
            "disabled on Windows 8 and later when Secure Boot is on."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each DLL named in AppInit_DLLs, in both registry views."""
        findings: list[Finding] = []
        for key_path in (_WINDOWS_KEY, rf"Wow6432Node\{_WINDOWS_KEY}"):
            node = self.context.machine_key("SOFTWARE", key_path)
            if node is None:
                continue
            switches = _loader_switches(node)
            findings.extend(
                self.make_finding(
                    path=rf"HKLM\SOFTWARE\{key_path}\AppInit_DLLs",
                    value=f"{dll_path} [{switches}]",
                    access=AccessLevel.SYSTEM,
                    command=dll_path,
                )
                for dll_path in _listed_dlls(node.get("AppInit_DLLs"))
            )
        return findings
