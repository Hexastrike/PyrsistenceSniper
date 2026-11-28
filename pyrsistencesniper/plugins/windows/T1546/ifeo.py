"""IFEO and Silent Process Exit values that start a program or load a DLL."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_IFEO_KEY = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_SILENT_PROCESS_EXIT_KEY = r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
_IFEO_KEYS: tuple[str, ...] = (_IFEO_KEY, rf"Wow6432Node\{_IFEO_KEY}")
_VERIFIER_DLL_SEPARATORS_RE = re.compile("[ \t]+")


def _values_below(
    key: RegistryNode, report_path: str, value_name: str
) -> Iterator[tuple[str, object]]:
    """Yield the path and data of a named value in every subkey below a key."""
    for subkey_name, subkey in key.children():
        subkey_path = rf"{report_path}\{subkey_name}"
        raw_value = subkey.get(value_name)
        if raw_value is not None:
            yield rf"{subkey_path}\{value_name}", raw_value
        yield from _values_below(subkey, subkey_path, value_name)


class _IfeoValue(WindowsPlugin):
    """Base for checks reporting a named value wherever it sits below a set of keys."""

    key_paths: ClassVar[tuple[str, ...]]
    value_name: ClassVar[str]

    def run(self) -> list[Finding]:
        """Report the value in every subkey below each key, at any depth."""
        findings: list[Finding] = []
        for key_path in self.key_paths:
            key = self.context.machine_key("SOFTWARE", key_path)
            if key is None:
                continue
            report_path = rf"HKLM\SOFTWARE\{key_path}"
            for path, raw_value in _values_below(key, report_path, self.value_name):
                findings.extend(self._value_findings(path, raw_value))
        return findings

    def _value_findings(self, path: str, raw_value: object) -> list[Finding]:
        """Report the value's text as one row, a blank value as none."""
        text = registry_value_to_str(raw_value)
        if text is None:
            return []
        return [self.make_finding(path=path, value=text, access=AccessLevel.SYSTEM)]


@register_plugin
class IfeoDebugger(_IfeoValue):
    """Reports every Debugger value below the IFEO key, in both views."""

    definition = CheckDefinition(
        id="ifeo_debugger",
        technique="Image File Execution Options Debugger",
        mitre_id="T1546.012",
        description=(
            "An IFEO Debugger value makes Windows start the named debugger in place of "
            "the target executable. With UseFilter set, the Debugger sits in a named "
            "filter subkey below the image key."
        ),
    )

    key_paths = _IFEO_KEYS
    value_name = "Debugger"


@register_plugin
class IfeoSilentProcessExit(_IfeoValue):
    """Reports every MonitorProcess value below SilentProcessExit, in both views."""

    definition = CheckDefinition(
        id="ifeo_silent_process_exit",
        technique="Silent Process Exit Monitor",
        mitre_id="T1546.012",
        description=(
            "A SilentProcessExit MonitorProcess value names a program Windows starts "
            "when the monitored process exits. It runs when the key's ReportingMode "
            "has bit 0x1 and the image's IFEO GlobalFlag has 0x200. A 32-bit process "
            "is configured through the Wow6432Node view."
        ),
    )

    key_paths = (_SILENT_PROCESS_EXIT_KEY, rf"Wow6432Node\{_SILENT_PROCESS_EXIT_KEY}")
    value_name = "MonitorProcess"


@register_plugin
class IfeoVerifierDlls(_IfeoValue):
    """Reports every DLL that VerifierDlls lists below the IFEO key, in both views."""

    definition = CheckDefinition(
        id="ifeo_delegated_ntdll",
        technique="IFEO Verifier DLLs",
        mitre_id="T1546.012",
        description=(
            "VerifierDlls under an IFEO image key names DLLs loaded into that process "
            "at startup. It is armed by GlobalFlag 0x100 (Application Verifier), which "
            "the loader accepts as either a DWORD or a string."
        ),
    )

    key_paths = _IFEO_KEYS
    value_name = "VerifierDlls"

    def _value_findings(self, path: str, raw_value: object) -> list[Finding]:
        """Report each DLL a string lists, split at spaces and tabs as ntdll does."""
        if not isinstance(raw_value, str):
            return super()._value_findings(path, raw_value)
        return [
            self.make_finding(path=path, value=dll, access=AccessLevel.SYSTEM)
            for dll in _VERIFIER_DLL_SEPARATORS_RE.split(raw_value.strip())
            if dll
        ]
