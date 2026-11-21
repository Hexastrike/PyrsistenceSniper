"""Image File Execution Options and Silent Process Exit values that run a program."""

from __future__ import annotations

from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_IFEO_KEY = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_SILENT_PROCESS_EXIT_KEY = r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit"

# The Wow6432Node IFEO key is a volatile symbolic link onto the native key, so a
# collected hive normally carries no separate 32-bit store and this second path
# matches nothing. It stays: it costs one lookup, and an image that did capture
# the key would otherwise go unread. SilentProcessExit below has a real 32-bit
# store.
_IFEO_PATHS: tuple[str, ...] = (_IFEO_KEY, rf"Wow6432Node\{_IFEO_KEY}")
_SILENT_PROCESS_EXIT_PATHS: tuple[str, ...] = (
    _SILENT_PROCESS_EXIT_KEY,
    rf"Wow6432Node\{_SILENT_PROCESS_EXIT_KEY}",
)


def _values_below(
    tree: RegistryNode, value_name: str, relative_path: str = ""
) -> list[tuple[str, str]]:
    """Return (key path relative to the tree, value) for a value at any depth."""
    results: list[tuple[str, str]] = []
    for subkey_name, node in tree.children():
        subkey_path = (
            f"{relative_path}\\{subkey_name}" if relative_path else subkey_name
        )
        value = registry_value_to_str(node.get(value_name))
        if value is not None:
            results.append((subkey_path, value))
        results.extend(_values_below(node, value_name, subkey_path))
    return results


class _IfeoValue(WindowsPlugin):
    """Base for checks reporting one value wherever it sits below a set of keys."""

    key_paths: ClassVar[tuple[str, ...]]
    value_name: ClassVar[str]

    def run(self) -> list[Finding]:
        """Report the value at any depth below the keys, in every registry view."""
        findings: list[Finding] = []
        for key_path in self.key_paths:
            tree = self.context.machine_key("SOFTWARE", key_path)
            if tree is None:
                continue
            findings.extend(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{key_path}\\{subkey_path}\\{self.value_name}",
                    value=value,
                    access=AccessLevel.SYSTEM,
                )
                for subkey_path, value in _values_below(tree, self.value_name)
            )
        return findings


@register_plugin
class IfeoDebugger(_IfeoValue):
    """Reports every Debugger value below Image File Execution Options."""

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

    key_paths = _IFEO_PATHS
    value_name = "Debugger"


@register_plugin
class IfeoSilentProcessExit(_IfeoValue):
    """Reports every MonitorProcess value below SilentProcessExit."""

    definition = CheckDefinition(
        id="ifeo_silent_process_exit",
        technique="Silent Process Exit Monitor",
        mitre_id="T1546.012",
        description=(
            "A SilentProcessExit MonitorProcess value names a program started when the "
            "monitored process exits. A 32-bit process is configured through the "
            "Wow6432Node view."
        ),
    )

    key_paths = _SILENT_PROCESS_EXIT_PATHS
    value_name = "MonitorProcess"


@register_plugin
class IfeoVerifierDlls(_IfeoValue):
    """Reports every VerifierDlls value below Image File Execution Options."""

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

    key_paths = _IFEO_PATHS
    value_name = "VerifierDlls"
