"""Lock-screen accessibility binaries that differ from the ones Microsoft ships."""

from __future__ import annotations

import io
from pathlib import Path

import lief

from pyrsistencesniper.core.filesystem import read_bounded, safe_is_file
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_SYSTEM32 = "Windows\\System32"
_SHIPPED_ORIGINAL_FILENAMES: dict[str, frozenset[str]] = {
    f"{_SYSTEM32}\\sethc.exe": frozenset({"sethc.exe"}),
    f"{_SYSTEM32}\\osk.exe": frozenset({"osk.exe"}),
    f"{_SYSTEM32}\\Narrator.exe": frozenset({"narrator.exe", "sr.exe"}),
    f"{_SYSTEM32}\\Magnify.exe": frozenset({"magnify.exe", "screenmagnifier.exe"}),
    f"{_SYSTEM32}\\utilman.exe": frozenset({"utilman.exe", "utilman2.exe"}),
    f"{_SYSTEM32}\\AtBroker.exe": frozenset({"atbroker.exe"}),
    f"{_SYSTEM32}\\DisplaySwitch.exe": frozenset({"displayswitch.exe"}),
}
_CATALOG_SIGNED_REFERENCES: tuple[str, ...] = ("winlogon.exe", "cmd.exe", "notepad.exe")
_MAX_TOOL_BYTES = 64 << 20


def _is_microsoft_signed(signer: str) -> bool:
    """Report whether a verified signer name is one of Microsoft's."""
    return signer.strip().casefold().startswith("microsoft")


def _original_filename(host_path: Path) -> str:
    """Return the OriginalFilename a PE records in its version resource, else empty."""
    # lief opens bytes that spell a path as that file, so content goes in as a stream.
    binary = lief.PE.parse(io.BytesIO(read_bounded(host_path, _MAX_TOOL_BYTES)))
    manager = None if binary is None else binary.resources_manager
    if not isinstance(manager, lief.PE.ResourcesManager):
        return ""
    for version in manager.version:
        string_file_info = version.string_file_info
        if string_file_info is None:
            continue
        for string_table in string_file_info.children:
            for entry in string_table.entries:
                if entry.key.casefold() == "originalfilename":
                    return entry.value.strip()
    return ""


@register_plugin
class AccessibilityTools(WindowsPlugin):
    """Reports lock-screen accessibility binaries replaced by another program."""

    definition = CheckDefinition(
        id="accessibility_tools",
        technique="Accessibility Features Backdoor",
        mitre_id="T1546.008",
        description=(
            "Accessibility tools such as sethc.exe, osk.exe and utilman.exe run at the "
            "lock screen before authentication, as SYSTEM. A binary that is not the "
            "Microsoft-signed original, or that is signed but identifies itself as a "
            "different program, has been replaced."
        ),
    )

    def run(self) -> list[Finding]:
        """Report accessibility binaries that differ from the ones Microsoft ships."""
        collected = self._collected_tools()
        if not collected:
            return []
        if not self._catalog_signatures_resolve():
            record_artifact_failure(
                self.definition.id,
                f"{_SYSTEM32}\\CatRoot",
                "no catalog signature resolves for any of "
                f"{', '.join(_CATALOG_SIGNED_REFERENCES)}, so the check skipped the "
                f"{len(collected)} accessibility binaries collected",
            )
            return []
        findings: list[Finding] = []
        for tool_path, host_path in collected.items():
            evidence = self._replacement_evidence(tool_path, host_path)
            if evidence:
                findings.append(
                    self.make_finding(
                        path=tool_path,
                        value=evidence,
                        access=AccessLevel.SYSTEM,
                        resolve_target=tool_path,
                    )
                )
        return findings

    def _collected_tools(self) -> dict[str, Path]:
        """Map each accessibility binary the image holds to its host path."""
        collected: dict[str, Path] = {}
        for tool_path in _SHIPPED_ORIGINAL_FILENAMES:
            host_path = self.filesystem.resolve(tool_path)
            if host_path is not None and safe_is_file(host_path):
                collected[tool_path] = host_path
        return collected

    def _catalog_signatures_resolve(self) -> bool:
        """Report whether a binary signed in the catalog store alone names Microsoft."""
        return any(
            _is_microsoft_signed(
                self.context.signature(f"{_SYSTEM32}\\{reference}").signer
            )
            for reference in _CATALOG_SIGNED_REFERENCES
        )

    def _replacement_evidence(self, tool_path: str, host_path: Path) -> str:
        """Describe how a binary differs from the original, or return empty."""
        signer = self.context.signature(tool_path).signer
        if not _is_microsoft_signed(signer):
            return f"Not the Microsoft-signed original (signer: {signer or 'none'})"
        original_name = self._recorded_name(tool_path, host_path)
        shipped_names = _SHIPPED_ORIGINAL_FILENAMES[tool_path]
        if not original_name or original_name.casefold() in shipped_names:
            return ""
        return (
            "Microsoft-signed binary planted under another name "
            f"(original filename: {original_name})"
        )

    def _recorded_name(self, tool_path: str, host_path: Path) -> str:
        """Return the name a tool records, read or parse errors recorded as failures."""
        try:
            return _original_filename(host_path)
        except Exception as error:
            record_artifact_failure(self.definition.id, tool_path, error)
            return ""
