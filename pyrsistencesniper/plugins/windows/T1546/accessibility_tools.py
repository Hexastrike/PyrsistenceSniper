"""Lock-screen accessibility binaries that differ from the ones Microsoft ships."""

from __future__ import annotations

import io
from pathlib import Path

import lief

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

# Each lock-screen accessibility binary, mapped to the OriginalFilename values
# Microsoft ships it under. Several tools carry an internal name that differs
# from their file name (utilman2.exe, ScreenMagnifier.exe, SR.exe), so each
# binary is compared against the names listed here.
_ACCESSIBILITY_TOOLS: dict[str, frozenset[str]] = {
    r"Windows\System32\sethc.exe": frozenset({"sethc.exe"}),
    r"Windows\System32\osk.exe": frozenset({"osk.exe"}),
    r"Windows\System32\Narrator.exe": frozenset({"narrator.exe", "sr.exe"}),
    r"Windows\System32\Magnify.exe": frozenset({"magnify.exe", "screenmagnifier.exe"}),
    r"Windows\System32\utilman.exe": frozenset({"utilman.exe", "utilman2.exe"}),
    r"Windows\System32\AtBroker.exe": frozenset({"atbroker.exe"}),
    r"Windows\System32\DisplaySwitch.exe": frozenset({"displayswitch.exe"}),
}

# Binaries Windows signs through the catalog store, which is how the
# accessibility tools are signed too. A reference carrying an embedded signature
# (kernel32.dll) resolves even when the collection omitted CatRoot, so it would
# prove nothing about the lookup these tools depend on.
_SIGNATURE_REFERENCES: tuple[str, ...] = (
    r"Windows\System32\winlogon.exe",
    r"Windows\System32\cmd.exe",
    r"Windows\System32\notepad.exe",
)
_CATALOG_STORE = r"Windows\System32\CatRoot"

# The parser holds a whole file in memory and the image chooses its size. The
# largest of these tools is under 2 MiB.
_MAX_TOOL_BYTES = 64 << 20


def _is_microsoft_signed(signer: str) -> bool:
    """Report whether a verified signer name is one of Microsoft's."""
    return signer.strip().casefold().startswith("microsoft")


def _original_filename(host_path: Path) -> str:
    """Return the OriginalFilename a PE records in its version resource."""
    # The content is handed over as a stream: lief opens a bytes argument as a
    # file name, which would let a file's content name a path on the host.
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
                    return str(entry.value).strip()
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
        collected_tools = [
            tool_path
            for tool_path in _ACCESSIBILITY_TOOLS
            if self.filesystem.exists(tool_path)
        ]
        if not collected_tools:
            return []

        # Without the catalog store every accessibility binary resolves to no
        # signer, so all seven would be reported on any collection that omitted
        # it. Losing the check there costs less than seven false positives, and
        # the loss is recorded so the report shows it.
        if not any(
            _is_microsoft_signed(self.context.signature(reference).signer)
            for reference in _SIGNATURE_REFERENCES
        ):
            references = ", ".join(
                reference.rpartition("\\")[2] for reference in _SIGNATURE_REFERENCES
            )
            record_artifact_failure(
                self.definition.id,
                _CATALOG_STORE,
                f"no catalog signature resolves for any of {references}, so the "
                f"{len(collected_tools)} accessibility binaries collected could "
                "not be compared with the originals",
            )
            return []

        findings: list[Finding] = []
        for tool_path in collected_tools:
            evidence = self._replacement_evidence(tool_path)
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

    def _replacement_evidence(self, tool_path: str) -> str:
        """Describe how a binary differs from the original, or return empty."""
        signer = self.context.signature(tool_path).signer
        if not _is_microsoft_signed(signer):
            return f"Not the Microsoft-signed original (signer: {signer or 'none'})"

        original_name = self._recorded_name(tool_path)
        if (
            original_name
            and original_name.casefold() not in _ACCESSIBILITY_TOOLS[tool_path]
        ):
            return (
                "Microsoft-signed binary planted under another name "
                f"(original filename: {original_name})"
            )
        return ""

    def _recorded_name(self, tool_path: str) -> str:
        """Return the name a tool records for itself, empty when it cannot be read."""
        host_path = self.filesystem.resolve(tool_path)
        if host_path is None:
            return ""
        # lief is a native parser with no documented exception set, so whatever
        # a crafted file makes it raise costs that file's verdict and is recorded.
        try:
            return _original_filename(host_path)
        except Exception as error:
            record_artifact_failure(self.definition.id, tool_path, error)
            return ""
