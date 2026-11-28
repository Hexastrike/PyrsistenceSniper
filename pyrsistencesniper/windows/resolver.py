"""Post-detection resolution: file existence, hashing, signer, and classification."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass

from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.paths import (
    ascii_upper,
    expand_command_line,
    image_relative_path,
    is_builtin,
    is_in_os_directory,
    is_lolbin,
    lolbin_names,
    names_environment_variable,
    parse_command,
    path_drive,
)
from pyrsistencesniper.windows.signer import Signature, SignerExtractor

_PATH_LIKE_RE = re.compile(r"[\\/]|\.[A-Za-z0-9]{1,4}[. ]*$")
_PROFILE_OWNER_RE = re.compile(r"^(?:HKU|Users)\\([^\\]+)\\", re.IGNORECASE)


def _is_path_like(path: str) -> bool:
    """Report whether an expanded target, read past any drive, looks like a file."""
    if not path or names_environment_variable(path):
        return False
    drive = path_drive(path)
    past_drive = path.partition(drive)[2].lstrip("\\") if drive else path
    return bool(_PATH_LIKE_RE.search(past_drive))


def _is_bare_file_name(target: str) -> bool:
    """Report whether a target names a file with an extension and no folder."""
    name = target[2:] if target[1:2] == ":" else target
    return "." in name and not any(separator in name for separator in "\\/")


def _owner(finding_path: str) -> str:
    """Return the user a finding belongs to, read from its hive or profile path."""
    match = _PROFILE_OWNER_RE.match(finding_path)
    return match.group(1) if match else ""


@dataclass(frozen=True, slots=True)
class _FileFacts:
    """What the image and the name of a path tell about the file there."""

    exists: bool | None
    sha256: str
    signature: Signature
    is_lolbin: bool | None
    is_builtin: bool
    is_in_os_directory: bool


def _triage_notes(facts: _FileFacts, runs_lolbin: bool | None) -> str:
    """State the resolution facts a defender would otherwise derive by hand."""
    notes: list[str] = []
    if runs_lolbin:
        notes.append(
            "Runs through a living off the land binary abused to proxy execution"
        )
    if facts.exists is False:
        notes.append("Referenced binary was not found at the resolved path")
    elif facts.exists:
        if facts.signature.invalid:
            notes.append(
                "Binary carries a signature that does not verify against its content; "
                "it was altered after signing or the signature was copied onto it"
            )
        elif not facts.signature.signer:
            notes.append(
                "Binary carries no usable signature; "
                "compare its hash against known good"
            )
        if not facts.is_in_os_directory:
            notes.append("Binary runs from outside System32 and SysWOW64")
    return "; ".join(notes)


class WindowsResolver:
    """Fill findings from the files of a Windows image and name who signed a file."""

    def __init__(self, filesystem: WindowsImage, has_files: bool = True) -> None:
        self._filesystem = filesystem
        self._has_files = has_files
        self._lolbins = lolbin_names()
        self._signer = SignerExtractor(filesystem)
        self._exists_by_path: dict[str, bool | None] = {}
        self._facts_by_path: dict[str, _FileFacts] = {}

    def _exists(self, path: str) -> bool | None:
        """Report whether the image holds a file at a path, None when unknown."""
        if not self._has_files:
            return None
        key = ascii_upper(path)
        if key not in self._exists_by_path:
            self._exists_by_path[key] = self._filesystem.exists(path)
        return self._exists_by_path[key]

    def signature(self, windows_path: str) -> Signature:
        """Return who signed an image file, by its verified signature or a catalog."""
        return self._signer.extract(windows_path)

    def _target_path(self, target: str) -> str:
        """Return a target's path, a bare name sought in System32, System, Windows."""
        path = image_relative_path(target)
        if _is_bare_file_name(target):
            for directory in (r"Windows\System32", r"Windows\System", "Windows"):
                candidate = f"{directory}\\{path}"
                if self._exists(candidate):
                    return candidate
        return path

    def _facts(self, path: str) -> _FileFacts:
        """Inspect the file at an image path once and remember what the image said."""
        key = ascii_upper(path)
        if key not in self._facts_by_path:
            exists = self._exists(path) if _is_path_like(path) else None
            self._facts_by_path[key] = _FileFacts(
                exists=exists,
                sha256=self._filesystem.sha256(path) if exists else "",
                signature=self.signature(path) if exists else Signature(),
                is_lolbin=is_lolbin(path, self._lolbins),
                is_builtin=is_builtin(path),
                is_in_os_directory=is_in_os_directory(path),
            )
        return self._facts_by_path[key]

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        command_line = expand_command_line(finding.command_line, _owner(finding.path))
        command = parse_command(command_line)
        path = self._target_path(
            finding.resolve_target or command.target or command_line
        )
        facts = self._facts(path)
        runs_lolbin = facts.is_lolbin
        if runs_lolbin is False and command.launcher:
            runs_lolbin = is_lolbin(command.launcher, self._lolbins)
        return dataclasses.replace(
            finding,
            exists=facts.exists,
            sha256=facts.sha256,
            signer=facts.signature.signer,
            is_builtin=facts.is_builtin,
            is_in_os_directory=facts.is_in_os_directory,
            launcher=command.launcher,
            is_lolbin=runs_lolbin,
            triage_notes=_triage_notes(facts, runs_lolbin),
        )
