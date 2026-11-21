"""Post-detection resolution: file existence, hashing, signer, and classification."""

from __future__ import annotations

import dataclasses
import logging
import re
from dataclasses import dataclass

from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.paths import (
    expand_env_vars,
    image_relative_path,
    is_builtin,
    is_in_os_directory,
    is_lolbin,
    lolbin_names,
    names_environment_variable,
    parse_command,
)
from pyrsistencesniper.windows.signer import Signature, SignerExtractor

logger = logging.getLogger(__name__)

_LOLBIN = "Target is a living off the land binary abused to proxy execution"
_MISSING_TARGET = "Referenced binary was not found at the resolved path"
_UNSIGNED = "Binary carries no usable signature; compare its hash against known good"
_BAD_SIGNATURE = (
    "Binary carries a signature that does not verify against its content; "
    "it was altered after signing or the signature was copied onto it"
)
_OUTSIDE_OS = "Binary runs from outside the OS directories"

_PATH_LIKE_RE = re.compile(r"[\\/]|\.[A-Za-z0-9]{1,4}$")
_PROFILE_OWNER_RE = re.compile(r"^(?:HKU|Users)\\([^\\]+)\\", re.IGNORECASE)


def _is_path_like(value: str) -> bool:
    """Report whether a value can meaningfully be looked for on disk."""
    # Registry values are often CLSIDs, package names or flags, and a path that
    # still names a variable points nowhere. Recording a miss for one would
    # claim a binary was searched for and absent, which the scan never established.
    if not value or names_environment_variable(value):
        return False
    return bool(_PATH_LIKE_RE.search(value))


def _owner(finding_path: str) -> str:
    """Return the user a finding belongs to, read from its hive or profile path."""
    match = _PROFILE_OWNER_RE.match(finding_path)
    return match.group(1) if match else ""


@dataclass(frozen=True, slots=True)
class _FileFacts:
    """What the image says about one target, gathered once per path."""

    exists: bool | None
    sha256: str
    signer: str
    signature_invalid: bool
    is_lolbin: bool | None
    is_builtin: bool
    is_in_os_directory: bool


def _triage_notes(facts: _FileFacts, is_lolbin_entry: bool | None) -> str:
    """State the resolution facts a defender would otherwise derive by hand."""
    notes: list[str] = []
    if is_lolbin_entry:
        notes.append(_LOLBIN)
    if facts.exists is False:
        notes.append(_MISSING_TARGET)
    elif facts.exists is True:
        if facts.signature_invalid:
            notes.append(_BAD_SIGNATURE)
        elif not facts.signer:
            notes.append(_UNSIGNED)
        if not facts.is_in_os_directory:
            notes.append(_OUTSIDE_OS)
    return "; ".join(notes)


class WindowsResolver:
    """Post-detection enrichment of findings."""

    def __init__(self, filesystem: WindowsImage, has_files: bool = True) -> None:
        self._fs = filesystem
        self._has_files = has_files
        self._lolbins = lolbin_names()
        self._facts_by_path: dict[str, _FileFacts] = {}
        self._presence: dict[str, bool | None] = {}
        self._signer = SignerExtractor(filesystem)

    # One image is read once: findings repeat their targets, and each probe of
    # a mounted image is a filesystem round trip. A hive scanned on its own has
    # no files beside it, and a miss there would claim a search that never ran.
    def _exists(self, path: str) -> bool | None:
        """Report whether the image holds a file at this path, asking it once."""
        if not self._has_files:
            return None
        key = path.lower()
        if key not in self._presence:
            self._presence[key] = self._fs.exists(path)
        return self._presence[key]

    # The catalog index is built once per scan, so a check that needs a
    # signature asks here.
    def signature(self, windows_path: str) -> Signature:
        """Return who verifiably signed a file of the image."""
        return self._signer.extract(windows_path)

    def _select_target(self, finding: Finding, exe_path: str) -> str:
        """Pick the image path to inspect."""
        # Resolution describes the executable the value names. A plugin that
        # flags the artifact file itself says so via resolve_target. The named
        # executable is inspected even when absent, so a missing binary reports
        # NOT_FOUND.
        if finding.resolve_target:
            return image_relative_path(finding.resolve_target)

        candidates = [exe_path]
        if "\\" not in exe_path and "." in exe_path:
            candidates.append(f"Windows\\System32\\{exe_path}")
            candidates.append(f"Windows\\{exe_path}")

        for candidate in candidates:
            if candidate and self._exists(candidate):
                return candidate
        return exe_path

    def _facts(self, path: str) -> _FileFacts:
        """Inspect a target once and remember what the image said about it."""
        key = path.lower()
        if key not in self._facts_by_path:
            exists = self._exists(path) if _is_path_like(path) else None
            signature = self.signature(path) if exists else None
            self._facts_by_path[key] = _FileFacts(
                exists=exists,
                sha256=self._fs.sha256(path) if exists else "",
                signer=signature.signer if signature else "",
                signature_invalid=bool(signature and signature.invalid),
                is_lolbin=is_lolbin(path, self._lolbins),
                is_builtin=is_builtin(path),
                is_in_os_directory=is_in_os_directory(path),
            )
        return self._facts_by_path[key]

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        # The value is the command line unless the check named another, and a
        # per-user variable in it is expanded for the user the entry belongs to.
        command_line = finding.value if finding.command is None else finding.command
        command = parse_command(command_line)
        exe_path = image_relative_path(
            expand_env_vars(command.target or command_line, _owner(finding.path))
        )
        facts = self._facts(self._select_target(finding, exe_path))
        # A payload run through a LOLBin is the technique; classifying only
        # the payload would make adding an argument hide the launcher.
        runs_lolbin = facts.is_lolbin
        if runs_lolbin is False and command.launcher:
            runs_lolbin = is_lolbin(command.launcher, self._lolbins)
        return dataclasses.replace(
            finding,
            exists=facts.exists,
            sha256=facts.sha256,
            signer=facts.signer,
            is_builtin=facts.is_builtin,
            is_in_os_directory=facts.is_in_os_directory,
            launcher=command.launcher,
            is_lolbin=runs_lolbin,
            triage_notes=_triage_notes(facts, runs_lolbin),
        )
