"""Post-detection resolution on Linux: target, existence, hash and classification."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass

from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.linux.gtfobins import load_gtfobin_names
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.shell import parse_command

_LOLBIN = "Runs through a program on the GTFOBins list"
_MISSING_TARGET = "Referenced file was not found at the resolved path"
_OUTSIDE_OS = "File runs from outside the system directories"
_TEMPORARY = "File runs from a world-writable temporary directory"
_HIDDEN = "Path contains a hidden file or directory"

# Where the package manager installs programs. /usr/local and /opt are the
# administrator's, so a file there is not vouched for by being there.
_OS_DIRECTORIES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/libx32/",
)
_LOCAL_DIRECTORIES = ("/usr/local/",)
# Paths inside the image being classified. Nothing is created there.
_TEMPORARY_DIRECTORIES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")  # noqa: S108
# The order a login shell searches for a command given without a directory.
_SEARCH_PATH = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)
# GTFOBins lists python and php, and a host names them python3 and php8.2.
_VERSION_SUFFIX = re.compile(r"[0-9.]+$")


# A listed name counts where a shell would find the binary. /etc/cron.daily/dpkg
# is a script that shares its name with one.
def _is_listed(program: str, names: frozenset[str]) -> bool:
    """Report whether a program is a listed binary, with or without a version suffix."""
    directory, _, name = program.rpartition("/")
    if directory and directory not in _SEARCH_PATH:
        return False
    return name in names or _VERSION_SUFFIX.sub("", name) in names


def is_in_os_directory(image_path: str) -> bool:
    """Report whether a path lies where the package manager installs programs."""
    return image_path.startswith(_OS_DIRECTORIES) and not image_path.startswith(
        _LOCAL_DIRECTORIES
    )


@dataclass(frozen=True, slots=True)
class _FileFacts:
    """What the image says about one target, gathered once per path."""

    exists: bool | None
    sha256: str
    is_in_os_directory: bool
    notes: str


class LinuxResolver:
    """Post-detection enrichment of Linux findings."""

    def __init__(self, filesystem: PosixImage) -> None:
        self._fs = filesystem
        self._lolbins = load_gtfobin_names()
        self._facts_by_path: dict[str, _FileFacts] = {}

    def _runs_lolbin(self, target: str, launcher: str) -> bool | None:
        """Report whether the target or its launcher is listed, None without a list."""
        programs = [program for program in (target, launcher) if program]
        if self._lolbins is None or not programs:
            return None
        return any(_is_listed(program, self._lolbins) for program in programs)

    def _locate(self, target: str) -> str:
        """Return the image path a target names, searching PATH for a bare name."""
        if target.startswith("/") or "/" in target or not target:
            return target
        for directory in _SEARCH_PATH:
            candidate = f"{directory}/{target}"
            if self._fs.is_file(candidate):
                return candidate
        return target

    def _facts(self, path: str) -> _FileFacts:
        """Inspect a target once and remember what the image said about it."""
        if path not in self._facts_by_path:
            absolute = path.startswith("/")
            real = self._fs.resolve(path) if absolute else path
            exists = self._fs.is_file(path) if absolute else None
            in_os_directory = is_in_os_directory(real)
            notes: list[str] = []
            if exists is False:
                notes.append(_MISSING_TARGET)
            if absolute and real.startswith(_TEMPORARY_DIRECTORIES):
                notes.append(_TEMPORARY)
            elif exists and not in_os_directory:
                notes.append(_OUTSIDE_OS)
            if absolute and any(part.startswith(".") for part in real.split("/")):
                notes.append(_HIDDEN)
            self._facts_by_path[path] = _FileFacts(
                exists=exists,
                sha256=self._fs.sha256(path) if exists else "",
                is_in_os_directory=in_os_directory,
                notes="; ".join(notes),
            )
        return self._facts_by_path[path]

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        # Resolution describes the program that runs. A check whose value is not
        # the command line names one, or says that nothing is executed, and a
        # check that flags the artifact file itself says so in resolve_target.
        command_line = finding.value if finding.command is None else finding.command
        command = parse_command(command_line)
        target = self._locate(finding.resolve_target or command.target)
        facts = self._facts(target)
        runs_lolbin = self._runs_lolbin(target, command.launcher)
        notes = [_LOLBIN] if runs_lolbin else []
        if facts.notes:
            notes.append(facts.notes)
        return dataclasses.replace(
            finding,
            exists=facts.exists,
            sha256=facts.sha256,
            is_in_os_directory=facts.is_in_os_directory if target else None,
            launcher=command.launcher,
            is_lolbin=runs_lolbin,
            triage_notes="; ".join(notes),
        )
