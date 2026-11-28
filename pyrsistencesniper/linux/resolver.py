"""Post-detection resolution on Linux: target, existence, hash and classification."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass

from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.linux.gtfobins import load_gtfobin_names
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.shell import parse_command

_PACKAGE_DIRECTORIES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/libx32/",
)
_ADMINISTRATOR_DIRECTORY = "/usr/local/"
_TEMPORARY_DIRECTORIES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")  # noqa: S108
_LOGIN_SHELL_PATH = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)


def _is_in_os_directory(path: str) -> bool:
    """Report whether a path lies where the package manager installs programs."""
    in_package_directory = path.startswith(_PACKAGE_DIRECTORIES)
    return in_package_directory and not path.startswith(_ADMINISTRATOR_DIRECTORY)


@dataclass(frozen=True, slots=True)
class _FileFacts:
    """What the image says about one target file, gathered once per path."""

    exists: bool | None = None
    sha256: str = ""
    is_in_os_directory: bool | None = None
    notes: tuple[str, ...] = ()


class LinuxResolver:
    """Fill Linux findings from the image, inspecting each target file once."""

    def __init__(self, filesystem: PosixImage) -> None:
        self._filesystem = filesystem
        self._gtfobin_names = load_gtfobin_names()
        self._facts_by_path: dict[str, _FileFacts] = {}
        self._search_directories = frozenset(map(filesystem.resolve, _LOGIN_SHELL_PATH))

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding filled from its resolve_target or the program it runs."""
        command = parse_command(finding.command_line)
        target = self._locate(finding.resolve_target or command.target)
        facts = self._facts(target)
        runs_lolbin = self._runs_lolbin(target, command.launcher)
        notes = list(facts.notes)
        if runs_lolbin:
            notes.insert(0, "Runs through a program on the GTFOBins list")
        return dataclasses.replace(
            finding,
            exists=facts.exists,
            sha256=facts.sha256,
            is_in_os_directory=facts.is_in_os_directory,
            launcher=command.launcher,
            is_lolbin=runs_lolbin,
            triage_notes="; ".join(notes),
        )

    def _locate(self, target: str) -> str:
        """Return the image path a target names, searching PATH for a bare name."""
        if not target or "/" in target:
            return target
        for directory in _LOGIN_SHELL_PATH:
            candidate = f"{directory}/{target}"
            if self._filesystem.is_file(candidate):
                return candidate
        return target

    def _facts(self, path: str) -> _FileFacts:
        """Return what the image says about a target path, inspecting each path once."""
        facts = self._facts_by_path.get(path)
        if facts is None:
            facts = self._facts_by_path[path] = self._inspect(path)
        return facts

    def _inspect(self, path: str) -> _FileFacts:
        """Return what the image says about the file an absolute target path names."""
        if not path.startswith("/"):
            return _FileFacts()
        real = self._filesystem.resolve(path)
        exists = self._filesystem.is_file(path)
        in_os_directory = _is_in_os_directory(real)
        notes: list[str] = []
        if exists is False:
            notes.append("Referenced file was not found at the resolved path")
        if real.startswith(_TEMPORARY_DIRECTORIES):
            notes.append("File runs from a world-writable temporary directory")
        elif exists and not in_os_directory:
            notes.append("File runs from outside the system directories")
        if any(part.startswith(".") for part in real.split("/")):
            notes.append("Path contains a hidden file or directory")
        return _FileFacts(
            exists=exists,
            sha256=self._filesystem.sha256(path) if exists else "",
            is_in_os_directory=in_os_directory,
            notes=tuple(notes),
        )

    def _runs_lolbin(self, target: str, launcher: str) -> bool | None:
        """Report whether the target or its launcher is listed, None without a list."""
        programs = [program for program in (target, launcher) if program]
        if self._gtfobin_names is None or not programs:
            return None
        return any(
            self._is_listed(program, self._gtfobin_names) for program in programs
        )

    def _is_listed(self, program: str, names: frozenset[str]) -> bool:
        """Report whether a program a login shell finds is listed, version aside."""
        directory, separator, name = program.rpartition("/")
        in_search_path = (
            program.startswith("/")
            and self._filesystem.resolve(directory) in self._search_directories
        )
        if separator and not in_search_path:
            return False
        return name in names or name.rstrip("0123456789.") in names
