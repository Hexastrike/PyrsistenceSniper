"""Detection for the modules and commands the PAM configuration loads."""

from __future__ import annotations

import shlex
import string
from collections.abc import Iterable
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.files import Listings, expand, located
from pyrsistencesniper.linux.pam import stack_rules
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import byte_length, split_path

# The module directory of libpam's Debian build, then Red Hat's and SUSE's, then
# the plain one of other builds and Debian's fallback, each with /usr first.
_MODULE_DIRECTORIES = (
    "/usr/lib/*-linux-*/security",
    "/lib/*-linux-*/security",
    "/usr/lib64/security",
    "/lib64/security",
    "/usr/lib/security",
    "/lib/security",
)
_PATH_MAX = 4096
_MAX_NAME_PARTS = 32
_MAX_LOOKS = 1 << 16
_LOOKS_PER_FOLDER = 1

_ASCII_LOWER_CASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_EXEC_FLAGS_BEFORE_LINUX_PAM_1_5_2 = frozenset(
    {"debug", "stdout", "seteuid", "quiet", "expose_authtok"}
)
_EXEC_FLAGS = _EXEC_FLAGS_BEFORE_LINUX_PAM_1_5_2 | {"quiet_log"}
_EXEC_PAM_TYPES = {
    "auth": frozenset({"auth"}),
    "account": frozenset({"account"}),
    "password": frozenset({"password"}),
    "session": frozenset({"open_session", "close_session"}),
}


class _Library(NamedTuple):
    """A library a module name loads: the path libpam opens, and the file it reaches."""

    path: str
    real_path: str


class _Reach(NamedTuple):
    """A path a bare module name reached, and the module directory it started in."""

    directory: str
    path: str


def _last_part(path: str) -> str:
    """Return what follows the last slash of a path, the whole path without one."""
    return path.rpartition("/")[2]


def _names_a_folder(module: str) -> bool:
    """Report whether a module name ends at a folder, with a slash, . or .. last."""
    return _last_part(module) in ("", ".", "..")


def _bare_parts(module: str) -> tuple[str, ...] | None:
    """Return the parts a bare module name is looked up by, None for any other name."""
    if module.startswith("/") or _names_a_folder(module):
        return None
    return tuple(split_path(module))


def _spelled_path(module: str) -> str:
    """Return the path a bare name spells below its directory, others as written."""
    parts = _bare_parts(module)
    return module if parts is None else "/".join(parts)


class _ModuleLibraries:
    """The libraries of module names, the bare ones walked together part by part."""

    def __init__(self, filesystem: PosixImage, modules: Iterable[str]) -> None:
        self._filesystem = filesystem
        self._listings = Listings(_MAX_LOOKS)
        self._full_path_listings = Listings()
        self._parts = {
            module: parts
            for module in modules
            if (parts := _bare_parts(module)) is not None
        }
        names = list(
            dict.fromkeys(
                parts for parts in self._parts.values() if len(parts) <= _MAX_NAME_PARTS
            )
        )
        self._copies: dict[tuple[str, ...], tuple[_Reach, ...] | None] = dict.fromkeys(
            names, ()
        )
        directories = self._distinct(
            _Reach(directory, filesystem.resolve(directory))
            for pattern in _MODULE_DIRECTORIES
            for directory in expand(filesystem, pattern)
        )
        self._walk(names, 0, directories)

    def of(self, module: str) -> list[_Library] | None:
        """Return the libraries a module name loads, None for one beyond the limits."""
        if _names_a_folder(module):
            return []
        if module.startswith("/"):
            return self._of_full_path(module)
        copies = self._copies.get(self._parts[module])
        if copies is None:
            return None
        room = _PATH_MAX - len("/") - byte_length(module)
        return [
            _Library(f"{directory}/{module}", real_path)
            for directory, real_path in copies
            if byte_length(directory) < room
        ]

    def unloaded_target(self, module: str) -> str:
        """Return a full path the tree holds nothing at, empty for any other name."""
        if not module.startswith("/") or _names_a_folder(module):
            return ""
        if self._filesystem.is_file(module) or self._filesystem.is_dir(module):
            return ""
        return module

    def _of_full_path(self, module: str) -> list[_Library]:
        """Return the file a full path reaches as the kernel walks it, if it is one."""
        place = located(self._filesystem, module, listings=self._full_path_listings)
        if place is None or self._filesystem.is_file(place.resolved) is not True:
            return []
        return [_Library(module, self._filesystem.real_path(place.resolved))]

    def _walk(
        self, names: list[tuple[str, ...]], depth: int, reached: list[_Reach]
    ) -> None:
        """Walk each name one part on from the paths its earlier parts reached."""
        if self._listings.spent:
            self._copies.update(dict.fromkeys(names))
            return
        if not reached:
            return
        ahead: dict[str, list[tuple[str, ...]]] = {}
        for name in names:
            if depth < len(name):
                ahead.setdefault(name[depth], []).append(name)
            else:
                self._copies[name] = self._files(reached)
        steps = self._steps(reached, ahead)
        for part, group in ahead.items():
            self._walk(group, depth + 1, self._distinct(steps[part]))

    def _files(self, reached: list[_Reach]) -> tuple[_Reach, ...]:
        """Return the directory and real path of each file among the paths reached."""
        return tuple(
            _Reach(directory, self._filesystem.real_path(path))
            for directory, path in reached
            if self._filesystem.is_file(path)
        )

    def _steps(
        self, reached: list[_Reach], parts: Iterable[str]
    ) -> dict[str, list[_Reach]]:
        """Return the paths each part leads to from the paths reached."""
        steps: dict[str, list[_Reach]] = {part: [] for part in parts}
        for directory, path in reached:
            if ".." in steps and self._listings.is_directory(self._filesystem, path):
                parent = path.rpartition("/")[0] or "/"
                steps[".."].append(_Reach(directory, parent))
            entries = self._listings.names(self._filesystem, path)
            smaller = entries if len(entries) < len(steps) else steps
            if not self._listings.look(_LOOKS_PER_FOLDER + len(smaller)):
                break
            for part in smaller:
                if part in entries and part in steps and part != "..":
                    child = f"{path.rstrip('/')}/{part}"
                    reach = _Reach(directory, self._filesystem.resolve(child))
                    steps[part].append(reach)
        return steps

    def _distinct(self, reached: Iterable[_Reach]) -> list[_Reach]:
        """Keep the first directory that reaches each path, in directory order."""
        first: dict[str, _Reach] = {}
        for reach in reached:
            first.setdefault(self._filesystem.real_path(reach.path), reach)
        return list(first.values())


@register_plugin
class PamModule(LinuxPlugin):
    """Detects the modules the PAM configuration loads into every login."""

    definition = CheckDefinition(
        id="pam_module",
        technique="PAM Module",
        mitre_id="T1556.003",
        description=(
            "PAM loads this module into every program that authenticates through "
            "a stack naming it, where it sees passwords and decides who gets in."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each library the stacks load once, and each name found nowhere."""
        named: dict[str, str] = {}
        for file, rule in stack_rules(self.context, self.definition.id):
            named.setdefault(rule.module, file)
        lookup = _ModuleLibraries(self.filesystem, named)
        loaded: set[str] = set()
        unfound: set[str] = set()
        findings: list[Finding] = []
        for module, file in named.items():
            libraries = lookup.of(module)
            if not libraries:
                spelled = _spelled_path(module)
                if spelled in unfound:
                    continue
                unfound.add(spelled)
                if libraries is None:
                    ledger.record_artifact_failure(
                        self.definition.id,
                        file,
                        f"a PAM module name past {_MAX_NAME_PARTS} parts, or past "
                        f"{_MAX_LOOKS} looks at the module directories, was looked "
                        "up in no module directory",
                    )
                target = lookup.unloaded_target(module)
                findings.append(self._finding(file, module, target))
                continue
            description = self.definition.description
            if len(libraries) > 1:
                description += (
                    " Several module directories of this host hold this name, and "
                    "a program loads the copy its own libpam finds first."
                )
            for library in libraries:
                if library.real_path not in loaded:
                    loaded.add(library.real_path)
                    findings.append(
                        self._finding(file, module, library.path, description)
                    )
        return findings

    def _finding(
        self, file: str, module: str, library: str, description: str = ""
    ) -> Finding:
        """Create a module's row, inspected and dated as its library when named."""
        return self.make_finding(
            path=file,
            value=library or module,
            access=AccessLevel.ROOT,
            description=description,
            command="",
            resolve_target=library,
            time_evidence=(FileWriteTime(path=library or file),),
        )


def _command(
    arguments: list[str], flags: frozenset[str], pam_types: frozenset[str]
) -> tuple[str, ...]:
    """Return the words past pam_exec's options, none if a type= names another type."""
    named_types: set[str] = set()
    for index, word in enumerate(arguments):
        option = word.translate(_ASCII_LOWER_CASE)
        if not word.startswith("/") and (
            option in flags or option.startswith(("log=", "type="))
        ):
            if option.startswith("type="):
                named_types.add(word[len("type=") :])
            continue
        runs = bool(word) and len(named_types) <= 1 and named_types <= pam_types
        return tuple(arguments[index:]) if runs else ()
    return ()


@register_plugin
class PamExecCommand(LinuxPlugin):
    """Detects the commands PAM runs through pam_exec."""

    definition = CheckDefinition(
        id="pam_exec_command",
        technique="PAM Exec Command",
        mitre_id="T1556.003",
        description=(
            "pam_exec runs its command with the rights of the program using the "
            "stack, which is root for login, sshd and su, each time that stack "
            "is used."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each command a pam_exec line runs, labelled with its stack type."""
        findings: list[Finding] = []
        for file, rule in stack_rules(self.context, self.definition.id):
            if _last_part(rule.module) != "pam_exec.so":
                continue
            pam_types = _EXEC_PAM_TYPES[rule.kind]
            commands = dict.fromkeys(
                _command(rule.arguments, flags, pam_types)
                for flags in (_EXEC_FLAGS, _EXEC_FLAGS_BEFORE_LINUX_PAM_1_5_2)
            )
            findings.extend(
                self.make_finding(
                    path=f"{file} [{rule.kind}]",
                    value=" ".join(command),
                    access=AccessLevel.ROOT,
                    command=shlex.join(command),
                    time_evidence=(FileWriteTime(path=file),),
                )
                for command in commands
                if command
            )
        return findings
