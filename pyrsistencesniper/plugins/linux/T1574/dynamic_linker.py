"""Detection for libraries the dynamic linker is told to load into programs."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget, access_for, read_targets
from pyrsistencesniper.linux.files import Listings, expand
from pyrsistencesniper.linux.pam import Rule, pam_env_assignments, stack_rules
from pyrsistencesniper.linux.ssh_config import read_settings, words
from pyrsistencesniper.linux.systemd import (
    SYSTEM_UNIT_DIRECTORIES,
    Directive,
    environment_assignments,
    is_drop_in_file,
    parse_unit,
    unquoted_words,
)
from pyrsistencesniper.linux.units import UnitLoader
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import split_path

_LIBRARY_LIST_SEPARATORS = {
    "LD_PRELOAD": re.compile("[ :]+"),
    "LD_AUDIT": re.compile(":+"),
}
_LINKER_VARIABLES = frozenset(_LIBRARY_LIST_SEPARATORS)

_PRELOAD_NAME_ENDS = (b" ", b"\t", b"\n", b":")
_PRELOAD_FILE_SEPARATORS = re.compile(rb"[ \t\n:]+")

_SWITCH_DEFAULTS = {"readenv": "1", "user_readenv": "0"}
_DAEMON_WORKING_DIRECTORY = "/"
_C_LOCALE_SPACES = " \t\n\v\f\r"

_CONFIGURATION_ROOTS = ("/etc", "/run", "/usr/local/lib", "/usr/lib")
_MANAGER_ENVIRONMENT_KEYS = ("DefaultEnvironment", "ManagerEnvironment")
_UNIT_ENVIRONMENT_KEYS = ("Environment", "EnvironmentFile", "UnsetEnvironment")

_SURROGATE = re.compile(r"[\ud800-\udfff]")

_DAEMON_CONFIG = "/etc/ssh/sshd_config"
_LONGEST_SSH_PATTERN = 1022

_PATTERN_PIECE = re.compile(r"\\?(?s:.)")
_ESCAPED_STAND_IN = "\0"

_MAX_SETTINGS_BYTES = 1 << 20
# Looking a path up in the tree takes time in the square of its parts.
_MAX_PATH_PARTS = 32
_MAX_UNIT_PATTERNS = 1024
_MAX_UNIT_WILDCARD_PATTERNS = 16
_MAX_UNIT_PATTERN_LOOKS = 1 << 12
_MAX_PAM_ENV_FILES = 16
_PATH_TOO_DEEP = (
    f"names a path of more than {_MAX_PATH_PARTS} parts, which was left unread"
)

_Reader = Callable[[str], Iterable[tuple[str, str]]]


class _Source(NamedTuple):
    """One settings file: where it lies, whose access it gives and who reads it."""

    path: str
    access: AccessLevel
    reader: _Reader
    description: str = ""
    variables_taken: frozenset[str] = _LINKER_VARIABLES


def _libraries(variable: str, value: str) -> list[str]:
    """Return the libraries a variable's value names, split as ld.so splits it."""
    return [name for name in _LIBRARY_LIST_SEPARATORS[variable].split(value) if name]


def _preloads(text: str, reader: _Reader) -> Iterator[tuple[str, str]]:
    """Yield the variable and library of every preload a reader finds in a file."""
    for variable, value in reader(text):
        if variable in _LINKER_VARIABLES:
            for library in _libraries(variable, value):
                yield variable, library


def _blanked_as_ld_so(content: bytes) -> bytes:
    """Return a preload file with each # run blanked by ld.so's count of bytes left."""
    blanked = bytearray(content)
    left = len(blanked)
    start = 0
    while left:
        # ld.so searches from the start of the file within the bytes still left.
        mark = blanked.find(b"#", start, left)
        if mark < 0:
            break
        left -= mark
        while True:
            blanked[mark] = ord(" ")
            left -= 1
            mark += 1
            if not left or blanked[mark] == ord("\n"):
                break
        start = mark
    return bytes(blanked)


def _preload_file_libraries(content: bytes) -> list[str]:
    """Return the libraries ld.so preloads from /etc/ld.so.preload, cut at a NUL."""
    if not content:
        return []
    listed = _blanked_as_ld_so(content)
    if listed.endswith(_PRELOAD_NAME_ENDS):
        head, tail = listed, b""
    else:
        cut = max(listed.rfind(end) for end in _PRELOAD_NAME_ENDS) + 1
        head, tail = listed[:cut], listed[cut:]
    names = _PRELOAD_FILE_SEPARATORS.split(head.partition(b"\0")[0])
    names.append(tail.partition(b"\0")[0])
    return [name.decode("utf-8", "backslashreplace") for name in names if name]


def _switched_on(value: str) -> bool:
    """Report whether atoi makes a switch value a number other than 0 on some build."""
    number = value.lstrip(_C_LOCALE_SPACES)
    digits = number[1:] if number.startswith(("+", "-")) else number
    return "1" <= digits.lstrip("0")[:1] <= "9"


def _pam_env_options(arguments: list[str]) -> dict[str, str]:
    """Return the last value of each pam_env option, an empty file name passed over."""
    options = {**_SWITCH_DEFAULTS, "user_envfile": ".pam_environment"}
    for argument in arguments:
        option, equals, value = argument.partition("=")
        if equals and (value or option in _SWITCH_DEFAULTS):
            options[option] = value
    return options


def _pam_env_names(arguments: list[str]) -> list[tuple[str, bool]]:
    """Return the files a pam_env line adds, each with whether it lies below a home."""
    options = _pam_env_options(arguments)
    option_files = [options.get("conffile", "")]
    if _switched_on(options["readenv"]):
        option_files.append(options.get("envfile", ""))
    names = [
        (_DAEMON_WORKING_DIRECTORY + path.lstrip("/"), False)
        for path in option_files
        if path
    ]
    if _switched_on(options["user_readenv"]):
        names.append((options["user_envfile"], True))
    return names


def _runs_pam_env_with_files(rule: Rule) -> bool:
    """Report whether a rule runs pam_env for auth or session, where it reads files."""
    return (
        rule.kind in ("auth", "session")
        and rule.module.rpartition("/")[2] == "pam_env.so"
    )


def _listed_assignments(assignments: str) -> Iterator[tuple[str, str]]:
    """Yield the variable and value of each UTF-8 assignment of a systemd list."""
    for word in unquoted_words(assignments):
        if word is None:
            return
        variable, equals, value = word.partition("=")
        if equals and variable in _LINKER_VARIABLES and not _SURROGATE.search(word):
            yield variable, value


def _unset_words(settings: Iterable[Directive]) -> set[str]:
    """Return the names and assignments the UnsetEnvironment= settings remove."""
    removed: set[str] = set()
    for setting in settings:
        for word in unquoted_words(setting.value):
            if word is None:
                break
            removed.add(word)
    return removed


def _assignments_in_force(
    settings: Iterable[Directive], unset: set[str]
) -> list[tuple[Directive, str, str]]:
    """Return each linker variable's last assignment that no unset word removes."""
    last: dict[str, tuple[Directive, str]] = {}
    for setting in settings:
        for variable, value in _listed_assignments(setting.value):
            last[variable] = (setting, value)
    return [
        (setting, variable, value)
        for variable, (setting, value) in last.items()
        if variable not in unset and f"{variable}={value}" not in unset
    ]


def _environment_settings(settings: list[Directive]) -> list[Directive]:
    """Return the environment settings of a [Service] section."""
    return [
        setting
        for setting in settings
        if setting.section == "Service" and setting.key in _UNIT_ENVIRONMENT_KEYS
    ]


def _settings_in_force(
    settings: Iterable[Directive], keys: tuple[str, ...]
) -> dict[str, list[Directive]]:
    """Return the settings of each key that stand after the resets empty values make."""
    in_force: dict[str, list[Directive]] = {key: [] for key in keys}
    for setting in settings:
        stated = in_force[setting.key]
        if setting.value:
            stated.append(setting)
        else:
            stated.clear()
    return in_force


def _manager_settings(text: str, path: str) -> list[Directive]:
    """Return the environment settings of the [Manager] section of a manager file."""
    return [
        setting
        for setting in parse_unit(text, path)
        if setting.section == "Manager" and setting.key in _MANAGER_ENVIRONMENT_KEYS
    ]


def _systemd_assignments(text: str) -> Iterator[tuple[str, str]]:
    """Yield each key and value systemd reads, up to a NUL as old releases do."""
    return environment_assignments(text.partition("\0")[0])


def _sshd_assignments(text: str) -> Iterator[tuple[str, str]]:
    """Yield the name and value of each line sshd takes from an environment file."""
    for line in text.split("\n"):
        c_string = line.partition("\0")[0]
        name, equals, value = c_string.lstrip(" \t").partition("=")
        if equals and not name.startswith("#"):
            yield name, value


def _in_pattern_list(name: str, patterns: str) -> bool:
    """Report if sshd's pattern list takes a name, which a ! or long pattern refuses."""
    every_length = (1 << (len(name) + 1)) - 1
    ends_with: dict[str, int] = {}
    for index, character in enumerate(name):
        ends_with[character] = ends_with.get(character, 0) | (1 << (index + 1))
    taken = False
    for written in patterns.split(","):
        negated = written.startswith("!")
        pattern = written[negated:]
        if len(pattern) > _LONGEST_SSH_PATTERN:
            return False
        matched_lengths = 1
        for mark in pattern:
            if mark == "*":
                shortest = matched_lengths & -matched_lengths
                matched_lengths = every_length & -shortest
            elif mark == "?":
                matched_lengths = (matched_lengths << 1) & every_length
            else:
                matched_lengths = (matched_lengths << 1) & ends_with.get(mark, 0)
        if (matched_lengths >> len(name)) & 1:
            if negated:
                return False
            taken = True
    return taken


def _permitted(value: str) -> frozenset[str]:
    """Return the variables a PermitUserEnvironment value lets an sshd release take."""
    # Releases before 7.8 take yes in any case, later ones in lower case alone.
    if value.lower() == "yes":
        return _LINKER_VARIABLES
    return frozenset(
        variable for variable in _LINKER_VARIABLES if _in_pattern_list(variable, value)
    )


def _applies_at_start(block: str) -> bool:
    """Report whether sshd applies the settings of a block when it starts."""
    if not block:
        return True
    keyword, _, criteria = block.partition(" ")
    if keyword.lower() != "match":
        return False
    return tuple(word.lower() for word in words(criteria)) == ("all",)


def _is_too_deep(path: str) -> bool:
    """Report whether a path has more parts than a named file may have."""
    return len(split_path(path)) > _MAX_PATH_PARTS


def _in_home(home: str, relative_path: str) -> str:
    """Return the image path of a file below a home folder."""
    return f"{home.rstrip('/')}/{relative_path}"


def _member_end(marks: str, index: int) -> int:
    """Return the place past the member, class or range of a set starting at a place."""
    if marks.startswith("[:", index):
        colon = marks.find(":", index + 2)
        if colon >= 0 and marks.startswith(":]", colon):
            return colon + 2
    end = index + 1
    high = marks[end + 1 : end + 2]
    if marks.startswith("-", end) and high not in ("", "]"):
        return end + 2
    return end


def _set_end(marks: str, first_member: int) -> int:
    """Return the place past the bracket set whose first member starts at a place."""
    index = _member_end(marks, first_member)
    while index < len(marks) and marks[index] != "]":
        index = _member_end(marks, index)
    return index + 1


def _glibc_part_sets(part: str) -> str:
    """Return one part of a glob(3) pattern with its ^ sets spelled for expand()."""
    pieces = _PATTERN_PIECE.findall(part)
    marks = "".join(piece if len(piece) == 1 else _ESCAPED_STAND_IN for piece in pieces)
    last_close = marks.rfind("]")
    index = 0
    while True:
        opening = marks.find("[", index)
        if opening < 0:
            return "".join(pieces)
        caret = marks.startswith("^", opening + 1)
        negated = caret or marks.startswith("!", opening + 1)
        first_member = opening + 2 if negated else opening + 1
        if first_member < last_close:
            if caret:
                pieces[opening + 1] = "!"
            index = _set_end(marks, first_member)
            continue
        if caret:
            # glob(3) takes this [ for a plain character, which expand() needs escaped.
            pieces[opening] = "\\["
        index = opening + 1


def _glibc_sets(pattern: str) -> str:
    """Return a glob(3) pattern spelled for expand(), where ! alone negates a set."""
    if "[^" not in pattern:
        return pattern
    return "/".join(_glibc_part_sets(part) for part in pattern.split("/"))


class _UnitPatterns:
    """The EnvironmentFile= patterns all units name, expanded once in shared bounds."""

    def __init__(self, filesystem: PosixImage) -> None:
        self._filesystem = filesystem
        self._expanded: set[str] = set()
        self._wildcard_patterns = 0
        self._listings = Listings(_MAX_UNIT_PATTERN_LOOKS)

    def new_paths(self, pattern: str) -> list[str] | None:
        """Return the paths a pattern adds, or None past the bounds all units share."""
        if pattern in self._expanded:
            return []
        wild = any(mark in pattern for mark in "*?[")
        if len(self._expanded) == _MAX_UNIT_PATTERNS or (
            wild and self._wildcard_patterns == _MAX_UNIT_WILDCARD_PATTERNS
        ):
            return None
        self._expanded.add(pattern)
        self._wildcard_patterns += wild
        paths = expand(
            self._filesystem, _glibc_sets(pattern), glob=True, listings=self._listings
        )
        if not paths and self._listings.spent:
            return None
        return paths


class _Declared(NamedTuple):
    """The files one declared target selects and the program that reads them."""

    target: FileTarget
    reader: _Reader
    drop_in_folders: bool = False


_DECLARED_FILES: tuple[_Declared, ...] = (
    _Declared(
        FileTarget(paths=("/etc/environment", "/etc/security/pam_env.conf")),
        pam_env_assignments,
    ),
    _Declared(
        FileTarget(
            paths=tuple(f"{root}/environment.d" for root in _CONFIGURATION_ROOTS)
        ),
        _systemd_assignments,
        drop_in_folders=True,
    ),
    _Declared(
        FileTarget(paths=(".config/environment.d",), per_user=True),
        _systemd_assignments,
        drop_in_folders=True,
    ),
)


class _LinkerCheck(LinuxPlugin):
    """Base of the checks that report the libraries the dynamic linker loads."""

    def _library_finding(
        self,
        file: str,
        value: str,
        library: str,
        access: AccessLevel,
        *,
        key: str = "",
        description: str = "",
    ) -> Finding:
        """Create the row of a library a file names, with no command line to run."""
        return self.make_finding(
            path=f"{file} [{key}]" if key else file,
            value=value,
            access=access,
            description=description,
            command="",
            resolve_target=library if library.startswith("/") else "",
            time_evidence=(FileWriteTime(path=file),),
        )


@register_plugin
class LdSoPreload(_LinkerCheck):
    """Detects the libraries /etc/ld.so.preload loads into every program."""

    definition = CheckDefinition(
        id="ld_so_preload",
        technique="Dynamic Linker Preload File",
        mitre_id="T1574.006",
        description=(
            "The dynamic linker loads every library listed in /etc/ld.so.preload "
            "into each program that starts, ahead of the program's own libraries."
        ),
        targets=(FileTarget(paths=("/etc/ld.so.preload",)),),
    )

    def run(self) -> list[Finding]:
        """Report every library the preload file lists."""
        findings: list[Finding] = []
        for hit in read_targets(self.definition.targets, self.context):
            findings.extend(
                self._library_finding(hit.path, library, library, AccessLevel.ROOT)
                for library in _preload_file_libraries(
                    self._read_bytes(hit.path, _MAX_SETTINGS_BYTES)
                )
            )
        return findings


@register_plugin
class LdPreloadVariable(_LinkerCheck):
    """Detects LD_PRELOAD and LD_AUDIT set for logins and services."""

    definition = CheckDefinition(
        id="ld_preload_variable",
        technique="Dynamic Linker Preload Variable",
        mitre_id="T1574.006",
        description=(
            "LD_PRELOAD and LD_AUDIT make the dynamic linker load the named "
            "library into every program started with the variable set: at each "
            "login for an environment file, in each service for a unit."
        ),
        targets=tuple(declared.target for declared in _DECLARED_FILES),
    )

    def run(self) -> list[Finding]:
        """Report each preloaded library of the environment, manager and unit files."""
        # Read before PAM: the ledger records a partial read for its first reader.
        ssh_files = self._ssh_environment_files()
        unit_rows, unit_files = self._unit_settings()
        sources = (
            *self._declared_files(),
            *self._pam_env_files(),
            *ssh_files,
            *unit_files,
        )
        return [*self._file_rows(sources), *self._manager_rows(), *unit_rows]

    def _declared_files(self) -> Iterator[_Source]:
        """Yield the declared settings files, of a drop-in folder its *.conf files."""
        for declared in _DECLARED_FILES:
            for hit in read_targets((declared.target,), self.context):
                name = hit.path.rpartition("/")[2]
                if not declared.drop_in_folders or is_drop_in_file(name):
                    yield _Source(hit.path, hit.access, declared.reader)

    def _file_rows(self, sources: Iterable[_Source]) -> list[Finding]:
        """Return a row per library and file, each file read once by each reader."""
        read: set[tuple[str, _Reader]] = set()
        reported: set[tuple[str, str]] = set()
        findings: list[Finding] = []
        for source in sources:
            real = self.filesystem.real_path(source.path)
            if (real, source.reader) in read:
                continue
            read.add((real, source.reader))
            text = self._read_text(source.path, _MAX_SETTINGS_BYTES)
            for variable, library in _preloads(text, source.reader):
                value = f"{variable}={library}"
                if variable not in source.variables_taken or (real, value) in reported:
                    continue
                reported.add((real, value))
                findings.append(
                    self._library_finding(
                        source.path,
                        value,
                        library,
                        source.access,
                        description=source.description,
                    )
                )
        return findings

    def _manager_rows(self) -> list[Finding]:
        """Return a row per library the system and user managers keep in force."""
        system_manager = self._manager_files(
            [
                (f"{root}/systemd/system.conf", AccessLevel.ROOT)
                for root in _CONFIGURATION_ROOTS
            ],
            self._drop_ins(
                [f"{root}/systemd/system.conf.d" for root in _CONFIGURATION_ROOTS],
                AccessLevel.ROOT,
            ),
        )
        system_user_file = ("/etc/systemd/user.conf", AccessLevel.ROOT)
        user_drop_ins = self._drop_ins(
            [f"{root}/systemd/user.conf.d" for root in _CONFIGURATION_ROOTS],
            AccessLevel.ROOT,
        )
        managers = [
            system_manager,
            self._manager_files([system_user_file], user_drop_ins),
        ]
        for account in self.context.user_homes:
            access = access_for(account)
            home_file = _in_home(account.home, ".config/systemd/user.conf")
            home_drop_ins = self._drop_ins(
                [_in_home(account.home, ".config/systemd/user.conf.d")], access
            )
            if home_drop_ins or self.filesystem.is_file(home_file):
                managers.append(
                    self._manager_files(
                        [(home_file, access), system_user_file],
                        {**user_drop_ins, **home_drop_ins},
                    )
                )
        parsed: dict[str, list[Directive]] = {}
        reported: set[tuple[str, str]] = set()
        findings: list[Finding] = []
        for files in managers:
            for path, _ in files:
                if path not in parsed:
                    text = self._read_text(path, _MAX_SETTINGS_BYTES)
                    parsed[path] = _manager_settings(text, path)
            in_force = _settings_in_force(
                (setting for path, _ in files for setting in parsed[path]),
                _MANAGER_ENVIRONMENT_KEYS,
            )
            for key_settings in in_force.values():
                assignments = _assignments_in_force(key_settings, set())
                findings.extend(
                    self._assignment_rows(assignments, dict(files), reported)
                )
        return findings

    def _drop_ins(
        self, folders: list[str], access: AccessLevel
    ) -> dict[str, tuple[str, AccessLevel]]:
        """Return each drop-in file name with its file in the earliest folder."""
        by_name: dict[str, tuple[str, AccessLevel]] = {}
        for hit in read_targets((FileTarget(paths=tuple(folders)),), self.context):
            file_name = hit.path.rpartition("/")[2]
            if is_drop_in_file(file_name):
                by_name.setdefault(file_name, (hit.path, access))
        return by_name

    def _manager_files(
        self,
        main_files: list[tuple[str, AccessLevel]],
        drop_ins: dict[str, tuple[str, AccessLevel]],
    ) -> list[tuple[str, AccessLevel]]:
        """Return the main file found first, then the drop-ins sorted by file name."""
        ordered = [drop_ins[file_name] for file_name in sorted(drop_ins)]
        for main_file in main_files:
            if self.filesystem.is_file(main_file[0]):
                return [main_file, *ordered]
        return ordered

    def _pam_env_files(self) -> Iterator[_Source]:
        """Yield the files the pam_env lines of the auth and session stacks name."""
        named: set[tuple[str, bool]] = set()
        for pam_file, rule in stack_rules(self.context, self.definition.id):
            if not _runs_pam_env_with_files(rule):
                continue
            for name in _pam_env_names(rule.arguments):
                if name in named:
                    continue
                path, below_home = name
                if _is_too_deep(path):
                    ledger.record_artifact_failure(
                        self.definition.id, pam_file, _PATH_TOO_DEEP
                    )
                    continue
                if len(named) == _MAX_PAM_ENV_FILES:
                    ledger.record_artifact_failure(
                        self.definition.id,
                        pam_file,
                        "holds a pam_env line naming a file left unread past the "
                        f"{_MAX_PAM_ENV_FILES} files all pam_env lines may name "
                        "together",
                    )
                    continue
                named.add(name)
                yield from self._pam_env_sources(path, below_home)

    def _pam_env_sources(self, path: str, below_home: bool) -> list[_Source]:
        """Return the files a pam_env name stands for, one per home for a user file."""
        if not below_home:
            return [_Source(path, AccessLevel.ROOT, pam_env_assignments)]
        return [
            _Source(
                _in_home(account.home, path), access_for(account), pam_env_assignments
            )
            for account in self.context.user_homes
        ]

    def _ssh_environment_files(self) -> list[_Source]:
        """Return the environment file of each home, with the variables sshd takes."""
        variables = self._sshd_variables()
        if not variables:
            return []
        return [
            _Source(
                _in_home(account.home, ".ssh/environment"),
                access_for(account),
                _sshd_assignments,
                variables_taken=variables,
            )
            for account in self.context.user_homes
        ]

    def _sshd_variables(self) -> frozenset[str]:
        """Return what sshd takes from homes, every variable for a doubtful config."""
        # sshd exits without its configuration, which a collection may leave unknown.
        collected = self.filesystem.is_file(_DAEMON_CONFIG)
        if collected is None:
            return _LINKER_VARIABLES
        if not collected:
            return frozenset()
        failures_before = len(ledger.failures())
        settings = read_settings(self.context, _DAEMON_CONFIG, self.definition.id)
        if len(ledger.failures()) > failures_before:
            return _LINKER_VARIABLES
        permit_settings = [
            setting
            for setting in settings
            if setting.keyword == "permituserenvironment"
        ]
        blocks = {setting.block for setting in permit_settings}
        # sshd refuses to start on this global keyword inside another Match block.
        if not all(map(_applies_at_start, blocks)):
            return frozenset()
        written = (
            word for setting in permit_settings for word in words(setting.argument)[:1]
        )
        return _permitted(next(filter(None, written), "no"))

    def _unit_settings(self) -> tuple[list[Finding], list[_Source]]:
        """Return the Environment= rows of services and the EnvironmentFile= files."""
        findings: list[Finding] = []
        files: list[_Source] = []
        reported: set[tuple[str, str]] = set()
        patterns = _UnitPatterns(self.filesystem)
        search = UnitLoader(self.filesystem, SYSTEM_UNIT_DIRECTORIES, self._read_text)
        for name, unit_file in search.unit_files(".service").items():
            if not unit_file or search.header_refused(unit_file):
                continue
            sources = search.sources(unit_file, name)
            in_force = _settings_in_force(
                (
                    setting
                    for settings in search.folded(sources, _environment_settings)
                    for setting in settings
                ),
                _UNIT_ENVIRONMENT_KEYS,
            )
            assignments = _assignments_in_force(
                in_force["Environment"], _unset_words(in_force["UnsetEnvironment"])
            )
            findings.extend(
                self._assignment_rows(
                    assignments,
                    {setting.path: AccessLevel.ROOT for setting, _, _ in assignments},
                    reported,
                    key="Environment",
                )
            )
            for setting in in_force["EnvironmentFile"]:
                files.extend(self._named_files(setting, patterns))
        return findings, files

    def _assignment_rows(
        self,
        assignments: list[tuple[Directive, str, str]],
        access: dict[str, AccessLevel],
        reported: set[tuple[str, str]],
        *,
        key: str = "",
    ) -> list[Finding]:
        """Return a row per library of the assignments in force, once for each file."""
        findings: list[Finding] = []
        for setting, variable, value in assignments:
            real = self.filesystem.real_path(setting.path)
            for library in _libraries(variable, value):
                row = f"{variable}={library}"
                if (real, row) in reported:
                    continue
                reported.add((real, row))
                findings.append(
                    self._library_finding(
                        setting.path, row, library, access[setting.path], key=key
                    )
                )
        return findings

    def _named_files(
        self, setting: Directive, patterns: _UnitPatterns
    ) -> list[_Source]:
        """Return the files one EnvironmentFile= setting names, its pattern globbed."""
        pattern = setting.value.removeprefix("-")
        if not pattern.startswith("/"):
            return []
        if _is_too_deep(pattern):
            ledger.record_artifact_failure(
                self.definition.id, setting.path, _PATH_TOO_DEEP
            )
            return []
        paths = patterns.new_paths(pattern)
        if paths is None:
            ledger.record_artifact_failure(
                self.definition.id,
                setting.path,
                "names an EnvironmentFile= pattern left unread past the bounds all "
                f"units share: {_MAX_UNIT_PATTERNS} patterns, "
                f"{_MAX_UNIT_WILDCARD_PATTERNS} of them with wildcards, and "
                f"{_MAX_UNIT_PATTERN_LOOKS} folders and names looked at",
            )
            return []
        description = (
            f"{setting.path} names this file in EnvironmentFile=, so the dynamic "
            "linker loads the named library into every program its unit starts."
        )
        return [
            _Source(path, AccessLevel.ROOT, _systemd_assignments, description)
            for path in paths
        ]
