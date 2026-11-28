"""The PAM configuration as libpam reads it, and the files pam_env reads."""

from __future__ import annotations

import io
import re
import string
from collections import deque
from collections.abc import Iterator
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import split_path

_CONFIG_DIRECTORY = "/etc/pam.d"
_DISTRIBUTION_DIRECTORY = "/usr/lib/pam.d"
_OPENSUSE_VENDOR_DIRECTORY = "/usr/etc/pam.d"
_RED_HAT_VENDOR_DIRECTORY = "/usr/share/pam.d"
_LOOKUP_ORDER_OF_EACH_BUILD = (
    (_CONFIG_DIRECTORY, _DISTRIBUTION_DIRECTORY),
    (_CONFIG_DIRECTORY, _DISTRIBUTION_DIRECTORY, _OPENSUSE_VENDOR_DIRECTORY),
    (_CONFIG_DIRECTORY, _DISTRIBUTION_DIRECTORY, _RED_HAT_VENDOR_DIRECTORY),
)
_LEGACY_CONFIG_FILE = "/etc/pam.conf"
_ASCII_LOWER_CASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

_STACK_TYPES = frozenset({"auth", "account", "password", "session"})
_EVERY_TYPE = ""

_BLANKS = " \t\n"
_BLANK_BYTES = _BLANKS.encode()
_WORD = re.compile(rf"\[(?P<bracketed>.*?)(?:(?<!\\)\]|\Z)|[^{_BLANKS}]+", re.DOTALL)

_OLD_LIBPAM_PIECE_BYTES = 1023
_WHOLE_LINE = -1
_MAX_FILE_BYTES = 1 << 20
_REFUSED_SUBSTACK_LEVEL = 16
_MAX_INCLUSION_DEPTH = 64
_MAX_INCLUDED_NAMES = 256
_MAX_INCLUDED_PATH_PARTS = 32

_PAM_ENV_ASSIGNMENT = re.compile(r"[ \t]*(?:export )?(\w+)=(.*)", re.ASCII)
_PAM_CONF_VARIABLE = re.compile(r"[^ \t]+(?=[ \t])")
_PAM_CONF_OPTION = re.compile(r"[ \t]+(DEFAULT|OVERRIDE)=")
_PAM_CONF_BLANK = re.compile("[ \t]")


class Rule(NamedTuple):
    """One line of a PAM stack: its type, its module and the module's arguments."""

    kind: str
    module: str
    arguments: list[str]


class _Line(NamedTuple):
    """A module line or an inclusion, with its type or the directive in lower case."""

    kind: str
    included_name: str = ""
    is_substack: bool = False
    module: str = ""
    arguments: tuple[str, ...] = ()


class _ConfigFile(NamedTuple):
    """A file by its real path, read with a service column or without."""

    real_path: str
    service_column: bool


class _Visit(NamedTuple):
    """One reading of a file for a type, with the types whose rules it yields."""

    path: str
    config_file: _ConfigFile
    requested_type: str
    yielded_types: frozenset[str]
    depth: int
    substack_level: int


def _assembled(data: bytes, *, old_libpam: bool) -> Iterator[str]:
    """Yield each line a libpam reader completes, continued lines joined."""
    stream = io.BytesIO(data)
    held = bytearray()
    while piece := stream.readline(
        _OLD_LIBPAM_PIECE_BYTES - len(held) if old_libpam else _WHOLE_LINE
    ):
        text = piece.partition(b"\0")[0]
        if not old_libpam:
            text = text.lstrip(b" \t")
        body, comment, _ = text.partition(b"#")
        if old_libpam and held and not body.strip(_BLANK_BYTES):
            continue
        ending = body.rstrip(_BLANK_BYTES)
        if not comment and ending.endswith(b"\\"):
            held += ending.removesuffix(b"\\") + b" "
            continue
        yield (held + body).decode("utf-8", "backslashreplace")
        held.clear()


def _words(line: str) -> list[str]:
    """Split a line into its words the way libpam does, square brackets taken off."""
    return [
        found[0]
        if found["bracketed"] is None
        else found["bracketed"].replace("\\]", "]")
        for found in _WORD.finditer(line)
    ]


def _line(words: list[str]) -> _Line | None:
    """Read words as a module line or an inclusion, None when they name no file."""
    if not words:
        return None
    kind = words[0].removeprefix("-").translate(_ASCII_LOWER_CASE)
    is_directive = kind == "@include"
    named = words[1:] if is_directive else words[2:]
    if not named or not named[0]:
        return None
    if is_directive:
        return _Line(kind, included_name=named[0])
    control = words[1].translate(_ASCII_LOWER_CASE)
    if control not in ("include", "substack"):
        return _Line(kind, module=named[0], arguments=tuple(named[1:]))
    return _Line(kind, included_name=named[0], is_substack=control == "substack")


def _file_lines(data: bytes, *, service_column: bool) -> list[_Line]:
    """Return a file's lines as old and later libpam read them, each line once."""
    read = (
        _line(words[1:] if service_column else words)
        for old_libpam in (False, True)
        for words in map(_words, _assembled(data, old_libpam=old_libpam))
    )
    return list(dict.fromkeys(filter(None, read)))


def _included_type(kind: str, requested_type: str) -> str:
    """Return the type an included file is read for, from the line and its holder."""
    if kind == "@include":
        return requested_type
    if kind in _STACK_TYPES:
        return kind
    return "auth" if requested_type == _EVERY_TYPE else requested_type


def _candidates(name: str) -> list[list[str]]:
    """Return the paths each libpam build tries in turn for an included name."""
    if name.startswith("/"):
        return [[name]]
    return [
        [f"{directory}/{name}" for directory in order]
        for order in _LOOKUP_ORDER_OF_EACH_BUILD
    ]


def _is_directory_device_or_fifo(filesystem: PosixImage, path: str) -> bool:
    """Report whether a path is a directory, or recorded as a device or FIFO."""
    if filesystem.is_dir(path):
        return True
    recorded = filesystem.metadata(path)
    if recorded is None:
        return False
    return recorded.permissions.startswith(("c", "b", "p"))


def _opened_file(filesystem: PosixImage, paths: list[str]) -> str:
    """Return the first file among the paths, empty when another entry opens first."""
    for path in paths:
        if filesystem.is_file(path) and not path.endswith(("/", "/.")):
            return path
        if _is_directory_device_or_fifo(filesystem, path):
            return ""
    return ""


def _service_files(filesystem: PosixImage) -> list[str]:
    """Return the file each build opens per lower-case name, if it opens a file."""
    in_force: dict[str, None] = {}
    for order in _LOOKUP_ORDER_OF_EACH_BUILD:
        opened: dict[str, str] = {}
        for directory in order:
            for name in filesystem.list_names(directory):
                entry = f"{directory}/{name}"
                if name in opened or name.translate(_ASCII_LOWER_CASE) != name:
                    continue
                if filesystem.is_file(entry) is not False:
                    opened[name] = entry
                elif _is_directory_device_or_fifo(filesystem, entry):
                    opened[name] = ""
        in_force.update(dict.fromkeys(filter(None, opened.values())))
    return list(in_force)


def _reads_legacy_file(filesystem: PosixImage) -> bool:
    """Report whether a libpam build finds none of its service directories."""
    return any(
        not any(map(filesystem.is_dir, order)) for order in _LOOKUP_ORDER_OF_EACH_BUILD
    )


def stack_rules(context: LinuxContext, check_id: str) -> Iterator[tuple[str, Rule]]:
    """Yield each module line of the PAM configuration with the file that holds it."""
    filesystem = context.filesystem
    lowest_levels: dict[tuple[_ConfigFile, str], int] = {}
    unread_types: dict[_ConfigFile, set[str]] = {}
    included_files: dict[str, list[str]] = {}
    parsed: dict[_ConfigFile, list[_Line]] = {}
    pending: deque[_Visit] = deque()

    def schedule(
        path: str,
        requested_type: str,
        depth: int,
        substack_level: int,
        *,
        service_column: bool = False,
    ) -> None:
        """Queue a file for a type unless read for that type at so low a level."""
        config_file = _ConfigFile(filesystem.real_path(path), service_column)
        reading = (config_file, requested_type)
        if substack_level >= lowest_levels.get(reading, _REFUSED_SUBSTACK_LEVEL):
            return
        lowest_levels[reading] = substack_level
        asked = _STACK_TYPES if requested_type == _EVERY_TYPE else {requested_type}
        unread = unread_types.setdefault(config_file, set(_STACK_TYPES))
        yielded = frozenset(asked & unread)
        unread -= yielded
        pending.append(
            _Visit(path, config_file, requested_type, yielded, depth, substack_level)
        )

    def follow(
        name: str, requested_type: str, holder: _Visit, substack_level: int
    ) -> None:
        """Queue the files an inclusion names, recording one past the walk's bounds."""
        beyond_name_bound = (
            name not in included_files and len(included_files) == _MAX_INCLUDED_NAMES
        )
        if beyond_name_bound or holder.depth == _MAX_INCLUSION_DEPTH:
            ledger.record_artifact_failure(
                check_id,
                holder.path,
                f"PAM inclusions past {_MAX_INCLUSION_DEPTH} nested levels or "
                f"{_MAX_INCLUDED_NAMES} included names were left unread",
            )
            return
        if len(split_path(name)) > _MAX_INCLUDED_PATH_PARTS:
            ledger.record_artifact_failure(
                check_id,
                holder.path,
                f"a PAM inclusion of a path past {_MAX_INCLUDED_PATH_PARTS} parts "
                "was left unread",
            )
            return
        if name not in included_files:
            opened = (_opened_file(filesystem, paths) for paths in _candidates(name))
            included_files[name] = list(dict.fromkeys(filter(None, opened)))
        for path in included_files[name]:
            schedule(path, requested_type, holder.depth + 1, substack_level)

    for path in _service_files(filesystem):
        schedule(path, _EVERY_TYPE, depth=0, substack_level=0)
    if _reads_legacy_file(filesystem):
        schedule(
            _LEGACY_CONFIG_FILE,
            _EVERY_TYPE,
            depth=0,
            substack_level=0,
            service_column=True,
        )
    while pending:
        visit = pending.popleft()
        config_file = visit.config_file
        if config_file not in parsed:
            data = context.read_bytes(visit.path, _MAX_FILE_BYTES, check_id)
            parsed[config_file] = _file_lines(
                data, service_column=config_file.service_column
            )
        for line in parsed[config_file]:
            if not line.included_name:
                if line.kind in visit.yielded_types:
                    yield visit.path, Rule(line.kind, line.module, list(line.arguments))
                continue
            substack_level = visit.substack_level + int(line.is_substack)
            if substack_level == _REFUSED_SUBSTACK_LEVEL:
                continue
            included_type = _included_type(line.kind, visit.requested_type)
            if visit.requested_type in (_EVERY_TYPE, included_type):
                follow(line.included_name, included_type, visit, substack_level)


def _pam_env_lines(text: str, *, old_release: bool) -> Iterator[str]:
    """Yield the lines a pam_env release reads, cut at a NUL, continuations joined."""
    pending: list[str] = []
    for raw in text.removesuffix("\n").split("\n"):
        c_string = raw.partition("\0")[0]
        # Releases before 1.6 keep leading blanks and skip a blank or comment line
        # inside a continued line, which later releases end there.
        line = c_string if old_release else c_string.lstrip(" \t")
        body, commented, _ = line.partition("#")
        if old_release and pending and not body.strip(" \t"):
            continue
        ending = body.rstrip(" \t")
        if not commented and ending.endswith("\\"):
            pending.append(ending.removesuffix("\\"))
            continue
        yield "".join(pending) + body
        pending.clear()


def _unquoted(value: str) -> str:
    """Cut a value's opening quote and then its closing one, as pam_env does."""
    if not value.startswith(('"', "'")):
        return value
    inner = value[1:]
    return inner[:-1] if inner.endswith(('"', "'")) else inner


def _pam_conf_options(line: str, position: int) -> dict[str, str] | None:
    """Return the DEFAULT= and OVERRIDE= values pam_env keeps, None for a bad line."""
    kept: dict[str, str] = {}
    quoted_runs = 0
    while position < len(line):
        option = _PAM_CONF_OPTION.match(line, position)
        if option is None:
            return None
        position = option.end()
        if line.startswith('"', position):
            closing = line.find('"', position + 1)
            if closing < 0 or line[closing + 1 : closing + 2] not in ("", " ", "\t"):
                return None
            run = line[position + 1 : closing]
            quoted_runs += 1
            position = closing + 1
        else:
            blank = _PAM_CONF_BLANK.search(line, position)
            end = len(line) if blank is None else blank.start()
            run = line[position:end]
            position = end
        if run:
            kept[option[1]] = run
        elif quoted_runs:
            # pam_env sets "" for an empty run while its quoted run count is above 0.
            quoted_runs -= 1
            kept[option[1]] = ""
    return kept


def _may_expand_to_nothing(value: str) -> bool:
    """Report whether pam_env's expansion of a value can leave it empty."""
    return value == "\\" or "$" in value or "@" in value


def _pam_conf_values(line: str, position: int) -> list[str]:
    """Return what a conf line sets: OVERRIDE, and DEFAULT if OVERRIDE may be empty."""
    kept = _pam_conf_options(line, position)
    if kept is None:
        return []
    default = kept.get("DEFAULT", "")
    override = kept.get("OVERRIDE", "")
    if override and not _may_expand_to_nothing(override):
        return [override]
    return [value for value in (default, override) if value and value != "\\"]


def _pam_env_values(line: str) -> list[tuple[str, str]]:
    """Return each variable and value one pam_env line sets, in either syntax."""
    assignment = _PAM_ENV_ASSIGNMENT.match(line)
    if assignment is not None:
        return [(assignment[1], _unquoted(assignment[2]))]
    variable = _PAM_CONF_VARIABLE.match(line)
    if variable is None:
        return []
    return [(variable[0], value) for value in _pam_conf_values(line, variable.end())]


def pam_env_assignments(text: str) -> Iterator[tuple[str, str]]:
    """Yield each variable and value a pam_env file sets, as either release reads it."""
    for old_release in (False, True):
        for line in _pam_env_lines(text, old_release=old_release):
            yield from _pam_env_values(line)
