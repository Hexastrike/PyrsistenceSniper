"""systemd unit and environment files: search order, drop-ins, settings, enablement."""

from __future__ import annotations

import re
import string
import sys
from collections.abc import Iterator
from dataclasses import dataclass

from pyrsistencesniper.posix.filesystem import PosixImage

# /lib/systemd/system holds the vendor units of hosts without a merged /usr.
SYSTEM_UNIT_DIRECTORIES: tuple[str, ...] = (
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
)

EXEC_KEYS: frozenset[str] = frozenset(
    {
        "ExecStart",
        "ExecStartPre",
        "ExecStartPost",
        "ExecCondition",
        "ExecReload",
        "ExecReloadPost",
        "ExecStop",
        "ExecStopPost",
    }
)

_LINE_END = re.compile(r"\n\r?\x00?|\r\n?\x00?|\x00")
_UNSAFE_CHARACTERS = frozenset(map(chr, range(0x01, 0x20))) | frozenset("\"'\\\x7f")

EXEC_WORD_SEPARATORS = " \t\n\r"
EXEC_QUOTES = "\"'"
ESCAPE_MARK = "\\"
EXEC_PIECE = re.compile(
    rf"{re.escape(ESCAPE_MARK)}(?:"
    r"x[0-9A-Fa-f]{2}|[0-3][0-7]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)?"
    rf"|[{EXEC_QUOTES}]|[{EXEC_WORD_SEPARATORS}]+"
    rf"|[^{re.escape(ESCAPE_MARK)}{EXEC_QUOTES}{EXEC_WORD_SEPARATORS}]+",
    re.DOTALL,
)
_CHARACTER_ESCAPES = {
    "a": b"\a",
    "b": b"\b",
    "f": b"\f",
    "n": b"\n",
    "r": b"\r",
    "t": b"\t",
    "v": b"\v",
    "s": b" ",
    "\\": b"\\",
    '"': b'"',
    "'": b"'",
}
_SURROGATES = range(0xD800, 0xE000)
_NONCHARACTERS = range(0xFDD0, 0xFDF0)
_PLANE_END_MASK = 0xFFFE

ARGV0_PREFIX = "@"
SHELL_PREFIX = "|"
IGNORE_FAILURE_PREFIX = "-"
_NO_VARIABLE_SUBSTITUTION_PREFIX = ":"
_FULL_PRIVILEGES_PREFIX = "+"
_NO_SETUID_PREFIX = "!"
_PREFIX_LIMITS = {
    ARGV0_PREFIX: 1,
    SHELL_PREFIX: 1,
    IGNORE_FAILURE_PREFIX: 1,
    _NO_VARIABLE_SUBSTITUTION_PREFIX: 1,
    _FULL_PRIVILEGES_PREFIX: 1,
    _NO_SETUID_PREFIX: 2,
}
_RIVAL_PREFIXES = {
    _FULL_PRIVILEGES_PREFIX: _NO_SETUID_PREFIX,
    _NO_SETUID_PREFIX: _FULL_PRIVILEGES_PREFIX,
}
COMMAND_SEPARATOR = ";"
_SHELL_SPECIAL_CHARACTERS = frozenset(" \t\n\r\"'\\#();<>|&")

_ENVIRONMENT_LINE_ENDS = ("", "\n", "\r")
_ENVIRONMENT_NON_SPACE = re.compile(r"[^ \t\n\r]")
_ENVIRONMENT_NON_BLANK = re.compile(r"[^ \t]")
_ENVIRONMENT_LINE_END = re.compile(r"[\n\r]")
_ENVIRONMENT_KEY_END = re.compile(r"[=\n\r]")
_ENVIRONMENT_UNQUOTED_END = re.compile(r"[\\\n\r]")
_ENVIRONMENT_DOUBLE_QUOTED_END = re.compile(r'["\\]')
_SHELL_ESCAPED_IN_DOUBLE_QUOTES = ('"', "\\", "`", "$")

UNIT_TYPES: frozenset[str] = frozenset(
    {
        "service",
        "socket",
        "target",
        "device",
        "mount",
        "automount",
        "swap",
        "timer",
        "path",
        "slice",
        "scope",
    }
)
_ALIAS_TYPES = frozenset({"service", "socket", "target", "device", "timer", "path"})
_TEMPLATE_TYPES = frozenset({"service", "socket", "target", "timer", "path"})
UNIT_NAME_CHARACTERS: frozenset[str] = frozenset(
    string.ascii_letters + string.digits + ":-_.\\@"
)
MAX_UNIT_NAME_CHARS = 255
TYPE_MARK = "."
INSTANCE_MARK = "@"

DROP_IN_SUFFIX = ".d"
_BACKUP_SUFFIXES = (
    "~",
    ".rpmnew",
    ".rpmsave",
    ".rpmorig",
    ".dpkg-old",
    ".dpkg-new",
    ".dpkg-tmp",
    ".dpkg-dist",
    ".dpkg-bak",
    ".dpkg-backup",
    ".dpkg-remove",
    ".ucf-new",
    ".ucf-old",
    ".ucf-dist",
    ".swp",
    ".bak",
    ".old",
    ".new",
)
MAX_UNIT_BYTES = 1 << 20


@dataclass(frozen=True, slots=True)
class Directive:
    """One setting of a unit, with the file that states it."""

    path: str
    section: str
    key: str
    value: str


def _continues(line: str) -> bool:
    """Report whether a line ends in a backslash that no backslash before it escapes."""
    trailing = len(line) - len(line.rstrip("\\"))
    return trailing % 2 == 1


def _joined(pieces: list[str]) -> str:
    """Join a line's pieces by the space each backslash became, then strip its ends."""
    return " ".join(pieces).strip(" \t")


def _logical_lines(text: str) -> Iterator[str]:
    """Yield a unit file's lines, continuations joined and comment lines left out."""
    pending: list[str] = []
    byte_order_mark_seen = False
    for raw in _LINE_END.split(text):
        if raw.lstrip(" \t").startswith(("#", ";")):
            continue
        line = raw
        if not byte_order_mark_seen and raw.startswith("\N{BYTE ORDER MARK}"):
            line = raw.removeprefix("\N{BYTE ORDER MARK}")
            byte_order_mark_seen = True
        if _continues(line):
            pending.append(line.removesuffix("\\"))
            continue
        yield _joined([*pending, line])
        pending.clear()
    if pending:
        yield _joined(pending)


def _section_name(line: str) -> str | None:
    """Return the name a section header opens, None for a header systemd refuses."""
    name = line.removeprefix("[")
    if not name.endswith("]"):
        return None
    name = name.removesuffix("]")
    return name if _UNSAFE_CHARACTERS.isdisjoint(name) else None


def read_settings(text: str, path: str) -> tuple[list[Directive], bool]:
    """Return a file's settings, then whether a refused section header ended them."""
    settings: list[Directive] = []
    section = ""
    for line in _logical_lines(text):
        if line.startswith("["):
            name = _section_name(line)
            if name is None:
                return settings, True
            section = name
            continue
        key, separator, value = line.partition("=")
        if separator and section:
            settings.append(
                Directive(path, section, key.rstrip(" \t"), value.lstrip(" \t"))
            )
    return settings, False


def parse_unit(text: str, path: str) -> list[Directive]:
    """Return a file's settings in order, up to a section header systemd refuses."""
    return read_settings(text, path)[0]


def _end(pattern: re.Pattern[str], text: str, position: int) -> int:
    """Return where a pattern first matches from a position on, or the text's end."""
    found = pattern.search(text, position)
    return len(text) if found is None else found.start()


def _unquoted_value(text: str, position: int, parts: list[str]) -> int:
    """Add the unquoted end of a value, trailing blanks cut, and return its line end."""
    while True:
        end = _end(_ENVIRONMENT_UNQUOTED_END, text, position)
        if not text.startswith(ESCAPE_MARK, end):
            parts.append(text[position:end].rstrip(" \t"))
            return end
        parts.append(text[position:end])
        escaped = text[end + 1 : end + 2]
        if escaped not in _ENVIRONMENT_LINE_ENDS:
            parts.append(escaped)
        position = end + 2


def _double_quoted_value(text: str, position: int, parts: list[str]) -> int:
    """Add the run double quotes enclose to a value, and return the place past it."""
    while True:
        end = _end(_ENVIRONMENT_DOUBLE_QUOTED_END, text, position)
        parts.append(text[position:end])
        if not text.startswith(ESCAPE_MARK, end):
            return end + 1
        escaped = text[end + 1 : end + 2]
        if escaped in _SHELL_ESCAPED_IN_DOUBLE_QUOTES:
            parts.append(escaped)
        elif escaped not in ("", "\n"):
            parts.append(ESCAPE_MARK + escaped)
        position = end + 2


def _environment_value(text: str, position: int) -> tuple[str, int]:
    """Return the value at a place, its quoted runs joined, and where its line ends."""
    parts: list[str] = []
    while True:
        position = _end(_ENVIRONMENT_NON_BLANK, text, position)
        mark = text[position : position + 1]
        if mark in _ENVIRONMENT_LINE_ENDS:
            return "".join(parts), position
        if mark == "'":
            closing = text.find("'", position + 1)
            end = len(text) if closing < 0 else closing
            parts.append(text[position + 1 : end])
            position = end + 1
        elif mark == '"':
            position = _double_quoted_value(text, position + 1, parts)
        else:
            line_end = _unquoted_value(text, position, parts)
            return "".join(parts), line_end


def environment_assignments(text: str) -> Iterator[tuple[str, str]]:
    """Yield each key and value systemd's parse_env_file reads from a text."""
    position = _end(_ENVIRONMENT_NON_SPACE, text, 0)
    while position < len(text):
        if text[position] in ("#", ";"):
            position = _end(_ENVIRONMENT_LINE_END, text, position)
        else:
            # systemd takes the first character into the key, even an =.
            end = _end(_ENVIRONMENT_KEY_END, text, position + 1)
            if text.startswith("=", end):
                key = text[position:end].rstrip(" \t")
                value, end = _environment_value(text, end + 1)
                yield key, value
            position = end
        position = _end(_ENVIRONMENT_NON_SPACE, text, position)


def _is_character(code: int) -> bool:
    """Report whether a code point is a character a long Unicode escape may name."""
    return (
        code <= sys.maxunicode
        and code not in _SURROGATES
        and code not in _NONCHARACTERS
        and code & _PLANE_END_MASK != _PLANE_END_MASK
    )


def _decoded_escape(escape: str) -> bytes | None:
    """Return the bytes a C escape stands for, None for an escape systemd refuses."""
    kind, digits = escape[1:2], escape[2:]
    if kind in _CHARACTER_ESCAPES:
        return _CHARACTER_ESCAPES[kind]
    if not digits:
        return None
    if kind in ("u", "U"):
        code = int(digits, 16)
        if code and (kind == "u" or _is_character(code)):
            return chr(code).encode(errors="surrogatepass")
        return None
    byte = int(digits, 16) if kind == "x" else int(escape[1:], 8)
    return bytes((byte,)) if byte else None


def escape_bytes(escape: str) -> bytes:
    """Return the bytes a C escape stands for, or the escape as written if refused."""
    decoded = _decoded_escape(escape)
    return escape.encode() if decoded is None else decoded


def _words(value: str, *, relaxed: bool) -> Iterator[tuple[str, str | None]]:
    """Yield each word as written and as systemd reads it, None for a refused one."""
    word = bytearray()
    start: int | None = None
    quote = ""
    for piece in EXEC_PIECE.finditer(value):
        text = piece.group()
        mark = text[0]
        if mark in EXEC_WORD_SEPARATORS and not quote:
            if start is not None:
                written = value[start : piece.start()]
                yield written, word.decode(errors="surrogateescape")
                word.clear()
                start = None
            continue
        if start is None:
            start = piece.start()
        if mark == ESCAPE_MARK:
            if not relaxed and _decoded_escape(text) is None:
                yield value[start:], None
                return
            word += escape_bytes(text)
        elif mark in EXEC_QUOTES and quote in ("", mark):
            quote = "" if quote else mark
        else:
            word += text.encode()
    if start is not None:
        decoded_word = None if quote else word.decode(errors="surrogateescape")
        yield value[start:], decoded_word


def unquoted_words(value: str) -> Iterator[str | None]:
    """Yield a setting's words as systemd unquotes them, then None at a refused one."""
    for _written, word in _words(value, relaxed=False):
        yield word


def split_prefixes(word: str) -> tuple[str, str]:
    """Split off the prefixes systemd reads ahead of the program of a command."""
    prefixes = ""
    for character in word:
        rival = _RIVAL_PREFIXES.get(character, "")
        if prefixes.count(character) == _PREFIX_LIMITS.get(character, 0) or (
            rival and rival in prefixes
        ):
            break
        prefixes += character
    return prefixes, word[len(prefixes) :]


def _exec_commands(exec_value: str) -> list[tuple[str, list[str]]]:
    """Return the prefixes, program and arguments of each command an Exec value runs."""
    commands: list[tuple[str, list[str]]] = []
    words = _words(exec_value, relaxed=True)
    for _written, first in words:
        if first == COMMAND_SEPARATOR:
            continue
        if first is None:
            return commands
        prefixes, program = split_prefixes(first)
        if not program:
            return commands
        arguments: list[str] = []
        for written, word in words:
            if written == COMMAND_SEPARATOR:
                break
            if word is None:
                return commands
            escaped_separator = written == "\\;"
            arguments.append(COMMAND_SEPARATOR if escaped_separator else word)
        if ARGV0_PREFIX in prefixes and SHELL_PREFIX not in prefixes:
            if not arguments:
                return commands
            del arguments[0]
        commands.append((prefixes, [program, *arguments]))
    return commands


def _shell_word(word: str) -> str:
    """Return a word written so that the shell reads it back as that one word."""
    if word and _SHELL_SPECIAL_CHARACTERS.isdisjoint(word):
        return word
    if "'" not in word and ('"' in word or "\\" in word):
        return f"'{word}'"
    escaped = word.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def command_of(exec_value: str) -> str:
    """Return the programs and arguments an Exec setting runs, quoted for the shell."""
    return " ; ".join(
        " ".join(map(_shell_word, command))
        for _prefixes, command in _exec_commands(exec_value)
    )


def runs_privileged(exec_value: str) -> bool:
    """Report whether a command of an Exec value runs without User= and Group=."""
    return any(
        _FULL_PRIVILEGES_PREFIX in prefixes or prefixes.count(_NO_SETUID_PREFIX) == 1
        for prefixes, _command in _exec_commands(exec_value)
    )


def is_unit_name(name: str) -> bool:
    """Report whether systemd takes a text for the name of a unit."""
    stem, _, kind = name.rpartition(TYPE_MARK)
    return (
        len(name) <= MAX_UNIT_NAME_CHARS
        and kind in UNIT_TYPES
        and stem[:1] not in ("", INSTANCE_MARK)
        and UNIT_NAME_CHARACTERS.issuperset(stem)
    )


def is_valid_alias(name: str, target: str) -> bool:
    """Report whether systemd accepts a link of a unit name to a target as an alias."""
    aliased = target.rpartition("/")[2]
    if aliased == name or not (is_unit_name(name) and is_unit_name(aliased)):
        return False
    stem, _, kind = name.rpartition(TYPE_MARK)
    aliased_stem, _, aliased_kind = aliased.rpartition(TYPE_MARK)
    _, templated, instance = stem.partition(INSTANCE_MARK)
    _, aliased_templated, aliased_instance = aliased_stem.partition(INSTANCE_MARK)
    if (
        kind != aliased_kind
        or kind not in _ALIAS_TYPES
        or templated != aliased_templated
    ):
        return False
    if not templated:
        return True
    return kind in _TEMPLATE_TYPES and aliased_instance in ("", instance)


def is_drop_in_file(name: str) -> bool:
    """Report whether systemd reads a file of this name from a drop-in folder."""
    return name.endswith(".conf") and not name.startswith(".")


def is_hidden_or_backup(name: str) -> bool:
    """Report whether systemd skips a directory entry by its name: hidden or backup."""
    return (
        name.startswith(".")
        or name in {"lost+found", "aquota.user", "aquota.group"}
        or name.endswith(_BACKUP_SUFFIXES)
    )


def template_of(name: str) -> str:
    """Return the template a unit instance is loaded from, or the name itself."""
    prefix, mark, rest = name.partition(INSTANCE_MARK)
    instance, dot, kind = rest.rpartition(TYPE_MARK)
    if not (mark and dot and instance):
        return name
    return f"{prefix}{INSTANCE_MARK}{TYPE_MARK}{kind}"


def _prefix_of(name: str) -> str:
    """Return what of a unit name comes before its first @, else before its type."""
    if INSTANCE_MARK in name:
        return name.partition(INSTANCE_MARK)[0]
    return name.rpartition(TYPE_MARK)[0]


def _dash_prefix(prefix: str) -> str:
    """Return the next shorter prefix up to a dash, one trailing dash dropped first."""
    dash = prefix.rfind("-")
    if dash + 1 == len(prefix):
        dash = prefix.rfind("-", 0, dash)
    return prefix[: dash + 1] if dash > 0 else ""


def names_a_dash_prefix(name: str) -> bool:
    """Report whether a unit name's prefix ends in a dash, naming units it begins."""
    return _prefix_of(name).endswith("-")


def _dash_prefixed(name: str) -> str:
    """Return the unit name of the next shorter dash prefix of a name, or empty."""
    prefix = _prefix_of(name)
    shorter = _dash_prefix(prefix)
    if not shorter:
        return ""
    if template_of(name) != name:
        return shorter + name[len(prefix) :]
    return shorter + TYPE_MARK + name.rpartition(TYPE_MARK)[2]


def drop_in_folders(name: str) -> tuple[str, ...]:
    """Return a name's drop-in folders: its own, its template's, its dash prefixes'."""
    if not is_unit_name(name):
        return (f"{name}{DROP_IN_SUFFIX}",)
    folders: dict[str, None] = {}
    pending = [name]
    while pending:
        current = pending.pop()
        if current in folders:
            continue
        folders[current] = None
        shorter = _dash_prefixed(current)
        template = template_of(current)
        pending.extend(
            each for each in (shorter, template) if each not in ("", current)
        )
    return tuple(f"{each}{DROP_IN_SUFFIX}" for each in folders)


def is_masked(filesystem: PosixImage, path: str) -> bool:
    """Report whether a unit file entry masks its unit: empty or led to /dev/null."""
    return filesystem.resolve(path) == "/dev/null" or filesystem.size(path) == 0


def type_drop_in_folder(name: str) -> str:
    """Return the drop-in folder systemd reads for every unit of a name's type."""
    return f"{name.rpartition(TYPE_MARK)[2]}{DROP_IN_SUFFIX}"


class UnitSearch:
    """A unit search along one path in priority order, each directory listed once."""

    def __init__(self, filesystem: PosixImage, directories: tuple[str, ...]) -> None:
        self._filesystem = filesystem
        self._directories = directories
        self._names = {
            directory: filesystem.list_names(directory) for directory in directories
        }
        self._listed = {
            directory: frozenset(names) for directory, names in self._names.items()
        }

    def unit_files(self, suffix: str) -> dict[str, str]:
        """Map each unit to its file in force, empty if masked, lone drop-ins too."""
        files: dict[str, str] = {}
        aliases: set[str] = set()
        for directory, names in self._names.items():
            for name in names:
                if (
                    not name.endswith(suffix)
                    or not is_unit_name(name)
                    or name in files
                    or name in aliases
                ):
                    continue
                path = self._file_in_force(directory, name)
                if path is not None:
                    files[name] = path
                elif is_valid_alias(
                    name, self._filesystem.link_target(f"{directory}/{name}")
                ):
                    aliases.add(name)
        units = {
            name: path
            for name, path in self._drop_in_units(suffix).items()
            if name not in aliases
        }
        units |= files
        return {name: units[name] for name in sorted(units)}

    def _drop_in_units(self, suffix: str) -> dict[str, str]:
        """Map each unit a drop-in folder of its own names to a path beside it."""
        units: dict[str, str] = {}
        for directory, names in self._names.items():
            for entry in names:
                name = entry.removesuffix(DROP_IN_SUFFIX)
                if (
                    name != entry
                    and name.endswith(suffix)
                    and is_unit_name(name)
                    and not names_a_dash_prefix(name)
                ):
                    units.setdefault(name, f"{directory}/{name}")
        return units

    def _file_in_force(self, directory: str, name: str) -> str | None:
        """Return an entry's unit file, empty if it masks, None if it holds none."""
        path = f"{directory}/{name}"
        if self._filesystem.link_target(path):
            if self._is_in_search_path(self._filesystem.resolve(path)):
                return None
        elif self._filesystem.is_file(path) is False:
            return None
        return "" if is_masked(self._filesystem, path) else path

    def _is_in_search_path(self, real: str) -> bool:
        """Report whether a resolved path lies at or below a search directory."""
        roots = (
            self._filesystem.resolve(directory).rstrip("/")
            for directory in self._directories
        )
        return any(f"{real}/".startswith(f"{root}/") for root in roots)

    def dependency_links(self) -> dict[str, str] | None:
        """Map units to the folder that first pulls them in, None if links were lost."""
        masked: dict[tuple[str, str], bool] = {}
        holds_links = False
        for directory, names in self._names.items():
            for entry in names:
                if not entry.endswith((".wants", ".requires", ".upholds")):
                    continue
                folder = f"{directory}/{entry}"
                for name in self._filesystem.list_names(folder):
                    path = f"{folder}/{name}"
                    if self._filesystem.link_target(path):
                        holds_links = True
                    if (entry, name) not in masked:
                        masked[entry, name] = is_masked(self._filesystem, path)
        if not holds_links:
            return None
        linked: dict[str, str] = {}
        for (entry, name), is_mask in masked.items():
            if not is_mask:
                linked.setdefault(name, entry)
        return linked
