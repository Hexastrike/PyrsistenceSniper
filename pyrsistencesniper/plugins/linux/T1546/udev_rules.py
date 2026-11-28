"""Detection for the programs udev rules run and the kernel modules they load."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_RULES_DIRECTORIES_BY_PRIORITY = (
    "/etc/udev/rules.d",
    "/run/udev/rules.d",
    "/usr/local/lib/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
)
_MAX_RULES_FILE_BYTES = 4 << 20
_PROGRAM_DIRECTORIES = ("/usr/lib/udev", "/lib/udev")

_LINE_END = re.compile(rb"(?:\n\r?|\r\n?)\x00?|\x00")

_PAIR_SEPARATORS = b" \t,"
_TWO_SIGN_OPERATORS = rb"==|!=|\+=|-=|:="
_PAIR = re.compile(
    rb"[" + _PAIR_SEPARATORS + rb"]*+(?P<key>(?:[^ \t={+\-!:]|[+\-!:](?!=))++)"
    rb"(?:\{(?P<attribute>[^}]*+)\})?"
    rb"[ \t]*+(?P<operator>" + _TWO_SIGN_OPERATORS + rb"|=)[ \t]*+"
    rb'(?:(?P<plain_prefix>i?)"(?P<plain>(?:[^"\\]|\\"?)*+)"'
    rb'|(?P<escaped_prefix>ei?|ie)"(?P<escaped>(?:[^"\\]|\\.)*+)")'
)
_UDEV_219_PAIR = re.compile(
    rb"[\s,]*+(?P<key>[^\s,](?:[^\s=+\-!:]|[+\-!:](?!=))*+)"
    rb"\s*+(?P<operator>" + _TWO_SIGN_OPERATORS + rb"|=)\s*+"
    rb'"(?P<value>[^"]*+)"'
)
_UDEV_219_LINE_SIZE = 16384
_UDEV_219_SHORTEST_LINE = 3
_UDEV_219_SHORTEST_CONTINUATION = 2
_FILE_MODE = re.compile(
    rb"[ \t\n\r]*+(?:[\v\f]\s*+(?P<sign>[+-]?))?(?P<digits>[0-7]++)"
)
_HIGHEST_FILE_MODE = 0o7777
_UNSIGNED_LONG_RANGE = 1 << 64
_UNSIGNED_LONG_OCTAL_DIGITS = 22
# cunescape() of systemd refuses a NUL byte, and a \U escape of an invalid code point.
_ESCAPE = (
    rb"\\(?:[abfnrtv\\\"'s]|x(?!00)[0-9A-Fa-f]{2}|(?!000)[0-3][0-7]{2}"
    rb"|u(?!0000)[0-9A-Fa-f]{4}"
    rb"|U(?!0{8}|0000[Dd][89A-Fa-f]|0000[Ff][Dd][DEde]|.{4}[Ff]{3}[EFef])"
    rb"(?:000[0-9A-Fa-f]|0010)[0-9A-Fa-f]{4})"
)
_ESCAPED_TEXT = re.compile(rb"(?:[^\\]|" + _ESCAPE + rb")*+")
_CODE_POINT_ESCAPE = re.compile(rb"\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))")
_ESCAPED_BACKSLASH = b"\\\\"
_PLACEHOLDER = b"\x00"

_COMMAND_KEYS = frozenset({b"RUN", b"PROGRAM", b"IMPORT"})
_CASELESS_REFUSED_KEYS = _COMMAND_KEYS | {b"TEST"}
_MATCH_ONLY_PLAIN_KEYS = frozenset(
    {
        b"ACTION",
        b"DEVPATH",
        b"KERNEL",
        b"SUBSYSTEM",
        b"DRIVER",
        b"KERNELS",
        b"SUBSYSTEMS",
        b"DRIVERS",
        b"TAGS",
        b"RESULT",
    }
)
_BRANCH_KEYS = frozenset({b"LABEL", b"GOTO"})
_SETTING_KEYS = frozenset({b"OWNER", b"GROUP", b"MODE", b"OPTIONS"})
_COMMON_PLAIN_KEYS = (
    _MATCH_ONLY_PLAIN_KEYS
    | _BRANCH_KEYS
    | _SETTING_KEYS
    | {b"TAG", b"PROGRAM", b"SYMLINK"}
)
_MATCH_ONLY_KEYS = _MATCH_ONLY_PLAIN_KEYS | {b"ATTRS", b"TEST"}
_UDEV_219_ATTRIBUTE_KEYS = frozenset({b"ATTR", b"ATTRS", b"ENV", b"SECLABEL", b"CONST"})
_UDEV_219_KEY_PREFIXES = (b"RUN", b"IMPORT", b"TEST", b"NAME")
_UDEV_219_PLAIN_KEYS = _COMMON_PLAIN_KEYS | {b"WAIT_FOR", b"WAIT_FOR_SYSFS"}
_UDEV_252_PLAIN_KEYS = _COMMON_PLAIN_KEYS | {b"RUN", b"TEST", b"NAME"}
_UDEV_252_ATTRIBUTE_KEYS = _UDEV_219_ATTRIBUTE_KEYS | {b"SYSCTL"}
_UDEV_252_MATCH_ONLY_KEYS = _MATCH_ONLY_KEYS | {b"CONST"}
_UDEV_252_ASSIGNMENT_ONLY_KEYS = _BRANCH_KEYS | _SETTING_KEYS | {b"RUN", b"SECLABEL"}
_COMPARISONS = frozenset({b"==", b"!="})
_UDEV_252_ATTRIBUTES_BY_KEY = {
    b"RUN": frozenset({b"program", b"builtin"}),
    b"IMPORT": frozenset(
        {b"program", b"builtin", b"file", b"db", b"cmdline", b"parent"}
    ),
}
# udev runs a builtin for an IMPORT{program} value that names one.
_BUILTIN_KEY_ATTRIBUTES = frozenset(
    {(b"RUN", b"builtin"), (b"IMPORT", b"builtin"), (b"IMPORT", b"program")}
)
_UDEV_219_BUILTINS = frozenset(
    {
        "blkid",
        "btrfs",
        "hwdb",
        "input_id",
        "keyboard",
        "kmod",
        "net_id",
        "net_setup_link",
        "path_id",
        "uaccess",
        "usb_id",
    }
)

_WHITESPACE = " \t\n\r"
_WORD_PART = re.compile(
    f"""(?P<blanks>[{_WHITESPACE}]++)|(?:''|"")++"""
    f"""|'(?P<single>[^']*+)'?|"(?P<double>[^"]*+)"?|(?P<plain>[^{_WHITESPACE}'"]++)"""
)
# udev 252 and later run the first builtin whose name starts with the word given.
_KMOD_NAME = re.compile(f"km(?:od?)?[{_WHITESPACE}]")
_NO_MODULE_NAMED = re.compile(f"""(?:[{_WHITESPACE}]|''|"")*+['"]?""")
_SUBSTITUTION_SIGNS = ("$", "%")

_BUILTIN_LABEL = "{builtin}"


class _Pair(NamedTuple):
    """A key of a rule as a udev release takes it, with its attribute and its value."""

    key: bytes
    attribute: bytes | None
    value: bytes


def _is_rules_file(name: str) -> bool:
    """Report whether udev reads a folder entry of this name as a rules file."""
    return name.endswith(".rules") and not name.startswith(".")


def _udev_252_lines(content: bytes) -> list[bytes]:
    """Split a rules file into the lines systemd's read_line() reads from it."""
    lines = _LINE_END.split(content)
    if not lines[-1]:
        lines.pop()
    return lines


def _udev_252_rules(content: bytes) -> Iterator[bytes]:
    """Yield the rules udev 252 and later read, comment lines left out, lines joined."""
    pieces: list[bytes] = []
    pending_backslashes = 0
    for line in _udev_252_lines(content):
        if not (line or pieces or pending_backslashes):
            continue
        text = line.lstrip(b" \t")
        if text.startswith(b"#"):
            continue
        if not (pieces or pending_backslashes or text.endswith(b"\\")):
            if text:
                yield text
            continue
        body = text.rstrip(b"\\")
        if body:
            pieces += (b"\\" * pending_backslashes, body)
            pending_backslashes = 0
        # udev takes one backslash off the end of the rule for each line it joins.
        pending_backslashes += len(text) - len(body)
        if pending_backslashes:
            pending_backslashes -= 1
            continue
        yield b"".join(pieces)
        pieces.clear()


def _fgets(content: bytes, start: int, size: int) -> tuple[bytes, int]:
    """Return what fgets() reads into size bytes, cut at a NUL, and where it stops."""
    newline = content.find(b"\n", start, start + size - 1)
    end = newline + 1 if newline >= 0 else min(start + size - 1, len(content))
    return content[start:end].partition(b"\x00")[0], end


def _udev_219_rules(content: bytes) -> Iterator[bytes]:
    """Yield the lines udev 219's parse_file() reads as rules, continuations joined."""
    position = 0
    while position < len(content):
        line, position = _fgets(content, position, _UDEV_219_LINE_SIZE)
        if line.lstrip().startswith(b"#"):
            continue
        if len(line) < _UDEV_219_SHORTEST_LINE:
            continue
        rule = bytearray(line)
        length = len(rule)
        # fgets() writes the next line over the backslash and the byte after it.
        while rule[-2:-1] == b"\\" and position < len(content):
            del rule[-2:]
            room = _UDEV_219_LINE_SIZE - len(rule)
            continuation, position = _fgets(content, position, room)
            rule += continuation
            # A short continuation leaves the length udev 219 checks as it was.
            if len(continuation) < _UDEV_219_SHORTEST_CONTINUATION:
                break
            length = len(rule)
        if length + 1 < _UDEV_219_LINE_SIZE:
            yield bytes(rule)


def _utf8(escape: re.Match[bytes]) -> bytes:
    """Return the UTF-8 bytes of the code point an escape names, a backslash doubled."""
    short, long = escape.groups()
    encoded = chr(int(short or long, 16)).encode(errors="surrogatepass")
    return encoded.replace(b"\\", _ESCAPED_BACKSLASH)


def _unescaped(value: bytes) -> bytes:
    """Return an escaped value decoded as udev decodes it, a code point as its UTF-8."""
    # udev ends a line at a NUL byte, so the placeholder clashes with no value byte.
    hidden = value.replace(_ESCAPED_BACKSLASH, _PLACEHOLDER)
    hidden = _CODE_POINT_ESCAPE.sub(_utf8, hidden.replace(b"\\s", b" "))
    python_escapes = hidden.replace(_PLACEHOLDER, _ESCAPED_BACKSLASH)
    return python_escapes.decode("unicode_escape").encode("latin-1")


def _is_read(pair: re.Match[bytes]) -> bool:
    """Report whether a udev release reads a pair's value and the prefix before it."""
    escaped = pair["escaped"]
    if escaped is not None and not _ESCAPED_TEXT.fullmatch(escaped):
        return False
    prefix = pair["plain_prefix"] if escaped is None else pair["escaped_prefix"]
    if b"i" not in prefix:
        return True
    key_takes_caseless = pair["key"] not in _CASELESS_REFUSED_KEYS
    return key_takes_caseless and pair["operator"] in _COMPARISONS


def _value(pair: re.Match[bytes]) -> bytes:
    """Return a pair's value as udev decodes it."""
    escaped = pair["escaped"]
    if escaped is None:
        return pair["plain"].replace(b'\\"', b'"')
    return _unescaped(escaped)


def _udev_219_key(key: bytes) -> bytes:
    """Return the key udev 219 reads a name as, its RUN, IMPORT, TEST or NAME prefix."""
    prefixes = (prefix for prefix in _UDEV_219_KEY_PREFIXES if key.startswith(prefix))
    return next(prefixes, key)


def _udev_219_takes(key: bytes, operator: bytes) -> bool:
    """Report whether udev 219 takes an operator for a key."""
    if operator == b"-=":
        return key == b"TAG"
    return operator in _COMPARISONS or key not in _MATCH_ONLY_KEYS


def _udev_252_takes(key: bytes, operator: bytes) -> bool:
    """Report whether udev 252 and later take an operator for a key."""
    if operator == b"-=":
        return key == b"TAG"
    if operator in _COMPARISONS:
        return key not in _UDEV_252_ASSIGNMENT_ONLY_KEYS
    if key in _BRANCH_KEYS:
        return operator == b"="
    return key not in _UDEV_252_MATCH_ONLY_KEYS


def _udev_219_keeps(pair: _Pair, braced: bool, operator: bytes) -> bool:
    """Report whether udev 219 knows a key, the braces after it and its operator."""
    if not _udev_219_takes(pair.key, operator):
        return False
    if pair.key in _UDEV_219_KEY_PREFIXES:
        return True
    if not braced:
        return pair.key in _UDEV_219_PLAIN_KEYS
    return pair.attribute is not None and pair.key in _UDEV_219_ATTRIBUTE_KEYS


def _udev_219_pairs(rule: bytes) -> list[_Pair]:
    """Return the pairs udev 219 reads before one it fails to read, none if it drops."""
    pairs: list[_Pair] = []
    position = 0
    while written := _UDEV_219_PAIR.match(rule, position):
        name, brace, braced = written["key"].partition(b"{")
        attribute, closed, _ = braced.partition(b"}")
        key = _udev_219_key(name)
        pair = _Pair(key, attribute if closed else None, written["value"])
        if not _udev_219_keeps(pair, bool(brace), written["operator"]):
            return []
        pairs.append(pair)
        position = written.end()
    return pairs


def _is_file_mode(attribute: bytes) -> bool:
    """Report whether udev 252 and later take a TEST attribute, empty or a file mode."""
    if not attribute:
        return True
    mode = _FILE_MODE.fullmatch(attribute)
    if mode is None:
        return False
    significant_digits = mode["digits"].lstrip(b"0")
    if len(significant_digits) > _UNSIGNED_LONG_OCTAL_DIGITS:
        return False
    number = int(significant_digits or b"0", 8)
    if number >= _UNSIGNED_LONG_RANGE:
        return False
    # strtoul() negates a value after a minus sign modulo the range of unsigned long.
    if mode["sign"] == b"-":
        number = (_UNSIGNED_LONG_RANGE - number) % _UNSIGNED_LONG_RANGE
    return number <= _HIGHEST_FILE_MODE


def _udev_252_keeps(pair: re.Match[bytes]) -> bool:
    """Report whether udev 252 and later know a pair's key, its form and operator."""
    key, attribute = pair["key"], pair["attribute"]
    if not _udev_252_takes(key, pair["operator"]):
        return False
    if attribute is None:
        return key in _UDEV_252_PLAIN_KEYS
    if key == b"TEST":
        return _is_file_mode(attribute)
    if key in _UDEV_252_ATTRIBUTES_BY_KEY:
        return attribute in _UDEV_252_ATTRIBUTES_BY_KEY[key]
    return key in _UDEV_252_ATTRIBUTE_KEYS


def _udev_252_pairs(rule: bytes) -> list[_Pair]:
    """Return the pairs of a rule udev 252 and later keep, none if they drop it."""
    pairs: list[_Pair] = []
    position = 0
    while (pair := _PAIR.match(rule, position)) and _is_read(pair):
        if not _udev_252_keeps(pair):
            return []
        pairs.append(_Pair(pair["key"], pair["attribute"], _value(pair)))
        position = pair.end()
    return [] if rule[position:].strip(_PAIR_SEPARATORS) else pairs


def _command_pairs(content: bytes) -> Iterator[_Pair]:
    """Yield the command keys udev 252 and later, then udev 219, take from a file."""
    readers = (
        (_udev_252_rules, _udev_252_pairs),
        (_udev_219_rules, _udev_219_pairs),
    )
    for rules, pairs in readers:
        for rule in dict.fromkeys(rules(content)):
            yield from (pair for pair in pairs(rule) if pair.key in _COMMAND_KEYS)


def _words(command: str) -> Iterator[tuple[str, int]]:
    """Yield each word udev splits a trimmed command into, unquoted, with its end."""
    word: list[str] = []
    for part in _WORD_PART.finditer(command):
        if part["blanks"] is None:
            word.append(part["single"] or part["double"] or part["plain"] or "")
        else:
            yield "".join(word), part.start()
            word.clear()
    yield "".join(word), len(command)


def _written_first_word(command: str) -> str:
    """Return the first word of a trimmed command line as written, quotes kept."""
    return re.split(f"[{_WHITESPACE}]", command, maxsplit=1)[0]


def _program(command: str) -> str:
    """Return the program a trimmed command line runs, its first word unquoted."""
    return next(_words(command))[0]


def _runs_program(key: bytes, attribute: bytes | None, command: str) -> bool:
    """Report whether some udev release from 219 on starts a program for a key."""
    if key == b"IMPORT":
        builtin = _written_first_word(command) in _UDEV_219_BUILTINS
        return attribute == b"program" and not builtin
    if key == b"RUN":
        return attribute in (None, b"program")
    return attribute is None


def _loads_modules(key: bytes, attribute: bytes | None, command: str) -> bool:
    """Report whether a key has the kmod builtin of udev load a module it names."""
    if (key, attribute) not in _BUILTIN_KEY_ATTRIBUTES or not _KMOD_NAME.match(command):
        return False
    words = _words(command)
    next(words)
    action, action_end = next(words)
    # udev fills in substitutions before it splits the line, so one can spell load.
    if any(sign in action for sign in _SUBSTITUTION_SIGNS):
        return True
    if action != "load":
        return False
    return not _NO_MODULE_NAMED.fullmatch(command, action_end)


def _rule_commands(content: bytes) -> list[tuple[str, str]]:
    """Return each key that starts a program or loads a module, as label and command."""
    commands: dict[tuple[str, str], None] = {}
    for key, attribute, value in dict.fromkeys(_command_pairs(content)):
        command = value.decode(errors="backslashreplace").strip(_WHITESPACE)
        if command and _runs_program(key, attribute, command):
            commands[key.decode(), command] = None
        if _loads_modules(key, attribute, command):
            commands[key.decode() + _BUILTIN_LABEL, command] = None
    return list(commands)


@register_plugin
class UdevRuleCommand(LinuxPlugin):
    """Detects the programs udev rules run and the kernel modules they load."""

    definition = CheckDefinition(
        id="udev_rule_command",
        technique="Udev Rule Command",
        mitre_id="T1546.017",
        description=(
            "A RUN, PROGRAM or IMPORT{program} key of a udev rule starts its "
            "program as root each time a device event matches the rule."
        ),
        targets=(FileTarget(paths=_RULES_DIRECTORIES_BY_PRIORITY),),
    )

    def run(self) -> list[Finding]:
        """Report every program the rules files in force run and every module load."""
        findings: list[Finding] = []
        for path in self._rules_files_in_force():
            evidence = (FileWriteTime(path=path),)
            findings.extend(
                self._finding(path, label, command, evidence)
                for label, command in _rule_commands(
                    self._read_bytes(path, _MAX_RULES_FILE_BYTES)
                )
            )
        return findings

    def _rules_files_in_force(self) -> Iterator[str]:
        """Yield the rules files udev reads, each name taken from its first folder."""
        names: set[str] = set()
        for hit in read_targets(self.definition.targets, self.context):
            name = hit.path.rpartition("/")[2]
            if _is_rules_file(name) and name not in names:
                names.add(name)
                yield hit.path

    def _finding(
        self, path: str, label: str, command: str, evidence: tuple[FileWriteTime]
    ) -> Finding:
        """Build one key's row, a module load or a substitution left unresolved."""
        loads_modules = label.endswith(_BUILTIN_LABEL)
        program = _program(command)
        names_no_file = loads_modules or program.startswith(_SUBSTITUTION_SIGNS)
        description = (
            "A key of a udev rule that runs the kmod builtin loads the kernel modules "
            "it names each time a device event matches the rule."
        )
        return self.make_finding(
            path=f"{path} [{label}]",
            value=command,
            access=AccessLevel.ROOT,
            description=description if loads_modules else "",
            command="" if names_no_file else None,
            resolve_target="" if names_no_file else self._file(program),
            time_evidence=evidence,
        )

    def _file(self, program: str) -> str:
        """Return the file udev runs for a relative program, else empty."""
        if program.startswith("/"):
            return ""
        paths = [f"{directory}/{program}" for directory in _PROGRAM_DIRECTORIES]
        return next(filter(self.filesystem.is_file, paths), paths[0])
