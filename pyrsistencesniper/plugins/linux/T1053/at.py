"""Detection for jobs queued with at(1)."""

from __future__ import annotations

import bisect
import functools
import posixpath
import re
from datetime import UTC, datetime, timedelta
from typing import Literal, NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.core.timeline import format_ts
from pyrsistencesniper.linux.accounts import (
    ACCOUNTS_FILE,
    MAX_ACCOUNT_BYTES,
    passwd_accounts,
)
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.linux.files import C_LOCALE_CLASSES, Listings, star_joined
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import (
    MAX_SYMLINKS,
    NAME_MAX,
    PATH_MAX,
    byte_length,
    raw_bytes,
    split_path,
)

_SPOOL_DIRECTORIES = (
    "/var/spool/cron/atjobs",
    "/var/spool/at",
    "/var/spool/atjobs",
    "/var/spool/atd",
)
_QUEUE_LETTER_BYTES = 1
_JOB_NUMBER_WIDTH = 5
_RUN_MINUTES_WIDTH = 8
_C_SPACE = " \t\n\v\f\r"
_C_SPACE_BYTES = _C_SPACE.encode("ascii")
_SCANNED_HEX = re.compile(rb"(?:(?P<minus>-)|\+)?(?:0[xX])?(?P<digits>[0-9A-Fa-f]*)")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_LAST_DUE_MINUTE = (datetime.max.replace(tzinfo=UTC) - _EPOCH) // timedelta(minutes=1)
_MAX_JOB_BYTES = 1 << 20
_IMAGE_ENCODING = "utf-8"
_RAW_BYTE_ERRORS = "surrogateescape"

_HEADER = re.compile(
    r"#!/bin/sh\s*#\s*atrun\s*uid=\s*(?P<sign>[+-]?)(?P<digits>[0-9]+)", re.ASCII
)
_UNSIGNED_64_MAX = (1 << 64) - 1
_UNSIGNED_64_DIGITS = len(str(_UNSIGNED_64_MAX))
_UNSIGNED_64_RANGE = _UNSIGNED_64_MAX + 1
_LONG_MAX = (1 << 63) - 1
_LONG_MIN = -_LONG_MAX - 1
_USER_ID_RANGE = 1 << 32
_MUSL_LOADER = re.compile(r"ld-musl-[^/]+\.so\.1")
_PASSWD_SHELL_FIELD = 6

_SYSTEM_SHELL = "/bin/sh"
_MAX_PROGRAM_BYTES = 1 << 22
_ELF_DATA_OFFSET = 5
_ELF_MACHINE_OFFSET = 18
_ELF_MACHINE_END = 20
_ELF_BYTE_ORDERS: dict[int, Literal["little", "big"]] = {1: "little", 2: "big"}
_X86_MACHINES = frozenset({3, 62})

_QUOTE_AND_EXPANSION_CHARACTERS = "\"'`$"
_SEPARATOR_CHARACTERS = " \t;&|()<>"
_QUOTE_AND_EXPANSION_STARTS = frozenset(_QUOTE_AND_EXPANSION_CHARACTERS)
_SEPARATORS = frozenset(_SEPARATOR_CHARACTERS)
_WORD_ENDS = _QUOTE_AND_EXPANSION_CHARACTERS + _SEPARATOR_CHARACTERS
_WORD_RUN = re.compile(rf"(?:\\.|[^\\{re.escape(_WORD_ENDS)}])+")

_VARIABLE_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_ESCAPED_VALUE = r"(?:[^\\$`;&|<>()\s'\"]|\\.|\"\n\")*+"
_SAVED = re.compile(
    rf"(?P<name>{_VARIABLE_NAME})=(?P<value>{_ESCAPED_VALUE})"
    rf"; export {_VARIABLE_NAME}"
)
_ENTERED = re.compile(rf"cd (?P<directory>{_ESCAPED_VALUE}) \|\| \{{")
_WRITTEN_AROUND_COMMANDS = (
    _SAVED,
    _ENTERED,
    re.compile(r"umask [0-7]+"),
    re.compile(r"echo 'Execution directory inaccessible' >&2"),
    re.compile(r"exit 1"),
    re.compile(r"\}"),
)
_PROGRAM_VARIABLES = frozenset({"SHELL", "IFS"})

_HERE_DOCUMENT = re.compile(
    r"\$\{SHELL:-/bin/sh\} << (?P<quote>'?)(?P<delimiter>\w+)(?P=quote)"
)
_BODY_ESCAPE = re.compile(r"\\([\\$`\n])")
_AT_ESCAPE = re.compile(r'\\(.)|"\n"')
_LONE_BYTE = re.compile(r"[\udc80-\udcff]")
_SURROGATE_ESCAPE_BASE = 0xDC00

_UNESCAPED_WILDCARD = re.compile(r"(?:\\.|[^\\*?[])*+[*?[]", re.DOTALL)
_PATTERN_TOKEN = re.compile(r"\\?/|\\.|\\\Z|[^\\/]+", re.DOTALL)
_KEPT_CHARACTER = re.compile(r"\\(.)", re.DOTALL)

_BRACKET_OPEN = ord("[")
_BRACKET_CLOSE = ord("]")
_BYTE_VALUES = 1 << 8
_SIGNED_CHAR_MIN = -(1 << 7)
_BASH_CLASSES: dict[bytes, bytes] = {
    **C_LOCALE_CLASSES,
    b"ascii": rb"\x00-\x7f",
    b"word": rb"0-9A-Za-z_",
}
_COLLATING_SYMBOLS: dict[bytes, bytes] = {
    b"NUL": b"\x00",
    b"SOH": b"\x01",
    b"STX": b"\x02",
    b"ETX": b"\x03",
    b"EOT": b"\x04",
    b"ENQ": b"\x05",
    b"ACK": b"\x06",
    b"alert": b"\x07",
    b"BS": b"\x08",
    b"backspace": b"\x08",
    b"HT": b"\t",
    b"tab": b"\t",
    b"LF": b"\n",
    b"newline": b"\n",
    b"VT": b"\x0b",
    b"vertical-tab": b"\x0b",
    b"FF": b"\x0c",
    b"form-feed": b"\x0c",
    b"CR": b"\r",
    b"carriage-return": b"\r",
    b"SO": b"\x0e",
    b"SI": b"\x0f",
    b"DLE": b"\x10",
    b"DC1": b"\x11",
    b"DC2": b"\x12",
    b"DC3": b"\x13",
    b"DC4": b"\x14",
    b"NAK": b"\x15",
    b"SYN": b"\x16",
    b"ETB": b"\x17",
    b"CAN": b"\x18",
    b"EM": b"\x19",
    b"SUB": b"\x1a",
    b"ESC": b"\x1b",
    b"IS4": b"\x1c",
    b"FS": b"\x1c",
    b"IS3": b"\x1d",
    b"GS": b"\x1d",
    b"IS2": b"\x1e",
    b"RS": b"\x1e",
    b"IS1": b"\x1f",
    b"US": b"\x1f",
    b"space": b" ",
    b"exclamation-mark": b"!",
    b"quotation-mark": b'"',
    b"number-sign": b"#",
    b"dollar-sign": b"$",
    b"percent-sign": b"%",
    b"ampersand": b"&",
    b"apostrophe": b"'",
    b"left-parenthesis": b"(",
    b"right-parenthesis": b")",
    b"asterisk": b"*",
    b"plus-sign": b"+",
    b"comma": b",",
    b"hyphen": b"-",
    b"hyphen-minus": b"-",
    b"minus": b"-",
    b"dash": b"-",
    b"period": b".",
    b"full-stop": b".",
    b"slash": b"/",
    b"solidus": b"/",
    b"zero": b"0",
    b"one": b"1",
    b"two": b"2",
    b"three": b"3",
    b"four": b"4",
    b"five": b"5",
    b"six": b"6",
    b"seven": b"7",
    b"eight": b"8",
    b"nine": b"9",
    b"colon": b":",
    b"semicolon": b";",
    b"less-than-sign": b"<",
    b"equals-sign": b"=",
    b"greater-than-sign": b">",
    b"question-mark": b"?",
    b"commercial-at": b"@",
    b"left-square-bracket": b"[",
    b"backslash": b"\\",
    b"reverse-solidus": b"\\",
    b"right-square-bracket": b"]",
    b"circumflex": b"^",
    b"circumflex-accent": b"^",
    b"underscore": b"_",
    b"grave-accent": b"`",
    b"left-brace": b"{",
    b"left-curly-bracket": b"{",
    b"vertical-line": b"|",
    b"right-brace": b"}",
    b"right-curly-bracket": b"}",
    b"tilde": b"~",
    b"DEL": b"\x7f",
}
_EQUIVALENCE_NAME_LENGTH = 1
_CLASS_MARKS = (b"[:", b":]", max(map(len, _BASH_CLASSES)))
_EQUIVALENCE_MARKS = (b"[=", b"=]", _EQUIVALENCE_NAME_LENGTH)
_SYMBOL_MARKS = (b"[.", b".]", max(map(len, _COLLATING_SYMBOLS)))

_COMPARED_BYTES_PER_LOOK = 128
_MAX_EXPANSION_LOOKS = 1 << 18
_MAX_EXPANSION_CHARACTERS = 6 << 20


class _Shell(NamedTuple):
    """How /bin/sh reads a job: as bash 5.2, or as an Almquist shell such as dash."""

    almquist: bool
    caret_negates: bool
    login_default: bool
    musl_brackets: bool
    signed_ranges: bool

    @property
    def ifs_white_space(self) -> str:
        """Return the IFS characters the shell trims and joins as white space."""
        return " \t\n" if self.almquist else _C_SPACE


def _shell_named(program: str, *, signed_char: bool) -> _Shell:
    """Return how a shell reads a job, an unknown one as bash with SHELL left unset."""
    return _Shell(
        almquist=program in ("dash", "busybox"),
        caret_negates=program != "dash",
        login_default=program == "bash",
        musl_brackets=program == "busybox",
        signed_ranges=program == "dash" and signed_char,
    )


def _elf_machine(image: bytes) -> int | None:
    """Return the machine number of an ELF file, None for another file."""
    if not image.startswith(b"\x7fELF") or len(image) < _ELF_MACHINE_END:
        return None
    order = _ELF_BYTE_ORDERS.get(image[_ELF_DATA_OFFSET])
    if order is None:
        return None
    return int.from_bytes(image[_ELF_MACHINE_OFFSET:_ELF_MACHINE_END], order)


def _scanned_hex(name: bytes, start: int, width: int) -> tuple[int, int] | None:
    """Return the number glibc's %lx reads at a byte within a width, and its end."""
    rest = name[start:]
    begin = start + len(rest) - len(rest.lstrip(_C_SPACE_BYTES))
    number = _SCANNED_HEX.match(name, begin, begin + width)
    if number is None or not number["digits"]:
        return None
    magnitude = int(number["digits"], 16)
    return (-magnitude if number["minus"] else magnitude), number.end()


def _run_time(job_file: str) -> str:
    """Return when atd runs a job, from the minutes its file name holds, or empty."""
    name = raw_bytes(posixpath.basename(job_file))
    job_number = _scanned_hex(name, _QUEUE_LETTER_BYTES, _JOB_NUMBER_WIDTH)
    if job_number is None:
        return ""
    minutes = _scanned_hex(name, job_number[1], _RUN_MINUTES_WIDTH)
    if minutes is None or not 0 <= minutes[0] <= _LAST_DUE_MINUTE:
        return ""
    return format_ts(_EPOCH + timedelta(minutes=minutes[0]))


def _glibc_number(sign: str, magnitude: int) -> int:
    """Return the long glibc's scanf makes of a signed number, held at its limits."""
    return max(-magnitude, _LONG_MIN) if sign == "-" else min(magnitude, _LONG_MAX)


def _musl_number(sign: str, magnitude: int) -> int:
    """Return the number musl's scanf makes, wrapped in 64 bits, all ones past them."""
    if magnitude >= _UNSIGNED_64_RANGE:
        return _UNSIGNED_64_MAX
    return -magnitude if sign == "-" else magnitude


def _owner(text: str, *, musl: bool) -> str:
    """Return the user ID atd scans from a job's header, its low 32 bits, or empty."""
    header = _HEADER.match(text)
    if header is None:
        return ""
    digits = header["digits"].lstrip("0")
    too_long = len(digits) > _UNSIGNED_64_DIGITS
    magnitude = _UNSIGNED_64_RANGE if too_long else int(digits or "0")
    scanned = (_musl_number if musl else _glibc_number)(header["sign"], magnitude)
    return str(scanned % _USER_ID_RANGE)


def _shells_by_user_id(text: str) -> dict[str, str]:
    """Return the login shell of each user ID, from the first account that holds it."""
    shells: dict[str, str] = {}
    for fields, uid in passwd_accounts(text):
        shell = fields[_PASSWD_SHELL_FIELD] if len(fields) > _PASSWD_SHELL_FIELD else ""
        shells.setdefault(str(uid), shell)
    return shells


def _decoded(saved: str) -> str:
    """Return the value an assignment saves, without at's escapes, decoded as UTF-8."""
    value = _AT_ESCAPE.sub(lambda escape: escape.group(1) or "\n", saved)
    return value.encode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS).decode(
        _IMAGE_ENCODING, _RAW_BYTE_ERRORS
    )


def _shown(text: str) -> str:
    """Return text with each byte outside a UTF-8 character as its hex escape."""
    return _LONE_BYTE.sub(
        lambda byte: f"\\x{ord(byte.group()) - _SURROGATE_ESCAPE_BASE:02x}", text
    )


def _fields(value: str, ifs: str, white_space: str) -> list[str]:
    """Split an unquoted expansion at the characters of IFS into the shell's fields."""
    if not ifs:
        return [value] if value else []
    spaces = "".join(dict.fromkeys(char for char in ifs if char in white_space))
    others = "".join(dict.fromkeys(char for char in ifs if char not in white_space))
    value = value.strip(spaces)
    if not value:
        return []
    space, other = f"[{re.escape(spaces)}]", f"[{re.escape(others)}]"
    if not others:
        delimiter = f"{space}+"
    elif not spaces:
        delimiter = other
    else:
        delimiter = f"{space}*{other}{space}*|{space}+"
    fields = re.split(delimiter, value)
    if len(fields) > 1 and not fields[-1]:
        fields.pop()
    return fields


def _ends_in_lone_backslash(text: str) -> bool:
    """Report whether text ends in a backslash that no backslash before it escapes."""
    return (len(text) - len(text.rstrip("\\"))) % 2 == 1


def _unquoted_end(line: str, *, word_start: bool) -> tuple[int, bool]:
    """Return where a quote, a "$" or a comment begins, and if a word starts there."""
    position = 0
    while position < len(line):
        character = line[position]
        if character in _QUOTE_AND_EXPANSION_STARTS or (
            character == "#" and word_start
        ):
            break
        run = _WORD_RUN.match(line, position)
        if run is not None:
            position, word_start = run.end(), False
        elif character in _SEPARATORS:
            position, word_start = position + 1, True
        else:
            break
    return position, word_start


def _ends_in_quoted_newline(line: str, *, closing_quote_first: bool) -> bool:
    """Report whether a line ends in the quote at writes before a newline of a value."""
    before = line[:-1]
    if not line.endswith('"') or _ends_in_lone_backslash(before):
        return False
    return bool(before) or not closing_quote_first


def _logical_line(text: str, start: int) -> tuple[str, list[str], int]:
    """Return the line the shell reads at start, its rows and where the next begins."""
    joined: list[str] = []
    rows: list[str] = []
    position = start
    word_start = True
    quoted = closing_quote_first = False
    while True:
        end = text.find("\n", position)
        end = len(text) if end < 0 else end
        line = text[position:end]
        position = end + 1
        if not quoted:
            stop, word_start = _unquoted_end(line, word_start=word_start)
            if line.startswith("#", stop):
                if line[:stop].strip(" \t"):
                    rows.append(_shown(line.strip(" \t")))
                joined.append(line[:stop])
                return "".join(joined), rows, position
            quoted = line[stop : stop + 1] in _QUOTE_AND_EXPANSION_STARTS
        row = _shown(line.strip(" \t"))
        if _ends_in_lone_backslash(line):
            if row != "\\":
                rows.append(row)
            joined.append(line[:-1])
            closing_quote_first = False
            continue
        rows.append(row)
        joined.append(line)
        if _ends_in_quoted_newline(
            line, closing_quote_first=closing_quote_first
        ) and text.startswith('"', position):
            joined.append("\n")
            closing_quote_first = True
            continue
        return "".join(joined), rows, position


def _fed(body: str, *, bare: bool) -> str:
    """Return the text a here-document hands its program, its expansions as written."""
    if not bare:
        return body
    return _BODY_ESCAPE.sub(lambda escape: escape.group(1).replace("\n", ""), body)


def _body(
    text: str, start: int, delimiter: str, *, bare: bool, joined_delimiter: bool
) -> tuple[str, int]:
    """Return what a here-document feeds its program and where the shell reads on."""
    position = logical_start = start
    continued = False
    length = 0
    while position <= len(text):
        end = text.find("\n", position)
        end = len(text) if end < 0 else end
        line = text[position:end]
        if not continued:
            if line == delimiter:
                return _fed(text[start:position], bare=bare), end + 1
            logical_start, length = position, 0
        continues = bare and _ends_in_lone_backslash(line)
        length += len(line) - continues
        if (
            joined_delimiter
            and continued
            and not continues
            and length == len(delimiter)
            and text[logical_start:end].replace("\\\n", "") == delimiter
        ):
            return _fed(text[start:logical_start], bare=bare), end + 1
        continued = continues
        position = end + 1
    return _fed(text[start:], bare=bare), position


def _shell_input(text: str) -> str:
    """Return a job's text as the shell reads it, its NUL bytes dropped."""
    return text.replace("\x00", "")


def _written_by_at(line: str) -> bool:
    """Report whether a line is empty or has a shape at writes around the commands."""
    return not line or any(
        pattern.fullmatch(line) for pattern in _WRITTEN_AROUND_COMMANDS
    )


def _sets_the_program(line: str) -> bool:
    """Report whether a line saves SHELL or IFS or enters a directory."""
    saved = _SAVED.fullmatch(line)
    if saved is not None:
        return saved["name"] in _PROGRAM_VARIABLES
    return _ENTERED.fullmatch(line) is not None


def _body_rows(body: str) -> list[str]:
    """Return the rows of the lines a here-document feeds its program."""
    commands: list[str] = []
    position = 0
    while position <= len(body):
        line, rows, position = _logical_line(body, position)
        line = line.strip(" \t")
        if not _written_by_at(line) or _sets_the_program(line):
            commands.extend(rows)
    return commands


def _entered_directory(written: str) -> str:
    """Return the directory a cd line enters, empty if CDPATH or a pattern picks it."""
    directory = _decoded(written)
    if not directory.startswith("/") or _UNESCAPED_WILDCARD.match(written):
        return ""
    return directory


def _escaped_byte(byte: int) -> bytes:
    """Return a byte as the hex escape an expression matches as that byte alone."""
    return b"\\x%02x" % byte


def _plain_byte(spelled: bytes, index: int) -> tuple[int, int]:
    """Return the byte at a place of a pattern, a backslash keeping the one after it."""
    if spelled[index] == ord("\\") and index + 1 < len(spelled):
        return spelled[index + 1], index + 2
    return spelled[index], index + 1


def _collating_byte(name: bytes) -> int | bytes:
    """Return the byte a bash collating symbol names, or nothing for an unknown name."""
    if len(name) == 1:
        return name[0]
    character = _COLLATING_SYMBOLS.get(name)
    return b"" if character is None else character[0]


def _opens_range(spelled: bytes, index: int) -> bool:
    """Report whether the hyphen at a place joins two bracket members into a range."""
    after = spelled[index + 1 : index + 2]
    return spelled.startswith(b"-", index) and after not in (b"", b"]")


def _byte_span(low: int, high: int) -> bytes:
    """Return the expression of the bytes from low to high, nothing if it runs back."""
    if low > high:
        return b""
    return _escaped_byte(low) + b"-" + _escaped_byte(high)


def _as_signed_char(byte: int) -> int:
    """Return the number a signed C char holds for a byte."""
    return byte - _BYTE_VALUES if byte >= -_SIGNED_CHAR_MIN else byte


def _byte_range(low: int, high: int | bytes, *, signed: bool) -> bytes:
    """Return a range's expression, nothing for one that runs back or to no byte."""
    if isinstance(high, bytes):
        return b""
    if not signed:
        return _byte_span(low, high)
    first, last = _as_signed_char(low), _as_signed_char(high)
    negative = b""
    if first < 0:
        negative = _byte_span(first + _BYTE_VALUES, min(last, -1) + _BYTE_VALUES)
    return negative + _byte_span(max(first, 0), last)


def _bracket_expression(members: list[bytes], *, negated: bool) -> bytes:
    """Return the expression of a bracket's members, any byte or none for no member."""
    body = b"".join(dict.fromkeys(members))
    if not body:
        return b"." if negated else b"(?!)"
    return b"[^%s]" % body if negated else b"[%s]" % body


class _Brackets:
    """Reads the brackets of one pattern part as the shell does, no stretch twice."""

    def __init__(self, spelled: bytes, shell: _Shell) -> None:
        self.spelled = spelled
        self.shell = shell
        self.open_from: set[int] = set()
        self.mark_starts: dict[bytes, list[int]] = {}

    def read(self, start: int) -> tuple[bytes, int] | None:
        """Return the expression and end of the bracket at a place, None if open."""
        if self.shell.musl_brackets:
            return self._musl_bracket(start)
        return self._shell_bracket(start)

    def _next_mark(self, mark: bytes, index: int) -> int:
        """Return where a mark next starts at or after a place of the part, or -1."""
        starts = self.mark_starts.get(mark)
        if starts is None:
            found = re.finditer(re.escape(mark), self.spelled)
            starts = self.mark_starts[mark] = [match.start() for match in found]
        place = bisect.bisect_left(starts, index)
        return starts[place] if place < len(starts) else -1

    def _named(
        self, index: int, marks: tuple[bytes, bytes, int]
    ) -> tuple[bytes, int] | None:
        """Return the name and end of a member like [:digit:], empty when too long."""
        opening, closing, longest = marks
        if not self.spelled.startswith(opening, index):
            return None
        start = index + len(opening)
        close = self._next_mark(closing, start)
        if close < 0:
            return None
        name = self.spelled[start:close] if close - start <= longest else b""
        return name, close + len(closing)

    def _member(self, index: int) -> tuple[int | bytes, int]:
        """Return the member at a place as a byte or an expression, and its end."""
        if self.spelled[index] != _BRACKET_OPEN:
            return _plain_byte(self.spelled, index)
        named = self._named(index, _CLASS_MARKS)
        if named is not None:
            name, end = named
            classes = C_LOCALE_CLASSES if self.shell.almquist else _BASH_CLASSES
            if name in classes:
                return classes[name], end
            if not self.shell.almquist:
                return b"", end
        if not self.shell.almquist:
            equivalent = self._named(index, _EQUIVALENCE_MARKS)
            if (
                equivalent is not None
                and len(equivalent[0]) == _EQUIVALENCE_NAME_LENGTH
            ):
                return equivalent[0][0], equivalent[1]
            symbol = self._named(index, _SYMBOL_MARKS)
            if symbol is not None:
                return _collating_byte(symbol[0]), symbol[1]
        return _plain_byte(self.spelled, index)

    def _range_end(self, index: int) -> tuple[int | bytes, int]:
        """Return the byte or nothing that ends a range, and where it ends."""
        symbol = None if self.shell.almquist else self._named(index, _SYMBOL_MARKS)
        if symbol is not None:
            return _collating_byte(symbol[0]), symbol[1]
        return _plain_byte(self.spelled, index)

    def _shell_bracket(self, start: int) -> tuple[bytes, int] | None:
        """Return a bracket as bash or dash reads it, None if it stays open."""
        spelled = self.spelled
        index = start + 1
        negations = b"!^" if self.shell.caret_negates else b"!"
        negated = index < len(spelled) and spelled[index] in negations
        index += negated
        members: list[bytes] = []
        visited: list[int] = []
        first = True
        while index < len(spelled):
            if not first:
                if index in self.open_from:
                    break
                if spelled[index] == _BRACKET_CLOSE:
                    return _bracket_expression(members, negated=negated), index + 1
                visited.append(index)
            first = False
            member, index = self._member(index)
            if isinstance(member, bytes):
                members.append(member)
            elif _opens_range(spelled, index):
                high, index = self._range_end(index + 1)
                signed = self.shell.signed_ranges
                members.append(_byte_range(member, high, signed=signed))
            else:
                members.append(_escaped_byte(member))
        self.open_from.update(visited)
        return None

    def _musl_bracket(self, start: int) -> tuple[bytes, int] | None:
        """Return a bracket as the fnmatch of musl reads it, None if it stays open."""
        spelled = self.spelled
        index = start + 1
        negated = index < len(spelled) and spelled[index] in b"!^"
        index += negated
        members: list[bytes] = []
        previous = spelled[index - 1]
        if index < len(spelled) and spelled[index] in b"]-":
            previous = spelled[index]
            members.append(_escaped_byte(previous))
            index += 1
        visited: list[int] = []
        while index < len(spelled) and index not in self.open_from:
            byte = spelled[index]
            if byte == _BRACKET_CLOSE:
                return _bracket_expression(members, negated=negated), index + 1
            visited.append(index)
            after = spelled[index + 1 : index + 2]
            if byte == _BRACKET_OPEN and after in (b":", b".", b"="):
                close = self._next_mark(after + b"]", index + 2)
                if close < 0:
                    break
                if after == b":":
                    name = spelled[index + 2 : close]
                    members.append(C_LOCALE_CLASSES.get(name, b""))
                index = close + 2
                continue
            if _opens_range(spelled, index):
                members.append(_byte_range(previous, after[0], signed=False))
            else:
                previous = byte
                members.append(_escaped_byte(byte))
            index += 1
        self.open_from.update(visited)
        return None


class _NameTest(NamedTuple):
    """The test a shell makes of the names of a folder for one wildcard part."""

    expression: re.Pattern[bytes]
    starts_with_period: bool
    bytes_after_first_star: int

    def matches(self, name: bytes) -> bool:
        """Report whether a name matches; a leading period must lead the part too."""
        if name.startswith(b".") and not self.starts_with_period:
            return False
        return self.expression.match(name) is not None


_NEVER_MATCHES = _NameTest(
    re.compile(b"(?!)"), starts_with_period=False, bytes_after_first_star=0
)


def _read_part(part: str, shell: _Shell) -> str | _NameTest:
    """Return a pattern part as the name it spells, or the test the shell makes."""
    spelled = raw_bytes(part)
    brackets = _Brackets(spelled, shell)
    last_close = spelled.rfind(_BRACKET_CLOSE)
    runs: list[list[bytes]] = [[]]
    wild = False
    index = needed = 0
    while index < len(spelled):
        byte = spelled[index]
        if byte == ord("*"):
            runs.append([])
            wild, index = True, index + 1
            continue
        needed += 1
        if needed > NAME_MAX:
            return _NEVER_MATCHES
        if byte == ord("?"):
            runs[-1].append(b".")
            wild, index = True, index + 1
            continue
        if byte == _BRACKET_OPEN and last_close > index + 1:
            bracket = brackets.read(index)
            if bracket is not None:
                expression, index = bracket
                runs[-1].append(expression)
                wild = True
                continue
        literal, index = _plain_byte(spelled, index)
        runs[-1].append(_escaped_byte(literal))
    drops_last_backslash = not shell.almquist and _ends_in_lone_backslash(part)
    if not wild:
        name = _KEPT_CHARACTER.sub(r"\1", part)
        return name[:-1] if drops_last_backslash else name
    if drops_last_backslash:
        return _NEVER_MATCHES
    body = star_joined([b"".join(run) for run in runs])
    return _NameTest(
        expression=re.compile(rb"(?s:%s)\Z" % body),
        starts_with_period=spelled.startswith((b".", b"\\.")),
        bytes_after_first_star=needed - len(runs[0]),
    )


def _pattern_pieces(field: str) -> list[tuple[str, str]]:
    """Split a pattern at its slashes into parts, each with the slashes before it."""
    pieces: list[tuple[str, str]] = []
    slashes: list[str] = []
    part: list[str] = []
    for token in _PATTERN_TOKEN.findall(field):
        if token.endswith("/"):
            if part:
                pieces.append(("".join(slashes), "".join(part)))
                slashes, part = [], []
            slashes.append("/")
        else:
            part.append(token)
    pieces.append(("".join(slashes), "".join(part)))
    return pieces


class _Spot(NamedTuple):
    """Where a path the shell builds leads, empty if unknown, and links on its way."""

    resolved: str
    links: int


class _Entry(NamedTuple):
    """Whether an image path is a folder, and the target of a link to one."""

    directory: bool | None
    target: str


_ROOT = _Spot("/", 0)
_UNREAD = _Entry(directory=False, target="")

_Segment = tuple[list[tuple[str, str]], tuple[str, _NameTest] | None]


def _segments(pieces: list[tuple[str, str | _NameTest]]) -> list[_Segment]:
    """Group the pieces of a pattern into runs of literal names up to each wildcard."""
    segments: list[_Segment] = []
    names: list[tuple[str, str]] = []
    for slashes, read in pieces:
        if isinstance(read, str):
            names.append((slashes, read))
        else:
            segments.append((names, (slashes, read)))
            names = []
    if names:
        segments.append((names, None))
    return segments


class _Expansion:
    """Pathname expansion of the SHELL fields of one run, against the image."""

    def __init__(self, filesystem: PosixImage, shell: _Shell) -> None:
        self.filesystem = filesystem
        self.shell = shell
        self.listings = Listings(_MAX_EXPANSION_LOOKS)
        self.characters_left = _MAX_EXPANSION_CHARACTERS
        self.parts: dict[str, str | _NameTest] = {}
        self.entries: dict[str, _Entry] = {}
        self.working_directories: dict[str, _Spot | None] = {}
        self.expanded: dict[tuple[str, str], str | None] = {}

    @property
    def spent(self) -> bool:
        """Report whether the run's patterns used up their looks or their characters."""
        return self.listings.spent or self.characters_left < 0

    def spend(self, characters: int) -> bool:
        """Count characters the patterns build and report whether they were allowed."""
        self.characters_left -= characters
        return self.characters_left >= 0

    def words(self, field: str, directory: str) -> str | None:
        """Return the paths a field names, else the field itself, None past a bound."""
        if not _UNESCAPED_WILDCARD.match(field):
            return field
        absolute = field.startswith(("/", "\\/"))
        key = (field, "" if absolute else directory)
        if key not in self.expanded:
            self.expanded[key] = (
                None
                if self.spent
                else self._expand(field, directory, absolute=absolute)
            )
        words = self.expanded[key]
        if words is None:
            return None
        if not words:
            return field
        return words if self.spend(len(words) + 1) else None

    def _expand(self, field: str, directory: str, *, absolute: bool) -> str | None:
        """Return the sorted paths a pattern names joined by blanks, empty for none."""
        pieces = [
            (slashes, self._part(part)) for slashes, part in _pattern_pieces(field)
        ]
        reads = [read for _slashes, read in pieces]
        if any(read is _NEVER_MATCHES for read in reads):
            return ""
        if all(isinstance(read, str) for read in reads):
            return ""
        start = _ROOT if absolute else self._working_directory(directory)
        paths = [] if start is None else [("", start)]
        segments = _segments(pieces)
        globbed = False
        for index, (names, wildcard) in enumerate(segments):
            last = index == len(segments) - 1
            if names:
                ends = last and wildcard is None
                paths = self._walked(paths, names, globbed=globbed, ends=ends)
            if wildcard is not None:
                slashes, test = wildcard
                paths = self._listed(paths, slashes, test, globbed=globbed, ends=last)
                globbed = True
            if self.spent:
                return None
            if not paths:
                return ""
        return " ".join(sorted((text for text, _spot in paths), key=raw_bytes))

    def _part(self, text: str) -> str | _NameTest:
        """Return a part as its name or the test the shell makes of names, read once."""
        read = self.parts.get(text)
        if read is None:
            read = self.parts[text] = _read_part(text, self.shell)
        return read

    def _separator(self, slashes: str, *, globbed: bool) -> str:
        """Return the slashes the shell writes before a part of a path it builds."""
        if slashes and globbed and not self.shell.almquist:
            return "/"
        return slashes

    def _opening(self, slashes: str, *, globbed: bool) -> str:
        """Return the slashes that end a folder the shell opens to read a part."""
        if globbed and not self.shell.almquist:
            return "/" if len(slashes) > 1 else ""
        return slashes

    def _walked(
        self,
        paths: list[tuple[str, _Spot]],
        names: list[tuple[str, str]],
        *,
        globbed: bool,
        ends: bool,
    ) -> list[tuple[str, _Spot]]:
        """Return where each path leads through names, the last by lstat if it ends."""
        steps = [
            (self._separator(slashes, globbed=globbed), name) for slashes, name in names
        ]
        tail = "".join(separator + name for separator, name in steps)
        walked: list[tuple[str, _Spot]] = []
        for text, spot in paths:
            built = text + tail
            if byte_length(built) >= PATH_MAX:
                continue
            length = len(text)
            reached: _Spot | None = spot
            for position, (separator, name) in enumerate(steps):
                length += len(separator) + len(name)
                if reached is None or not self.spend(length):
                    break
                final = ends and position == len(steps) - 1
                reached = self._step(reached, name, follow=not final)
            if self.spent:
                return []
            if reached is not None and (not ends or self._exists(reached)):
                walked.append((built, reached))
        return walked

    def _listed(
        self,
        paths: list[tuple[str, _Spot]],
        slashes: str,
        test: _NameTest,
        *,
        globbed: bool,
        ends: bool,
    ) -> list[tuple[str, _Spot]]:
        """Return the paths a wildcard part names, a last part's at any length."""
        opening = self._opening(slashes, globbed=globbed)
        separator = self._separator(slashes, globbed=globbed)
        found: list[tuple[str, _Spot]] = []
        for text, spot in paths:
            if byte_length(text + opening or ".") >= PATH_MAX:
                continue
            for name in self._matching(spot, test):
                built = f"{text}{separator}{name}"
                if not self.spend(len(built)):
                    return []
                if ends:
                    found.append((built, spot))
                    continue
                if byte_length(built) >= PATH_MAX:
                    continue
                reached = self._step(spot, name)
                if reached is not None:
                    found.append((built, reached))
        return found

    def _matching(self, spot: _Spot, test: _NameTest) -> list[str]:
        """Return the names a wildcard part matches in the folder a path leads to."""
        if not spot.resolved or self._entry(spot.resolved).directory is not True:
            return []
        names = list(self.listings.names(self.filesystem, spot.resolved))
        if self.shell.almquist:
            names = [".", "..", *names]
        raw_names = [raw_bytes(name) for name in names]
        compared = test.bytes_after_first_star * sum(map(len, raw_names))
        looks = 1 + len(names) + compared // _COMPARED_BYTES_PER_LOOK
        if not self.listings.look(looks):
            return []
        return [
            name
            for name, raw in zip(names, raw_names, strict=True)
            if test.matches(raw)
        ]

    def _step(self, spot: _Spot, name: str, *, follow: bool = True) -> _Spot | None:
        """Return where a name leads the kernel from a folder, None where it stops."""
        resolved, links = spot
        pending = [name]
        while pending and resolved:
            directory = self._entry(resolved).directory
            if directory is None:
                resolved = ""
                break
            if not directory:
                return None
            name = pending.pop()
            if name == "..":
                resolved = resolved.rpartition("/")[0] or "/"
                continue
            if name in ("", "."):
                continue
            path = f"{resolved.rstrip('/')}/{name}"
            target = self._entry(path).target if follow or pending else ""
            if not target:
                resolved = path
                continue
            links += 1
            if links > MAX_SYMLINKS:
                return None
            if target.startswith("/"):
                resolved = "/"
            pending.extend(reversed(split_path(target)))
        return _Spot(resolved, links)

    def _exists(self, spot: _Spot) -> bool:
        """Report whether the last entry of a path is in the image or left unknown."""
        path = spot.resolved
        if not path or self._entry(path).directory is not False:
            return True
        if self.filesystem.link_target(path):
            return True
        return self.filesystem.is_file(path) is not False

    def _entry(self, path: str) -> _Entry:
        """Return what the image holds at a resolved path, asked once per run."""
        entry = self.entries.get(path)
        if entry is not None:
            return entry
        if not self.listings.ask(path):
            return _UNREAD
        directory = self.filesystem.is_dir(path)
        target = self.filesystem.link_target(path) if directory else ""
        entry = self.entries[path] = _Entry(directory, target)
        return entry

    def _working_directory(self, directory: str) -> _Spot | None:
        """Return the folder a job's cd line enters, None where the job enters none."""
        if not directory:
            return None
        if directory not in self.working_directories:
            spot = _ROOT
            for name in split_path(directory):
                reached = self._step(spot, name)
                if reached is None:
                    self.working_directories[directory] = None
                    break
                spot = reached
            else:
                self.working_directories[directory] = _Spot(spot.resolved, 0)
        return self.working_directories[directory]


class _Job:
    """Reads one job file the way the shell behind /bin/sh reads it."""

    def __init__(self, expansion: _Expansion, inherited_shell: str) -> None:
        self.expansion = expansion
        self.shell = expansion.shell
        self.inherited_shell = inherited_shell
        self.saved_shell: str | None = None
        self.ifs = " \t\n"
        self.directory = ""
        self.program: str | None = None
        self.only_at_lines = True
        self.open_blocks = 0
        self.allowance = 0
        self.truncated = False
        self.programs: dict[tuple[str, str, str], str | None] = {}

    def commands(self, text: str) -> list[str]:
        """Return the command lines the job runs, without what at wrote around them."""
        text = _shell_input(text)
        self.allowance = len(text)
        commands: list[str] = []
        position = 0
        while position <= len(text):
            line, rows, position = _logical_line(text, position)
            line = line.strip(" \t")
            if not line:
                continue
            here_document = _HERE_DOCUMENT.fullmatch(line)
            if here_document is None:
                commands.extend(self._statement(line, rows))
                continue
            commands.extend(self._started(rows))
            if self.only_at_lines:
                body, position = _body(
                    text,
                    position,
                    here_document["delimiter"],
                    bare=not here_document["quote"],
                    joined_delimiter=not self.shell.almquist,
                )
                commands.extend(_body_rows(body))
        return [command for command in commands if command]

    @property
    def _runs_in_place(self) -> bool:
        """Report whether the line read now runs where it stands in the job."""
        return self.only_at_lines and not self.open_blocks

    def _statement(self, line: str, rows: list[str]) -> list[str]:
        """Return the rows of a line outside a here-document, noting what it saves."""
        saved = _SAVED.fullmatch(line)
        if saved is not None and saved["name"] in _PROGRAM_VARIABLES:
            return self._saved(saved["name"], saved["value"], rows)
        entered = _ENTERED.fullmatch(line)
        if entered is not None:
            return self._entered(entered["directory"], rows)
        if line == "}":
            self.open_blocks = max(self.open_blocks - 1, 0)
        elif not _written_by_at(line):
            self.only_at_lines = False
            return rows
        return []

    def _saved(self, name: str, written: str, rows: list[str]) -> list[str]:
        """Return the rows of a line saving SHELL or IFS, keeping a value it sets."""
        if not self._runs_in_place:
            return rows
        if name == "SHELL":
            self.saved_shell = _decoded(written)
        else:
            self.ifs = _decoded(written)
        self.program = None
        return []

    def _entered(self, written: str, rows: list[str]) -> list[str]:
        """Return the rows of a cd line, which opens a block, keeping where it goes."""
        runs_in_place = self._runs_in_place
        self.open_blocks += 1
        if not runs_in_place:
            return rows
        self.directory = _entered_directory(written)
        self.program = None
        return []

    def _started(self, rows: list[str]) -> list[str]:
        """Return the program a here-document line starts, or the line past a bound."""
        if self.program is None:
            shell_variable = (
                self.inherited_shell if self.saved_shell is None else self.saved_shell
            )
            shell_value = shell_variable or _SYSTEM_SHELL
            key = (shell_value, self.ifs, self.directory)
            if key not in self.programs:
                self.programs[key] = self._command_line(shell_value)
            program = self.programs[key]
            if program is None:
                self.truncated = True
                return rows
            self.program = program
        return [self.program]

    def _command_line(self, shell_value: str) -> str | None:
        """Return the command line a SHELL value makes, or None past a bound."""
        cost = len(shell_value) + len(self.ifs)
        if cost > self.allowance:
            return None
        self.allowance -= cost
        fields = _fields(shell_value, self.ifs, self.shell.ifs_white_space)
        if not fields or not fields[0]:
            return ""
        words: list[str] = []
        for field in fields:
            word = self.expansion.words(field, self.directory)
            if word is None:
                return None
            words.append(word)
        return _shown(" ".join(words))


@register_plugin
class AtJob(LinuxPlugin):
    """Detects the commands of jobs waiting in the at queue."""

    definition = CheckDefinition(
        id="at_job",
        technique="At Job",
        mitre_id="T1053.002",
        description=(
            "A job queued with at(1) runs its commands once at the queued time, "
            "as the account that queued it."
        ),
        targets=(FileTarget(paths=_SPOOL_DIRECTORIES),),
    )

    @functools.cached_property
    def _shell(self) -> _Shell:
        """Return how /bin/sh reads a job, following a link the bodyfile records."""
        program = self.filesystem.real_path(_SYSTEM_SHELL)
        name = posixpath.basename(program)
        signed_char = name == "dash" and self._built_for_x86(program)
        return _shell_named(name, signed_char=signed_char)

    def _built_for_x86(self, program: str) -> bool:
        """Report whether a program is built for x86, where a C char is signed."""
        try:
            image = self.filesystem.read_bytes(program, _MAX_PROGRAM_BYTES)
        except (OSError, ValueError):
            return False
        return _elf_machine(image or b"") in _X86_MACHINES

    @functools.cached_property
    def _musl(self) -> bool:
        """Report whether the image's programs, atd among them, use the musl loader."""
        names = self.filesystem.list_names("/lib")
        return any(_MUSL_LOADER.fullmatch(name) for name in names)

    @functools.cached_property
    def _login_shells(self) -> dict[str, str]:
        """Return the login shell of each user ID the account list holds."""
        return _shells_by_user_id(self._read_text(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES))

    def _job_text(self, path: str) -> str:
        """Return a job file's text, recording one unreadable or past its size limit."""
        content = self._read_bytes(path, _MAX_JOB_BYTES)
        return content.decode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS)

    def _job_findings(self, path: str, expansion: _Expansion) -> list[Finding]:
        """Report the commands of one job, recording a job that passes a bound."""
        text = self._job_text(path)
        owner = _owner(text, musl=self._musl)
        inherited = (
            self._login_shells.get(owner, "") if self._shell.login_default else ""
        )
        job = _Job(expansion, inherited)
        commands = job.commands(text)
        if job.truncated:
            ledger.record_artifact_failure(
                self.definition.id,
                path,
                "needs more than its own length of SHELL and IFS values, or patterns "
                f"that take the at queue past {_MAX_EXPANSION_LOOKS} looks at folders "
                f"and names or {_MAX_EXPANSION_CHARACTERS >> 20} MiB of paths, to name "
                "the programs it starts, and some rows show a here-document line or a "
                "pattern as written",
            )
        due = _run_time(path)
        access = self.context.access_of(owner)
        return [
            self.make_finding(
                path=f"{path} [{due}]" if due else path,
                value=command,
                access=access,
                time_evidence=(FileWriteTime(path=path),),
            )
            for command in commands
        ]

    def run(self) -> list[Finding]:
        """Report every command of every queued job with its run time and owner."""
        expansion = _Expansion(self.filesystem, self._shell)
        findings: list[Finding] = []
        for hit in read_targets(self.definition.targets, self.context):
            if not posixpath.basename(hit.path).startswith("."):
                findings.extend(self._job_findings(hit.path, expansion))
        return findings
