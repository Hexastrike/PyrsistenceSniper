"""apt configuration files as apt reads them: lines, statements, scopes, options."""

from __future__ import annotations

import io
import re
import string
from collections.abc import Iterable, Iterator
from typing import NamedTuple
from urllib.parse import unquote_to_bytes

NAME_SEPARATOR = "::"
LIST_ENTRY = ""
CLEAR_DIRECTIVE = "#clear"
INCLUDE_DIRECTIVE = "#include"
INDEX_DIRECTIVE = "#x-apt-configure-index"

_MAX_PIECE_BYTES = 4095
_KEEP_RAW_BYTES = "surrogateescape"
_BLANKS = " \t\n\v\f\r"
_FILE_END = ""
_CLOSING_MARKS = {'"': '"', "[": "]"}
_QUOTE_OR_BLOCK_COMMENT = re.compile(r'"|/\*')
_WORD_END_OR_OPENING = re.compile(f'[{re.escape(_BLANKS)}"\\[]')
_STRING_OR_BLANKS = re.compile(f'"([^"]*)"|[{re.escape(_BLANKS)}]+')
_ASCII_CASE_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


class Scope(NamedTuple):
    """A scope: name as written, parts, and the open part or None past a zero byte."""

    spelled: str
    parts: tuple[str, ...]
    open_part: str | None


TOP_SCOPE = Scope("", (), "")


class Assignment(NamedTuple):
    """An option a file sets in its scope, a directive, or the mark of a rejection."""

    scope: Scope | None
    name: str
    value: str


_REJECTED_STATEMENT = Assignment(None, "", "")


def config_lines(content: bytes) -> Iterable[str]:
    """Return the lines of a file the way apt reads them, its raw bytes kept."""
    lines = content.split(b"\n")
    longest = max(map(len, lines)) + 1
    if longest >= _MAX_PIECE_BYTES or b"\0" in content:
        return _pieces(content)
    return (line.decode(errors=_KEEP_RAW_BYTES) for line in lines)


def _pieces(content: bytes) -> Iterator[str]:
    """Yield the lines apt reads piece by piece, dropping one running on at the end."""
    stream = io.BytesIO(content)
    line: list[bytes] = []
    while piece := stream.readline(_MAX_PIECE_BYTES):
        kept = piece.partition(b"\0")[0]
        line.append(kept)
        if len(kept) < _MAX_PIECE_BYTES:
            yield b"".join(line).decode(errors=_KEEP_RAW_BYTES)
            line = []


def _raw(text: str) -> bytes:
    """Return the bytes of a text read from a file, as the file holds them."""
    return text.encode(errors=_KEEP_RAW_BYTES)


def _shown(raw: bytes) -> str:
    """Return bytes as text, each byte outside UTF-8 written as a byte escape."""
    return raw.decode(errors="backslashreplace")


def _before_line_comment(line: str) -> str:
    """Return a line up to its line comment, quote marks counted from its start."""
    if "//" not in line and "#" not in line:
        return line
    quoted = False
    for mark in re.finditer('"|//|#', line):
        if mark.group() == '"':
            quoted = not quoted
        elif not quoted and not line.startswith(
            (CLEAR_DIRECTIVE, INCLUDE_DIRECTIVE, INDEX_DIRECTIVE), mark.start()
        ):
            return line[: mark.start()]
    return line


def _without_block_comments(line: str) -> tuple[str, bool]:
    """Return a line without block comments, quotes counted anew, and if one is open."""
    if "/*" not in line:
        return line, False
    kept: list[str] = []
    quoted = False
    start = position = 0
    while found := _QUOTE_OR_BLOCK_COMMENT.search(line, position):
        position = found.end()
        if found.group() == '"':
            quoted = not quoted
        elif not quoted:
            kept.append(line[start : found.start()])
            end = line.find("*/", position)
            if end < 0:
                return "".join(kept), True
            start = position = end + len("*/")
    return "".join([*kept, line[start:]]), False


def _statements(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Yield each statement and the mark ending it, its fragments over lines joined."""
    waiting: list[str] = []
    in_comment = False
    for line in lines:
        code = line.replace("\t", " " * 8).strip(_BLANKS)
        if in_comment:
            _, closed, code = code.partition("*/")
            if not closed:
                continue
        code, in_comment = _without_block_comments(_before_line_comment(code))
        quoted = False
        start = 0
        for mark in re.finditer('["{;}]', code):
            end = mark.start()
            if code[end] == '"':
                quoted = not quoted
            elif not quoted:
                fragment = code[start:end].strip(_BLANKS)
                if waiting:
                    fragment = " ".join(filter(None, [*waiting, fragment]))
                    waiting = []
                yield fragment, code[end]
                start = end + 1
        rest = code[start:].lstrip(" \t").rstrip(" \t\n\r")
        if rest:
            waiting.append(rest)
    if waiting:
        yield " ".join(waiting), _FILE_END


def _word(text: str, start: int) -> tuple[str, int] | None:
    """Return a word with its escapes decoded and where the next starts, or None."""
    end = start
    while (found := _WORD_END_OR_OPENING.search(text, end)) and (
        found.group() not in _BLANKS
    ):
        end = text.find(_CLOSING_MARKS[found.group()], found.end()) + 1
        if not end:
            return None
    end = found.start() if found else len(text)
    pieces = _raw(text[start:end]).split(b'"')
    word = b"".join(map(unquote_to_bytes, pieces))
    return _shown(word), len(text) - len(text[end:].lstrip(_BLANKS))


def _strings(text: str, start: int) -> str | None:
    """Join the quoted strings from a position on, escapes kept, or return None."""
    strings: list[str] = []
    position = start
    while position < len(text):
        found = _STRING_OR_BLANKS.match(text, position)
        if found is None:
            return None
        strings.append(found[1] if found.lastindex else " ")
        position = found.end()
    return "".join(strings)


def _parsed(statement: str) -> tuple[str, str | None] | None:
    """Return the name and value of a statement, None for an empty or rejected one."""
    first = _word(statement, 0) if statement else None
    if first is None:
        return None
    name, position = first
    if position == len(statement):
        return name, None
    strings = _strings(statement, position)
    if strings is not None:
        return name, _shown(_raw(strings))
    second = _word(statement, position)
    if second is None:
        return None
    value, end = second
    if end < len(statement):
        return None
    return name, value


def as_c_string(text: str) -> str:
    """Return a text up to its first zero byte, where the C strings of apt end."""
    return text.partition("\0")[0]


def _parts(name: str, starts_option: bool, max_parts: int) -> list[str]:
    """Split at "::" found past a part's first character, or from an option's start."""
    parts: list[str] = []
    start = 0
    end = name.find(NAME_SEPARATOR, 0 if starts_option else 1)
    while end >= 0 and len(parts) < max_parts:
        parts.append(name[start:end])
        start = end + len(NAME_SEPARATOR)
        end = name.find(NAME_SEPARATOR, start + 1)
    return [*parts, name[start:]]


def option_key(scope: Scope, name: str, *, max_parts: int) -> tuple[str, ...]:
    """Return the parts of an option written in a scope, in the case apt compares."""
    if scope.open_part is None:
        return scope.parts
    folded = scope.open_part + name.translate(_ASCII_CASE_FOLD)
    return (*scope.parts, *_parts(folded, not scope.parts, max_parts))


def spelled_name(scope: Scope, name: str) -> str:
    """Return the full name of an option written inside a scope."""
    if scope.open_part is None:
        return scope.spelled
    return f"{scope.spelled}{NAME_SEPARATOR}{name}" if scope.parts else name


def _entered(
    scope: Scope, name: str, max_parts: int, max_scope_chars: int
) -> Scope | None:
    """Return the scope a statement opens, None for one past the bounds given."""
    # apt stays at the top level for a scope opened there without a name.
    if scope.open_part is None or (scope == TOP_SCOPE and not name):
        return scope
    plain, ended, _ = name.partition("\0")
    spelled = spelled_name(scope, plain)
    if ended:
        return Scope(spelled, option_key(scope, plain, max_parts=max_parts), None)
    parts = option_key(scope, plain + NAME_SEPARATOR, max_parts=max_parts)
    if len(spelled) > max_scope_chars or len(parts) > max_parts:
        return None
    return Scope(spelled, parts[:-1], parts[-1])


def assignments(
    lines: Iterable[str], *, max_parts: int, max_scope_chars: int
) -> Iterator[Assignment]:
    """Yield options and directives, then a rejection with no scope where apt stops."""
    scope: Scope | None = TOP_SCOPE
    outer: list[Scope | None] = []
    for statement, mark in _statements(lines):
        if statement or mark == "{":
            parsed = _parsed(statement)
            if parsed is None or mark == _FILE_END:
                break
            name, value = parsed
            if mark == "{":
                if value == CLEAR_DIRECTIVE:
                    break
                outer.append(scope)
                if scope is not None and value is not None:
                    yield Assignment(scope, as_c_string(name), value)
                scope = (
                    None
                    if scope is None
                    else _entered(scope, name, max_parts, max_scope_chars)
                )
                continue
            if value is None:
                name, value = LIST_ENTRY, name
            directive = name.startswith("#")
            nested_directive = directive and scope != TOP_SCOPE
            if nested_directive or (name == LIST_ENTRY and value == CLEAR_DIRECTIVE):
                break
            if directive:
                yield Assignment(None, name, value)
            elif scope is not None:
                yield Assignment(scope, as_c_string(name), value)
        if mark == "}":
            scope = outer.pop() if outer else TOP_SCOPE
    else:
        return
    yield _REJECTED_STATEMENT
