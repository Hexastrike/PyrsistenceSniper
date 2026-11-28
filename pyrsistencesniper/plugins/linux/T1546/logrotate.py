"""Detection for the scripts logrotate runs when it rotates a log."""

from __future__ import annotations

import fnmatch
import functools
import itertools
import re
from collections.abc import Callable, Iterator, Mapping
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.accounts import (
    ACCOUNTS_FILE,
    MAX_ACCOUNT_BYTES,
    account_number,
    database_lines,
    passwd_accounts,
)
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.paths import join_path, split_path

_MAIN_CONFIG = "/etc/logrotate.conf"
_PACKAGE_DIRECTORY = "/etc/logrotate.d"
_GROUP_FILE = "/etc/group"
_NSSWITCH_FILE = "/etc/nsswitch.conf"
_FILE_SOURCES = frozenset({"files", "compat"})
_NAME_FIELD = 0
_GROUP_ID_FIELD = 2

_TABOO_DIRECTIVES = frozenset({"tabooext", "taboopat"})
_SCRIPT_KEYWORDS = frozenset(
    {"prerotate", "postrotate", "firstaction", "lastaction", "preremove"}
)
_FLAGS_OF_3_8 = frozenset(
    {
        "compress",
        "copy",
        "copytruncate",
        "daily",
        "dateext",
        "dateyesterday",
        "delaycompress",
        "errors",
        "hourly",
        "ifempty",
        "mailfirst",
        "maillast",
        "missingok",
        "monthly",
        "nocompress",
        "nocopy",
        "nocopytruncate",
        "nocreate",
        "nocreateolddir",
        "nodateext",
        "nodelaycompress",
        "nomail",
        "nomissingok",
        "noolddir",
        "nosharedscripts",
        "noshred",
        "notifempty",
        "sharedscripts",
        "shred",
        "yearly",
    }
)
_FLAGS_SINCE_3_18 = frozenset(
    {"datehourago", "ignoreduplicates", "norenamecopy", "renamecopy"}
)
_FLAGS_SINCE_3_21 = frozenset({"allowhardlink", "noallowhardlink"})
_FLAGS = _FLAGS_OF_3_8 | _FLAGS_SINCE_3_18 | _FLAGS_SINCE_3_21
_SIZE_DIRECTIVES = frozenset({"size", "minsize", "maxsize"})
_OWNER_DIRECTIVES = frozenset({"create", "createolddir"})
_COMPRESSION_PROGRAM_DIRECTIVES = frozenset({"compresscmd", "uncompresscmd"})
_KEEP_EVERY_LOG = -1
_COUNT_FLOORS_3_8 = {"rotate": 0, "maxage": 0, "start": 0}
_COUNT_FLOORS_FROM_3_18 = {
    **_COUNT_FLOORS_3_8,
    "rotate": _KEEP_EVERY_LOG,
    "minage": 0,
    "shredcycles": 0,
}
_CHECKED_DIRECTIVES = frozenset(
    {
        *_COUNT_FLOORS_FROM_3_18,
        *_SIZE_DIRECTIVES,
        *_OWNER_DIRECTIVES,
        "su",
        *_COMPRESSION_PROGRAM_DIRECTIVES,
    }
)
_SIZE_UNITS = {"k": 1 << 10, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
_LONE_USER = 1
_USER_AND_GROUP = 2
_ANY_NAME_COUNT = frozenset(range(_USER_AND_GROUP + 1))
_NO_LONE_USER = _ANY_NAME_COUNT - {_LONE_USER}
_BOTH_NAMES = frozenset({_USER_AND_GROUP})
_DEFAULT_TABOO_3_8 = (
    "*,v",
    "*.cfsaved",
    "*.disabled",
    "*.dpkg-dist",
    "*.dpkg-new",
    "*.dpkg-old",
    "*.rhn-cfg-tmp-*",
    "*.rpmnew",
    "*.rpmorig",
    "*.rpmsave",
    "*.swp",
    "*.ucf-dist",
    "*.ucf-new",
    "*.ucf-old",
    "*~",
)
_DEFAULT_TABOO_3_18 = (
    *_DEFAULT_TABOO_3_8,
    "*.bak",
    "*.dpkg-bak",
    "*.dpkg-del",
    "*.dpkg-tmp",
)
_DEFAULT_TABOO_3_22 = (*_DEFAULT_TABOO_3_18, "*.new", "*.old", "*.orig")
_SHELL_BLOCK_WORDS = frozenset(
    {"then", "else", "fi", "do", "done", "esac", "{", "}", ";;"}
)

_BLANKS = " \t"
_LINE_WHITE_SPACE = _BLANKS + "\v\f\r"
_C_SPACE = _LINE_WHITE_SPACE + "\n"
_WORD_SEPARATORS = _C_SPACE + "="
_LOG_NAME_STARTS = "/\"'~"
_BYTE_STEPPED_OVER = 1
_FIRST_LOOK_BEHIND_REFUSAL = 2

_LETTERS = "A-Za-z"
_LETTER = f"[{_LETTERS}]"
_NO_LETTER_AHEAD = f"(?!{_LETTER})"
_WORD = re.compile(f"{_LETTER}+")
_INDENTED_WORD = re.compile(f"[{_BLANKS}]*({_LETTER}+)")
_ENDSCRIPT_WORD = f"[{_BLANKS}]*endscript{_NO_LETTER_AHEAD}"
_ENDSCRIPT_HERE = re.compile(_ENDSCRIPT_WORD)
_ENDSCRIPT_AT_LINE_START = re.compile(f"(?<=\n){_ENDSCRIPT_WORD}")
_FOLLOWED_WORDS = "|".join(
    sorted(
        _SCRIPT_KEYWORDS
        | _FLAGS
        | _TABOO_DIRECTIVES
        | _CHECKED_DIRECTIVES
        | {"include"}
    )
)
_IGNORED_WORD = f"(?!(?:{_FOLLOWED_WORDS}){_NO_LETTER_AHEAD}){_LETTER}++"
_STRAY_START = f"[^{_LETTERS}{_BLANKS}\n{_LOG_NAME_STARTS}}}]"
_IGNORED_LINE_START_3_8 = f"{_IGNORED_WORD}|{_STRAY_START}"
_IGNORED_LINE_START_FROM_3_18 = f"{_IGNORED_WORD}(?=[{_WORD_SEPARATORS}])|#"


def _passed_over(ignored_line_start: str) -> re.Pattern[str]:
    """Return the pattern of blanks and ignored lines read past in one step."""
    return re.compile(
        f"(?:[{_BLANKS}]*+(?:(?:{ignored_line_start})[^\n]*+)?\n)*+[{_BLANKS}]*+"
    )


_TABOO_LIST_SEPARATORS = re.compile(f"[{_LINE_WHITE_SPACE},]+")
_NAME_MAX = 255
_PORTABLE_PATTERN = re.compile(rf"[^\[\\]{{1,{_NAME_MAX}}}")
_C_WORD = re.compile(f"[^{_C_SPACE}]++")
_NSS_DATABASE_NAME = re.compile(f"[^{_C_SPACE}:]++(?=[{_C_SPACE}:])")
_NSS_UNLOADABLE_SOURCE_CHARACTERS = frozenset({"#", ":"})
_NSS_STATUSES = frozenset({"success", "notfound", "unavail", "tryagain"})
_NSS_ACTIONS = frozenset({"return", "continue", "merge"})
_NSS_CRITERION_WORDS = 3

_C_SIGNED_START = f"[{_C_SPACE}]*+([-+]?)"
_C_NUMBER = re.compile(
    f"{_C_SIGNED_START}(?:0[xX](?=[0-9A-Fa-f])([0-9A-Fa-f]++)"
    "|(0[0-7]*+)|([1-9][0-9]*+))"
)
_C_OCTAL = re.compile(f"{_C_SIGNED_START}([0-7]++)")
_C_OCTAL_WORD = re.compile(f"{_C_OCTAL.pattern}(?![^{_C_SPACE}])")
_ULONG_MAX = (1 << 64) - 1
_LONG_MAX = _ULONG_MAX >> 1
_INT_MAX = (1 << 31) - 1
_UINT_SPAN = 1 << 32
_ULONG_DIGITS = {
    16: len(f"{_ULONG_MAX:x}"),
    8: len(f"{_ULONG_MAX:o}"),
    10: len(f"{_ULONG_MAX:d}"),
}

_LOGROTATE_MAX_INCLUDE_DEPTH = 16
_PATH_MAX = 4096

_MAX_FILE_BYTES = 1 << 20
_MAX_TABOO_PATTERNS = 64
_MAX_RESOLVED_PARTS = 32
_MAX_LOOKUPS = 1024
_MAX_DIRECTIVES_ACTED_ON = 1 << 14


class _Release(NamedTuple):
    """How one line of logrotate releases reads a configuration."""

    flags: frozenset[str]
    taboo_directives: frozenset[str]
    default_taboo: tuple[str, ...]
    passed_over: re.Pattern[str]
    refuses_malformed_statements: bool
    wildcards_match_leading_period: bool
    copies_one_line_scripts: bool
    expands_home: bool
    count_floors: Mapping[str, int]
    refuses_sizes_past_long: bool
    finds_accounts_by_number: bool
    owner_name_counts: frozenset[int]
    su_name_counts: frozenset[int]
    refuses_modes_from_int_max: bool
    reads_modes_as_whole_words: bool
    checks_compression_programs: bool


_RELEASE_3_8 = _Release(
    flags=_FLAGS_OF_3_8,
    taboo_directives=frozenset({"tabooext"}),
    default_taboo=_DEFAULT_TABOO_3_8,
    passed_over=_passed_over(_IGNORED_LINE_START_3_8),
    refuses_malformed_statements=False,
    wildcards_match_leading_period=True,
    copies_one_line_scripts=False,
    expands_home=False,
    count_floors=_COUNT_FLOORS_3_8,
    refuses_sizes_past_long=False,
    finds_accounts_by_number=False,
    owner_name_counts=_ANY_NAME_COUNT,
    su_name_counts=_ANY_NAME_COUNT,
    refuses_modes_from_int_max=False,
    reads_modes_as_whole_words=False,
    checks_compression_programs=True,
)
_RELEASE_3_18 = _Release(
    flags=_FLAGS_OF_3_8 | _FLAGS_SINCE_3_18,
    taboo_directives=_TABOO_DIRECTIVES,
    default_taboo=_DEFAULT_TABOO_3_18,
    passed_over=_passed_over(_IGNORED_LINE_START_FROM_3_18),
    refuses_malformed_statements=True,
    wildcards_match_leading_period=False,
    copies_one_line_scripts=True,
    expands_home=True,
    count_floors=_COUNT_FLOORS_FROM_3_18,
    refuses_sizes_past_long=True,
    finds_accounts_by_number=True,
    owner_name_counts=_ANY_NAME_COUNT,
    su_name_counts=_BOTH_NAMES,
    refuses_modes_from_int_max=False,
    reads_modes_as_whole_words=False,
    checks_compression_programs=False,
)
_RELEASE_3_21 = _RELEASE_3_18._replace(flags=_FLAGS)
_RELEASE_3_22 = _RELEASE_3_21._replace(
    default_taboo=_DEFAULT_TABOO_3_22,
    copies_one_line_scripts=False,
    owner_name_counts=_NO_LONE_USER,
    refuses_modes_from_int_max=True,
    reads_modes_as_whole_words=True,
)
_RELEASES = (_RELEASE_3_8, _RELEASE_3_18, _RELEASE_3_21, _RELEASE_3_22)


class _TabooChange(NamedTuple):
    """What a tabooext or taboopat line does: add patterns or replace the list."""

    adds: bool
    patterns: tuple[str, ...]


class _AccountNames(NamedTuple):
    """The names and numbers that one account database of the tree holds."""

    names: frozenset[str]
    numbers: frozenset[int]


def _decoded(raw: str, errors: str) -> str:
    """Return the UTF-8 text of file bytes held one character per byte."""
    return raw.encode("latin-1").decode("utf-8", errors)


def _unsigned_long(sign: str, digits: str, base: int) -> int:
    """Return what strtoul makes of a sign and digits, its maximum on overflow."""
    significant = digits.lstrip("0")
    if len(significant) > _ULONG_DIGITS[base]:
        return _ULONG_MAX
    magnitude = int(significant or "0", base)
    if magnitude > _ULONG_MAX:
        return _ULONG_MAX
    return -magnitude & _ULONG_MAX if sign == "-" else magnitude


def _strtoul(text: str) -> tuple[int, str]:
    """Return the number strtoul reads at the start of a text, and the text behind."""
    number = _C_NUMBER.match(text)
    if number is None:
        return 0, text
    sign, hexadecimal, octal, decimal = number.groups()
    if hexadecimal:
        value = _unsigned_long(sign, hexadecimal, 16)
    elif octal:
        value = _unsigned_long(sign, octal, 8)
    else:
        value = _unsigned_long(sign, decimal, 10)
    return value, text[number.end() :]


def _as_int(value: int) -> int:
    """Return the C int an unsigned long becomes when stored in one."""
    low = value % _UINT_SPAN
    return low - _UINT_SPAN if low > _INT_MAX else low


def _refuses_count(argument: str, floor: int) -> bool:
    """Report whether a count has text behind its number or lies below the floor."""
    value, rest = _strtoul(argument)
    return bool(rest) or _as_int(value) < floor


def _refuses_size(argument: str, release: _Release) -> bool:
    """Report whether a size has text behind it, or a release finds it too large."""
    unit = argument[-1:]
    value, rest = _strtoul(
        argument.removesuffix(unit) if unit in _SIZE_UNITS else argument
    )
    if rest:
        return True
    size = value * _SIZE_UNITS.get(unit, 1) & _ULONG_MAX
    return release.refuses_sizes_past_long and size > _LONG_MAX


def _next_line(text: str, position: int) -> int:
    """Return where the line after the one holding a place starts."""
    return text.find("\n", position) + 1


def _behind_block_opening(text: str, position: int) -> int:
    """Return the place behind the brace that opens a block, or the end without one."""
    brace = text.find("{", position)
    return len(text) if brace < 0 else brace + 1


def _statement_start(text: str, position: int, passed_over: re.Pattern[str]) -> int:
    """Return where the next statement starts, blanks and ignored lines passed over."""
    skipped = passed_over.match(text, position)
    return position if skipped is None else skipped.end()


def _script_end(text: str, start: int) -> re.Match[str] | None:
    """Return the endscript ending a script, looked for at a place and later lines."""
    return _ENDSCRIPT_HERE.match(text, start) or _ENDSCRIPT_AT_LINE_START.search(
        text, start
    )


def _behind_refused_block(text: str, position: int) -> int | None:
    """Return the place behind the brace closing a refused block, or None at the end."""
    while position < len(text) and text[position] != "}":
        word = _INDENTED_WORD.match(text, position)
        if word is None or word.group(1) not in _SCRIPT_KEYWORDS:
            position = _next_line(text, position)
            continue
        end = _script_end(text, word.end() + _BYTE_STEPPED_OVER)
        if end is None:
            return None
        position = end.end() + _BYTE_STEPPED_OVER
    return None if position >= len(text) else position + 1


def _argument(text: str, word: re.Match[str]) -> tuple[str | None, int]:
    """Return the argument behind a word as logrotate copies it, and the next line."""
    line_end = text.find("\n", word.end())
    written = text[word.end() : line_end].lstrip(_BLANKS)
    written = written.removeprefix("=").lstrip(_BLANKS)
    next_line = line_end + 1
    if not written:
        return None, next_line
    return written.rstrip(_LINE_WHITE_SPACE).partition("\0")[0], next_line


def _resume_after_refusal(
    text: str,
    position: int,
    word: re.Match[str] | None,
    release: _Release,
    refuses: Callable[[str, str], bool],
    *,
    in_block: bool,
) -> int | None:
    """Return where a release reads on behind a statement it refuses, or None."""
    if word is not None:
        glued = text[word.end()] not in _WORD_SEPARATORS
        taboo = in_block and word.group() in release.taboo_directives
        if (glued and release.refuses_malformed_statements) or taboo:
            return word.end() + _FIRST_LOOK_BEHIND_REFUSAL
        if word.group() not in _CHECKED_DIRECTIVES:
            return None
        argument, next_line = _argument(text, word)
        return next_line if refuses(word.group(), argument or "") else None
    character = text[position]
    if character in _LOG_NAME_STARTS:
        refused = in_block
    elif character == "}":
        refused = not in_block
    else:
        refused = True
    return position + _FIRST_LOOK_BEHIND_REFUSAL if refused else None


class _Scripts:
    """The scripts a release keeps from one file, those of a refused block dropped."""

    def __init__(self, release: _Release) -> None:
        """Start with no script kept, tracking copies for a release that copies."""
        self.spans: list[tuple[str, int, int]] = []
        self._block_start = 0
        self._copied_at: dict[str, int] | None = (
            {} if release.copies_one_line_scripts else None
        )

    def open_block(self) -> None:
        """Note that the scripts kept from here on belong to a block that opens."""
        self._block_start = len(self.spans)

    def drop_block(self) -> None:
        """Drop the scripts of the block that a release refuses."""
        del self.spans[self._block_start :]
        if self._copied_at is not None:
            self._copied_at = {
                keyword: index
                for keyword, index in self._copied_at.items()
                if index < self._block_start
            }

    def keep(self, text: str, keyword: re.Match[str], end: re.Match[str]) -> None:
        """Keep a script; copy a one-line one to the file end, a repeat to its line."""
        stop = end.start()
        one_line = text.find("\n", keyword.end(), stop) < 0
        if self._copied_at is not None and one_line:
            if keyword.group() in self._copied_at:
                stop = text.find("\n", keyword.end())
            else:
                self._copied_at[keyword.group()] = len(self.spans)
                stop = len(text)
        self.spans.append((keyword.group(), keyword.end(), stop))


def _commands(text: str, start: int, stop: int) -> Iterator[str]:
    """Yield each line of a script that runs a command, once, in the order written."""
    script = _decoded(text[start:stop], "backslashreplace")
    for line in dict.fromkeys(map(str.strip, script.split("\n"))):
        if line and not line.startswith("#") and line not in _SHELL_BLOCK_WORDS:
            yield line


def _statements(
    text: str, release: _Release, refuses: Callable[[str, str], bool]
) -> tuple[list[tuple[str, int, int]], list[tuple[str, str]]]:
    """Return the scripts and the include and taboo lines a release reads in a text."""
    scripts = _Scripts(release)
    directives: list[tuple[str, str]] = []
    in_block = False
    position = 0
    while (position := _statement_start(text, position, release.passed_over)) < len(
        text
    ):
        word = _WORD.match(text, position)
        resume = _resume_after_refusal(
            text, position, word, release, refuses, in_block=in_block
        )
        if resume is not None:
            if not in_block:
                break
            closing = _behind_refused_block(text, resume)
            if closing is None:
                break
            scripts.drop_block()
            position, in_block = closing, False
        elif word is None and text[position] == "}":
            position, in_block = _next_line(text, position), False
        elif word is None:
            scripts.open_block()
            position, in_block = _behind_block_opening(text, position), True
        elif word.group() in _SCRIPT_KEYWORDS:
            end = _script_end(text, word.end() + _BYTE_STEPPED_OVER)
            if end is None:
                break
            scripts.keep(text, word, end)
            position = end.end() + _BYTE_STEPPED_OVER
        elif word.group() in release.flags:
            position = word.end() + _BYTE_STEPPED_OVER
        elif word.group() == "include" or word.group() in release.taboo_directives:
            argument, position = _argument(text, word)
            if argument is not None:
                directives.append((word.group(), argument))
        else:
            position = _next_line(text, position)
    return scripts.spans, directives


def _taboo_change(directive: str, argument: str) -> _TabooChange:
    """Return what a taboo line does, leaving out patterns Python matches unlike C."""
    prefix = "*" if directive == "tabooext" else ""
    entries = _TABOO_LIST_SEPARATORS.split(argument.removeprefix("+"))
    patterns = (
        prefix + entry for entry in entries if _PORTABLE_PATTERN.fullmatch(entry)
    )
    return _TabooChange(
        adds=argument.startswith("+"),
        patterns=tuple(itertools.islice(patterns, _MAX_TABOO_PATTERNS)),
    )


def _applied(taboo: tuple[str, ...], change: _TabooChange) -> tuple[str, ...]:
    """Return the taboo list a tabooext or taboopat line leaves in force."""
    if not change.adds:
        return change.patterns
    return (*taboo, *change.patterns)[:_MAX_TABOO_PATTERNS]


def _is_taboo(name: str, taboo: tuple[str, ...], release: _Release) -> bool:
    """Report whether the taboo list leaves a file of an included directory unread."""
    return any(
        fnmatch.fnmatchcase(name, pattern)
        for pattern in taboo
        if release.wildcards_match_leading_period
        or pattern.startswith(".")
        or not name.startswith(".")
    )


def _not_found_returns(criteria: str) -> bool | None:
    """Return whether an nsswitch.conf spec returns on NOTFOUND, None if malformed."""
    words = _C_WORD.findall(criteria.replace("=", " = "))
    if not words or len(words) % _NSS_CRITERION_WORDS:
        return None
    returns = False
    for status_word, equals_sign, action_word in zip(
        words[::_NSS_CRITERION_WORDS],
        words[1::_NSS_CRITERION_WORDS],
        words[2::_NSS_CRITERION_WORDS],
        strict=True,
    ):
        status = status_word.removeprefix("!").lower()
        action = action_word.lower()
        if (
            equals_sign != "="
            or status not in _NSS_STATUSES
            or action not in _NSS_ACTIONS
        ):
            return None
        if (status == "notfound") != status_word.startswith("!"):
            returns = action == "return"
    return returns


def _asks_past_files(sources: str) -> bool:
    """Report whether an nsswitch.conf source list asks past files for unknown names."""
    asks = False
    lookup_ends = False
    position = 0
    while True:
        opening = sources.find("[", position)
        words = _C_WORD.findall(sources[position : None if opening < 0 else opening])
        asks = asks or (
            not lookup_ends
            and any(
                word not in _FILE_SOURCES
                and _NSS_UNLOADABLE_SOURCE_CHARACTERS.isdisjoint(word)
                for word in words
            )
        )
        if opening < 0 or not words:
            return asks
        closing = sources.find("]", opening)
        if closing < 0:
            return False
        returns = _not_found_returns(sources[opening + 1 : closing])
        if returns is None:
            return False
        lookup_ends = lookup_ends or (returns and words[-1] in _FILE_SOURCES)
        position = closing + 1


class _Configuration:
    """The script lines of one tree's logrotate files, each resolved and listed once."""

    def __init__(self, check_id: str, context: LinuxContext) -> None:
        """Bind the check to one tree, with no path resolved and no file read yet."""
        self._check_id = check_id
        self.context = context
        self.script_lines: dict[tuple[str, str, str], None] = {}
        self._scripts_taken: set[tuple[str, str, int, int]] = set()
        self._real_paths: dict[str, str] = {}
        self._included: dict[str, tuple[bool, list[str]]] = {}

    @functools.cached_property
    def _superuser_home(self) -> str | None:
        """Return the home of user ID 0, one character per byte, or None without it."""
        for account in self.context.accounts:
            if account.is_superuser:
                raw = account.home.encode("utf-8", "surrogateescape")
                return raw.decode("latin-1")
        return None

    @functools.cached_property
    def _databases_beyond_files(self) -> frozenset[str]:
        """Return the databases whose last nsswitch.conf line asks past files."""
        text = self._database(_NSSWITCH_FILE)
        if text is None:
            return frozenset()
        asks_past_files: dict[str, bool] = {}
        for line in database_lines(text):
            database = _NSS_DATABASE_NAME.match(line)
            if database is not None:
                sources = line[database.end() + 1 :]
                asks_past_files[database.group()] = _asks_past_files(sources)
        return frozenset(name for name, asks in asks_past_files.items() if asks)

    @functools.cached_property
    def _users(self) -> _AccountNames | None:
        """Return the names and IDs of /etc/passwd, None with more sources or unread."""
        if "passwd" in self._databases_beyond_files:
            return None
        text = self._database(ACCOUNTS_FILE)
        if text is None:
            return None
        accounts = list(passwd_accounts(text))
        return _AccountNames(
            names=frozenset(fields[_NAME_FIELD] for fields, _uid in accounts),
            numbers=frozenset(uid for _fields, uid in accounts),
        )

    @functools.cached_property
    def _groups(self) -> _AccountNames | None:
        """Return the names and IDs of /etc/group, None with more sources or unread."""
        if "group" in self._databases_beyond_files:
            return None
        text = self._database(_GROUP_FILE)
        if text is None:
            return None
        names: set[str] = set()
        numbers: set[int] = set()
        for line in database_lines(text):
            fields = line.split(":", _GROUP_ID_FIELD + 1)
            if len(fields) <= _GROUP_ID_FIELD:
                continue
            gid = account_number(fields[_GROUP_ID_FIELD])
            if gid is not None:
                names.add(fields[_NAME_FIELD])
                numbers.add(gid)
        return _AccountNames(frozenset(names), frozenset(numbers))

    def _database(self, path: str) -> str | None:
        """Return the text of an account database, None where it went unread."""
        try:
            raw = self.context.filesystem.read_bytes(path, MAX_ACCOUNT_BYTES)
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(self._check_id, path, error)
            return None
        return None if raw is None else raw.decode("utf-8", "surrogateescape")

    def record_lost(self, reason: str) -> None:
        """Record that the scan left part of the configuration unread."""
        ledger.record_artifact_failure(self._check_id, _MAIN_CONFIG, reason)

    def spelling(self, path: str) -> str | None:
        """Return a plain spelling, None past the part cap with the loss recorded."""
        parts = split_path(path)
        looked_up_parts = len(parts) - parts.count("..")
        if looked_up_parts > _MAX_RESOLVED_PARTS:
            self.record_lost(
                f"an include path of more than {_MAX_RESOLVED_PARTS} parts was found "
                "and left unread"
            )
            return None
        return join_path(parts)

    def real_path(self, spelling: str) -> str:
        """Return the path a spelling names on its host, each spelling resolved once."""
        if spelling not in self._real_paths:
            self._real_paths[spelling] = self.context.filesystem.real_path(spelling)
        return self._real_paths[spelling]

    def included_files(self, path: str, real: str) -> tuple[bool, list[str]]:
        """Return whether an include names one file, and the files it reaches."""
        if real not in self._included:
            target = FileTarget(paths=(path,))
            files = [hit.path for hit in read_targets((target,), self.context)]
            self._included[real] = (files == [path], files)
        return self._included[real]

    def read_file(self, file: str, release: _Release) -> list[str | _TabooChange]:
        """Keep the script lines a release runs in a file, and return its directives."""
        text = self._content(file) + "\n"
        refuses = functools.partial(self._refuses, release)
        scripts, written = _statements(text, release, refuses)
        for keyword, start, stop in scripts:
            if (file, keyword, start, stop) not in self._scripts_taken:
                self._scripts_taken.add((file, keyword, start, stop))
                for line in _commands(text, start, stop):
                    self.script_lines[(file, keyword, line)] = None
        directives: list[str | _TabooChange] = []
        for directive, argument in written:
            if directive != "include":
                readable = _decoded(argument, "backslashreplace")
                directives.append(_taboo_change(directive, readable))
            elif path := self._include_path(argument, release):
                directives.append(path)
        return directives

    def _refuses(self, release: _Release, directive: str, argument: str) -> bool:
        """Report whether a release refuses the argument of a directive it checks."""
        if directive in _SIZE_DIRECTIVES:
            return _refuses_size(argument, release)
        if directive in _OWNER_DIRECTIVES:
            return self._refuses_owner(
                argument, release, takes_mode=True, counts=release.owner_name_counts
            )
        if directive == "su":
            return self._refuses_owner(
                argument, release, takes_mode=False, counts=release.su_name_counts
            )
        if directive in _COMPRESSION_PROGRAM_DIRECTIVES:
            return release.checks_compression_programs and not self._names_program(
                argument
            )
        floor = release.count_floors.get(directive)
        return floor is not None and _refuses_count(argument, floor)

    def _refuses_owner(
        self,
        argument: str,
        release: _Release,
        *,
        takes_mode: bool,
        counts: frozenset[int],
    ) -> bool:
        """Report whether a release refuses a mode, a user and a group it reads."""
        pattern = _C_OCTAL_WORD if release.reads_modes_as_whole_words else _C_OCTAL
        mode = pattern.match(argument) if takes_mode else None
        if mode is not None:
            sign, digits = mode.groups()
            too_large = _unsigned_long(sign, digits, 8) >= _INT_MAX
            if release.refuses_modes_from_int_max and too_large:
                return True
            argument = argument[mode.end() :]
        names = [
            _decoded(name, "surrogateescape") for name in _C_WORD.findall(argument)
        ]
        if len(names) not in counts:
            return True
        if names and not self._knows(self._users, names[0], release):
            return True
        return len(names) == _USER_AND_GROUP and not self._knows(
            self._groups, names[1], release
        )

    @staticmethod
    def _knows(database: _AccountNames | None, name: str, release: _Release) -> bool:
        """Report whether a release finds an account, a database of None finding all."""
        if database is None or name in database.names:
            return True
        number = account_number(name) if release.finds_accounts_by_number else None
        return number is not None and number in database.numbers

    def _names_program(self, argument: str) -> bool:
        """Report whether a compression program is a path to a file of the tree."""
        path = _decoded(argument, "surrogateescape")
        return "/" in path and self.context.filesystem.is_file(path) is True

    def _include_path(self, argument: str, release: _Release) -> str | None:
        """Return the path an include line opens, relative or full, None for none."""
        if release.expands_home and argument.startswith("~/"):
            home = self._superuser_home
            if home is None:
                return None
            argument = home + "/" + argument.removeprefix("~/")
        if not argument or len(argument) >= _PATH_MAX:
            return None
        return _decoded(argument, "surrogateescape")

    def _content(self, path: str) -> str:
        """Return a file one character per byte, as logrotate steps through it."""
        raw = self.context.read_bytes(path, _MAX_FILE_BYTES, self._check_id)
        return raw.decode("latin-1")


class _Allowance:
    """Steps a walk may take, the first one past them recorded as lost coverage."""

    def __init__(self, steps: int, configuration: _Configuration, reason: str) -> None:
        """Grant a number of steps, and name what is recorded once they run out."""
        self._left = steps
        self._configuration = configuration
        self._reason = reason

    @property
    def spent(self) -> bool:
        """Report whether a step past the allowance was asked for."""
        return self._left < 0

    def take(self) -> bool:
        """Take a step, and report whether it lay within the allowance."""
        self._left -= 1
        if self._left == -1:
            self._configuration.record_lost(self._reason)
        return not self.spent


class _Walk:
    """One line of releases reading a configuration, each include line acted on."""

    def __init__(self, configuration: _Configuration, release: _Release) -> None:
        """Start from the release's default taboo list, with nothing read yet."""
        self._configuration = configuration
        self._release = release
        self._taboo = release.default_taboo
        self._working_directory: str | None = None
        self._lookups = _Allowance(
            _MAX_LOOKUPS,
            configuration,
            f"more than {_MAX_LOOKUPS} include paths and included files were found, "
            "and the rest was left unread",
        )
        self._acts = _Allowance(
            _MAX_DIRECTIVES_ACTED_ON,
            configuration,
            f"more than {_MAX_DIRECTIVES_ACTED_ON} include and taboo lines were acted "
            "on, and the rest was left unread",
        )
        self._spellings: set[str] = set()
        self._include_real_paths: dict[str, str | None] = {}
        self._directives: dict[str, list[str | _TabooChange]] = {}
        self._taboo_after_read: dict[
            tuple[str, tuple[str, ...], int, str | None], tuple[str, ...]
        ] = {}

    def read_configuration(self) -> None:
        """Read the main file, or without one the directory every distribution names."""
        self._follow(_MAIN_CONFIG, 0)
        if self._configuration.context.filesystem.is_file(_MAIN_CONFIG) is not True:
            self._follow(_PACKAGE_DIRECTORY, 0)

    def _follow(self, path: str, depth: int) -> None:
        """Read an included file, or the files of an included directory."""
        real = self._real_path_of(path)
        if real is None:
            return
        is_file, files = self._configuration.included_files(path, real)
        if is_file:
            read = functools.partial(self._act_on, files[0], real, depth)
        else:
            read = functools.partial(self._read_directory, files, real, depth)
        self._read_once(real, depth, read)

    def _real_path_of(self, path: str) -> str | None:
        """Return the host path an include names, or None for one left unread."""
        if self._lookups.spent:
            return None
        if path not in self._include_real_paths:
            self._include_real_paths[path] = self._resolved(path)
        return self._include_real_paths[path]

    def _resolved(self, path: str) -> str | None:
        """Return an include path's host path, a spelling met first costing a lookup."""
        spelling = self._configuration.spelling(path)
        if spelling is None:
            return None
        if spelling not in self._spellings:
            if not self._lookups.take():
                return None
            self._spellings.add(spelling)
        return self._configuration.real_path(spelling)

    def _read_once(self, real: str, depth: int, read: Callable[[], None]) -> None:
        """Read a path once per taboo list, depth and directory, and replay the list."""
        key = (real, self._taboo, depth, self._working_directory)
        if key not in self._taboo_after_read:
            read()
            self._taboo_after_read[key] = self._taboo
        self._taboo = self._taboo_after_read[key]

    def _read_directory(self, files: list[str], directory: str, depth: int) -> None:
        """Read the files the taboo list lets through, from within their directory."""
        chosen: list[str] = []
        for file in files:
            if not self._lookups.take():
                break
            name = file.rpartition("/")[2]
            if not _is_taboo(name, self._taboo, self._release):
                chosen.append(file)
        outer = self._working_directory
        self._working_directory = directory
        for file in chosen:
            real = self._configuration.real_path(file)
            read = functools.partial(self._act_on, file, real, depth)
            self._read_once(real, depth, read)
        self._working_directory = outer

    def _act_on(self, file: str, real: str, depth: int) -> None:
        """Act on the include and taboo lines of a file in the order they stand."""
        if real not in self._directives:
            self._directives[real] = self._configuration.read_file(file, self._release)
        for directive in self._directives[real]:
            if not self._acts.take():
                return
            if isinstance(directive, _TabooChange):
                self._taboo = _applied(self._taboo, directive)
            elif depth < _LOGROTATE_MAX_INCLUDE_DEPTH:
                path = self._opened_path(directive)
                if path is not None:
                    self._follow(path, depth + 1)

    def _opened_path(self, path: str) -> str | None:
        """Return the path logrotate opens, a relative one from the listed directory."""
        if path.startswith("/"):
            return path
        if self._working_directory is None:
            return None
        return join_path([*split_path(self._working_directory), *split_path(path)])


@register_plugin
class LogrotateScript(LinuxPlugin):
    """Detects the shell lines logrotate runs before and after rotating a log."""

    definition = CheckDefinition(
        id="logrotate_script",
        technique="Logrotate Script",
        mitre_id="T1546",
        description=(
            "logrotate hands the script text behind a keyword such as postrotate "
            "to the shell as root when it rotates the log."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every script line a line of releases runs, each line once."""
        configuration = _Configuration(self.definition.id, self.context)
        for release in _RELEASES:
            _Walk(configuration, release).read_configuration()
        return [
            self.make_finding(
                path=f"{file} [{keyword}]",
                value=line,
                access=AccessLevel.ROOT,
                time_evidence=(FileWriteTime(path=file),),
            )
            for file, keyword, line in configuration.script_lines
        ]
