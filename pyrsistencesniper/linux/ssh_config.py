"""OpenSSH configuration files as sshd and ssh read them, includes followed."""

from __future__ import annotations

import re
import string
import weakref
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.files import Listings, Place, expand, located
from pyrsistencesniper.posix.passwd import Account

SYSTEM_DIRECTORY = "/etc/ssh"
USER_DIRECTORY = ".ssh"

_BLANKS = " \t\r"
_ASCII_LOWER_CASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_FIRST_WORD_END = re.compile(f'[{_BLANKS}"=]')
_SEPARATOR_RUN = re.compile("[ \t]+")
_COMMENT_WORD = re.compile(r"(?:\A|[ \t])#")
_ARGUMENT_PART = re.compile(
    r"(?P<separators>[ \t]+)|(?P<quote>['\"])"
    r"|\\(?P<kept>['\"\\])|\\(?P<space> )"
    r"|[^ \t'\"\\]+|\\"
)
_GLOB_ESCAPE = re.compile(r"\\(.)")
TOP_BLOCK = ""
_OPENSSH_MAX_INCLUDE_DEPTH = 16
_MAX_INCLUDE_WORDS_AND_FILES = 1024
_MAX_FILE_BYTES = 1 << 20
_MAX_BYTES_WITH_INCLUDES = _MAX_FILE_BYTES
_MAX_PATTERN_LOOKS = 1 << 16
_BEYOND_LIMITS = (
    f"names more than {_MAX_INCLUDE_WORDS_AND_FILES} Include words and included "
    f"files, more than {_MAX_BYTES_WITH_INCLUDES} bytes of text with the files it "
    f"includes, or patterns that take more than {_MAX_PATTERN_LOOKS} looks at "
    "folders and names, and the rest was left unread"
)
_NOT_COLLECTED = "the collection holds no copy of this file, so it was left unread"
_MAX_BLOCK_CHARS_SHOWN = 255

_homes_by_context: weakref.WeakKeyDictionary[LinuxContext, dict[str, str]] = (
    weakref.WeakKeyDictionary()
)


class Setting(NamedTuple):
    """A keyword in lower case, its argument as written, file and Match or Host line."""

    file: str
    block: str
    keyword: str
    argument: str

    @property
    def shown_block(self) -> str:
        """Return as much of the block line as a row shows."""
        return self.block[:_MAX_BLOCK_CHARS_SHOWN]

    def label(self, name: str) -> str:
        """Return a finding's path label: the keyword and the block that holds it."""
        return name if self.block == TOP_BLOCK else f"{name}, {self.shown_block}"


def words(argument: str, *, stop_at_comment: bool = True, limit: int = 0) -> list[str]:
    """Split an argument as argv_split does, at spaces and tabs if a quote is open."""
    if not any(mark in argument for mark in "'\"\\"):
        return _plain_words(argument, stop_at_comment=stop_at_comment, limit=limit)
    found: list[str] = []
    word: list[str] | None = None
    quote = ""
    for part in _ARGUMENT_PART.finditer(argument):
        if part["separators"] and not quote:
            if word is not None:
                found.append("".join(word))
                if len(found) == limit:
                    return found
            word = None
            continue
        if word is None:
            if stop_at_comment and part.group().startswith("#"):
                break
            word = []
        mark = part["quote"]
        if mark and (not quote or mark == quote):
            quote = "" if quote else mark
        else:
            word.append(_part_text(part, quote))
    if quote:
        return _plain_words(argument, stop_at_comment=stop_at_comment, limit=limit)
    if word is not None:
        found.append("".join(word))
    return found


def _part_text(part: re.Match[str], quote: str) -> str:
    """Return what a part adds to its word: a backslash keeps a space outside quotes."""
    if part["kept"]:
        return part["kept"]
    if part["space"] and not quote:
        return part["space"]
    return part.group()


def _plain_words(argument: str, *, stop_at_comment: bool, limit: int) -> list[str]:
    """Split an argument at runs of spaces and tabs, up to a # word when asked to."""
    comment = _COMMENT_WORD.search(argument) if stop_at_comment else None
    text = argument[: comment.start()] if comment else argument
    kept = text.strip(" \t")
    return _SEPARATOR_RUN.split(kept, maxsplit=limit)[: limit or None] if kept else []


def first_values(settings: list[Setting]) -> dict[tuple[str, str], Setting]:
    """Map each block and keyword to its first setting, the one that OpenSSH keeps."""
    in_force: dict[tuple[str, str], Setting] = {}
    for setting in settings:
        in_force.setdefault((setting.block, setting.keyword), setting)
    return in_force


def tilde_homes(accounts: Iterable[Account]) -> dict[str, str]:
    """Map each account name to its home, and the empty name to the superuser's."""
    homes: dict[str, str] = {}
    for account in accounts:
        if account.name:
            homes.setdefault(account.name, account.home)
        if account.is_superuser:
            homes.setdefault("", account.home)
    return homes


def without_tilde(path: str, homes: dict[str, str]) -> str | None:
    """Return a path with its leading ~ or ~name filled in, None for no account."""
    if not path.startswith("~"):
        return path
    name, _, rest = path.removeprefix("~").partition("/")
    home = homes.get(name)
    return None if home is None else f"{home.rstrip('/')}/{rest.lstrip('/')}"


def _client_lines(text: str) -> list[str]:
    """Split text into the lines that ssh parses, each cut at its first NUL byte."""
    lines = text.split("\n")
    return [line.partition("\0")[0] for line in lines] if "\0" in text else lines


def _daemon_lines(text: str) -> list[str]:
    """Split text into sshd's lines, leading blanks dropped, a NUL joining the next."""
    lines = text.split("\n")
    if "\0" not in text:
        return [line.lstrip(_BLANKS) for line in lines]
    joined: list[str] = []
    pending: list[str] = []
    for line in lines:
        kept, nul, _dropped = line.lstrip(_BLANKS).partition("\0")
        pending.append(kept)
        if not nul:
            joined.append("".join(pending))
            pending = []
    if pending:
        joined.append("".join(pending))
    return joined


def _first_word(text: str) -> tuple[str, str]:
    """Split a line into its first word and the rest as OpenSSH's strdelim does."""
    end = _FIRST_WORD_END.search(text)
    if end is None:
        return text, ""
    word, rest = text[: end.start()], text[end.end() :]
    if end.group() == '"':
        quoted, closing, rest = rest.partition('"')
        return (word + quoted, rest.lstrip(_BLANKS)) if closing else ("", "")
    rest = rest.lstrip(_BLANKS)
    if end.group() != "=" and rest.startswith("="):
        rest = rest.removeprefix("=").lstrip(_BLANKS)
    return word, rest


def _keyword_line(line: str) -> tuple[str, str]:
    """Return a line's keyword in ASCII lower case and its argument, or two empties."""
    word, rest = _first_word(line.rstrip(_BLANKS + "\f"))
    if not word:
        word, rest = _first_word(rest)
    if not word or not rest or word.startswith("#"):
        return "", ""
    return word.translate(_ASCII_LOWER_CASE), rest


def _with_escaped_bytes(text: str) -> str:
    """Return text with each byte that UTF-8 fails to decode as a backslash escape."""
    raw = text.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "backslashreplace")


def _with_whole_characters(word: str) -> str:
    """Return a word with each UTF-8 character that quotes or a NUL split made whole."""
    return word.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")


def _parsed(path: str, text: str, *, client: bool) -> list[Setting]:
    """Return a file's settings in order, escaping raw bytes in what a row may show."""
    settings: list[Setting] = []
    block = TOP_BLOCK
    lines = _client_lines(text) if client else _daemon_lines(text)
    for line in lines:
        keyword, argument = _keyword_line(line)
        if not keyword:
            continue
        if keyword in ("match", "host"):
            block = _with_escaped_bytes(f"{keyword.capitalize()} {argument}")
        if keyword != "include":
            argument = _with_escaped_bytes(argument)
        settings.append(Setting(path, block, keyword, argument))
    return settings


def _compacted(settings: list[Setting]) -> list[Setting]:
    """Keep each Include and the first setting of every keyword in every block."""
    places: set[tuple[str, str]] = set()
    kept: list[Setting] = []
    for setting in settings:
        place = (setting.block, setting.keyword)
        if setting.keyword == "include" or place not in places:
            places.add(place)
            kept.append(setting)
    return kept


def _daemon_pattern(word: str) -> str:
    """Return what sshd globs for an Include word, a ~ word from /, its start folder."""
    if word.startswith("/"):
        return word
    if word.startswith("~"):
        return "/" + word
    return f"{SYSTEM_DIRECTORY}/{word}"


def _home_pattern(home: str) -> str:
    """Return a home as OpenSSH's glob fills ~ in: backslashes plain, wildcards live."""
    return home.replace("\\", "\\\\")


def _account_homes(context: LinuxContext) -> dict[str, str]:
    """Map each account name of a context to its home, built once for each context."""
    if context not in _homes_by_context:
        _homes_by_context[context] = tilde_homes(context.accounts)
    return _homes_by_context[context]


class _Reader:
    """One read of a configuration file and the files that its Include lines name."""

    def __init__(
        self,
        context: LinuxContext,
        file: str,
        check_id: str,
        home: str,
        client: bool,
        shared: dict[tuple[str, str], list[Setting]] | None,
    ) -> None:
        self.context = context
        self.filesystem = context.filesystem
        self.file = file
        self.check_id = check_id
        self.home = home
        self.client = client
        self.compacted = shared is not None
        self.parsed: dict[tuple[str, str], list[Setting]] = (
            {} if shared is None else shared
        )
        self.settings: list[Setting] = []
        self.top = Place(file, self.filesystem.real_path(file))
        self.opened = {(self.top.real, TOP_BLOCK)}
        self.expanded: dict[str, list[str]] = {}
        self.listings = Listings(_MAX_PATTERN_LOOKS)
        self.included = 0
        self.bytes_left = _MAX_BYTES_WITH_INCLUDES
        self.cut = False

    def admits(self, size: int, *, counted: bool) -> bool:
        """Count a word or file against the read's limits, a file too large as empty."""
        if self.cut:
            return False
        if counted:
            self.included += 1
        if size <= _MAX_FILE_BYTES:
            self.bytes_left -= size
        if self.included <= _MAX_INCLUDE_WORDS_AND_FILES and self.bytes_left >= 0:
            return True
        self.cut = True
        ledger.record_artifact_failure(self.check_id, self.file, _BEYOND_LIMITS)
        return False

    def include_pattern(self, word: str) -> str | None:
        """Return the pattern that an Include word names, None for a ~ word left out."""
        if not self.client:
            return _daemon_pattern(word)
        if word.startswith("~"):
            return self.tilde_pattern(word)
        if word.startswith("/"):
            return word
        if not self.home:
            return f"{SYSTEM_DIRECTORY}/{word}"
        return f"{_home_pattern(self.home)}/{USER_DIRECTORY}/{word}"

    def tilde_pattern(self, word: str) -> str | None:
        """Return a ~ word with its home filled in as glob does, None for no home."""
        if not self.home:
            return None
        name, slash, rest = word.removeprefix("~").partition("/")
        if not name:
            return _home_pattern(self.home) + slash + rest
        home = _account_homes(self.context).get(_GLOB_ESCAPE.sub(r"\1", name))
        return None if home is None else _home_pattern(home) + slash + rest

    def included_files(self, argument: str, block: str) -> Iterator[tuple[str, Place]]:
        """Yield each file that an Include line names, once per block of the read."""
        # ssh 7.4, the client of CentOS 7, takes a word with # for a pattern too.
        for word in words(argument, stop_at_comment=not self.client):
            pattern = self.include_pattern(_with_whole_characters(word))
            if pattern is None:
                continue
            if not self.admits(0, counted=True):
                return
            if pattern not in self.expanded:
                self.expanded[pattern] = expand(
                    self.filesystem,
                    pattern,
                    glob=True,
                    dot_entries=True,
                    listings=self.listings,
                )
            for named in self.expanded[pattern]:
                place = located(self.filesystem, named, listings=self.listings)
                if place is None and self.filesystem.is_file(named) is None:
                    ledger.record_artifact_failure(self.check_id, named, _NOT_COLLECTED)
                if place is None or (place.real, block) in self.opened:
                    continue
                self.opened.add((place.real, block))
                yield named, place

    def file_settings(self, path: str, place: Place, block: str) -> list[Setting]:
        """Return a file's settings read in a block, its text parsed once per file."""
        key = (place.real, TOP_BLOCK)
        if key not in self.parsed:
            settings = _parsed(path, self.file_text(place), client=self.client)
            self.parsed[key] = _compacted(settings) if self.compacted else settings
        if block == TOP_BLOCK:
            return self.parsed[key]
        return [
            setting._replace(block=block) if setting.block == TOP_BLOCK else setting
            for setting in self.parsed[key]
        ]

    def file_text(self, place: Place) -> str:
        """Return a file's text, recording a file the tree lists without its copy."""
        path = place.resolved
        content = self.context.read_bytes(path, _MAX_FILE_BYTES, self.check_id)
        if self.filesystem.size(path) is None and self.filesystem.is_file(path):
            ledger.record_artifact_failure(self.check_id, path, _NOT_COLLECTED)
        return content.decode("utf-8", "surrogateescape")

    def read(self, path: str, place: Place, block: str, depth: int) -> None:
        """Append the settings of a file and its includes as read in a block."""
        size = self.filesystem.size(place.resolved) or 0
        if not self.admits(size, counted=depth > 0):
            return
        for setting in self.file_settings(path, place, block):
            if setting.keyword != "include":
                self.settings.append(setting)
            elif depth < _OPENSSH_MAX_INCLUDE_DEPTH:
                for named, held in self.included_files(setting.argument, setting.block):
                    self.read(named, held, setting.block, depth + 1)


def read_settings(
    context: LinuxContext,
    file: str,
    check_id: str,
    home: str = "",
    *,
    client: bool = False,
    shared: dict[tuple[str, str], list[Setting]] | None = None,
) -> list[Setting]:
    """Return the settings of a file and its includes, repeats cut when shared."""
    reader = _Reader(context, file, check_id, home, client, shared)
    reader.read(file, reader.top, TOP_BLOCK, 0)
    if reader.listings.spent:
        ledger.record_artifact_failure(check_id, file, _BEYOND_LIMITS)
    return reader.settings
