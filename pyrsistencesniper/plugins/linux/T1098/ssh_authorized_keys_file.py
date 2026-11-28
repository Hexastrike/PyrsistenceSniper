"""Detection for SSH keys in the further key files sshd is configured to read."""

from __future__ import annotations

import functools
import operator
import re
from collections.abc import Iterable, Iterator, Sequence
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.linux.files import Listings, located
from pyrsistencesniper.linux.ssh_config import (
    SYSTEM_DIRECTORY,
    Setting,
    read_settings,
    tilde_homes,
    without_tilde,
    words,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.plugins.linux.T1098.ssh_authorized_keys import (
    DEFAULT_KEY_FILES,
    MAX_KEY_FILE_BYTES,
    default_key_files,
    key_findings,
)
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.passwd import Account
from pyrsistencesniper.posix.paths import byte_length

_DAEMON_CONFIG = f"{SYSTEM_DIRECTORY}/sshd_config"

_TOKEN = re.compile(r"%(.?)")
_NAME = "u"
_USER_ID = "U"
_HOME = "h"
_ACCOUNT_TOKENS = (_NAME, _USER_ID, _HOME)
_TOKEN_FORMATS = {**{token: f"{{{token}}}" for token in _ACCOUNT_TOKENS}, "%": "%"}
_UNLISTED_NAMES = ("", ".", "..")

_MAX_PATTERNS = 64
_PATH_MAX_BYTES = 4096
_NAME_MAX_BYTES = 255
_MAX_LOOKS = 1 << 18


class _Shape(NamedTuple):
    """The size of a text sshd fills in: literal bytes and account tokens."""

    literal_bytes: int
    token_counts: tuple[int, ...]

    def length(self, lengths: tuple[int, ...]) -> int:
        """Return the bytes of the text for the byte lengths of an account's values."""
        grown: int = sum(map(operator.mul, self.token_counts, lengths))
        return self.literal_bytes + grown

    def is_past_name_max(
        self, lengths: tuple[int, ...], slashed: tuple[bool, ...]
    ) -> bool:
        """Report whether the text is one name for an account and too long for one."""
        if any(
            count and slash
            for count, slash in zip(self.token_counts, slashed, strict=True)
        ):
            return False
        return self.length(lengths) > _NAME_MAX_BYTES


class _Template(NamedTuple):
    """Text cut at the tokens sshd fills in, with a format field per account token."""

    format_string: str
    leading_tokens: tuple[str, ...]
    leading_literal: str
    shape: _Shape
    name_shapes: tuple[_Shape, ...]

    def starts_with_separator(self, token_values: dict[str, str]) -> bool:
        """Report whether the text filled in for an account starts with a slash."""
        for token in self.leading_tokens:
            value = token_values[token] if token in _ACCOUNT_TOKENS else "%"
            if value:
                return value.startswith("/")
        return self.leading_literal.startswith("/")


class _FolderHead(NamedTuple):
    """A fixed folder, and the format string of the first name below it."""

    folder: str
    first_name_format: str


class _HomeSplit(NamedTuple):
    """A pattern that is a home between two fixed texts, the second without a slash."""

    before: str
    after: str


class _Pattern(NamedTuple):
    """A key file pattern as written, cut once at its tokens."""

    text: str
    template: _Template
    keyed_by: tuple[str, ...]
    fixed_folder: str | None
    within_home: bool
    folder_head: _FolderHead | None
    home_split: _HomeSplit | None

    def anchor(self, token_values: dict[str, str], joined: bool) -> str:
        """Return the folder above an account's path: fixed, its home or the root."""
        if self.fixed_folder is not None:
            return self.fixed_folder
        if joined or self.within_home:
            return token_values[_HOME]
        return ""


class _KeyFileSearch:
    """The key file lookups of one scan, with account values and folders read once."""

    def __init__(
        self, filesystem: PosixImage, accounts: Sequence[Account], listings: Listings
    ) -> None:
        self._filesystem = filesystem
        self._listings = listings
        self._written_values = [_written_values(account) for account in accounts]
        self._token_values = [
            {**written, _HOME: written[_HOME].rstrip("/")}
            for written in self._written_values
        ]
        self._lengths = [
            tuple(byte_length(written.get(token, "")) for token in _ACCOUNT_TOKENS)
            for written in self._written_values
        ]
        self._slashed = [
            tuple("/" in written.get(token, "") for token in _ACCOUNT_TOKENS)
            for written in self._written_values
        ]
        self._longest = tuple(map(max, zip(*self._lengths, strict=True)))
        self._names_by_folder: dict[str, dict[str, None] | None] = {}
        self._accounts_by_tokens: dict[tuple[str, ...], list[list[int]]] = {}

    def line_cuts(
        self, lines: list[list[str]], patterns: Sequence[_Pattern]
    ) -> dict[str, set[int]]:
        """Map each pattern to the accounts sshd stops for before it in every line."""
        stoppers_of: dict[int, set[str]] = {}
        for pattern in patterns:
            for index in self._stopped_on(pattern):
                stoppers_of.setdefault(index, set()).add(pattern.text)
        accounts_by_stoppers: dict[frozenset[str], list[int]] = {}
        for index, texts in stoppers_of.items():
            accounts_by_stoppers.setdefault(frozenset(texts), []).append(index)
        orders = _orders(lines, {pattern.text for pattern in patterns})
        cuts: dict[str, set[int]] = {}
        for stoppers, accounts in accounts_by_stoppers.items():
            reached: set[str] = set()
            for order in orders:
                stop = next(
                    (at for at, text in enumerate(order) if text in stoppers),
                    len(order),
                )
                reached.update(order[:stop])
            for pattern in patterns:
                if pattern.text not in reached:
                    cuts.setdefault(pattern.text, set()).update(accounts)
        return cuts

    def key_files(self, pattern: _Pattern, cut: set[int]) -> Iterator[tuple[int, str]]:
        """Yield each group's first account index and key file the tree may hold."""
        group = self._group(pattern.keyed_by, cut)
        fill = pattern.template.format_string.format_map
        names_by_parent: dict[str, dict[str, None] | None] = {}
        for index in self._candidates(pattern, self._fitting(pattern, group)):
            token_values = self._token_values[index]
            path = fill(token_values)
            joined = not path.startswith("/")
            if joined:
                path = f"{token_values[_HOME]}/{path}"
            parent, _separator, name = path.rpartition("/")
            if parent not in names_by_parent:
                anchor = pattern.anchor(token_values, joined)
                names_by_parent[parent] = self._names_below(anchor, parent)
            names = names_by_parent[parent]
            if names is not None and (name in names or name in _UNLISTED_NAMES):
                yield index, path

    def _stopped_on(self, pattern: _Pattern) -> set[int]:
        """Return the accounts whose path through a relative pattern hits PATH_MAX."""
        shape = pattern.template.shape
        room = _PATH_MAX_BYTES - len("/") - shape.literal_bytes
        name_weight, id_weight, home_weight = shape.token_counts
        home_weight += 1
        longest_name, longest_id, longest_home = self._longest
        if pattern.text.startswith("/") or (
            name_weight * longest_name
            + id_weight * longest_id
            + home_weight * longest_home
            < room
        ):
            return set()
        reaching = [
            index
            for index, (name, user_id, home) in enumerate(self._lengths)
            if name_weight * name + id_weight * user_id + home_weight * home >= room
        ]
        return {
            index
            for index in reaching
            if all(token in self._written_values[index] for token in pattern.keyed_by)
            and not pattern.template.starts_with_separator(self._written_values[index])
        }

    def _group(self, keyed_by: tuple[str, ...], cut: set[int]) -> list[int]:
        """Return the first account left of every set of values these tokens take."""
        sharing = self._sharing(keyed_by)
        if not cut:
            return [accounts[0] for accounts in sharing]
        group: list[int] = []
        for accounts in sharing:
            left = (
                accounts
                if accounts[0] not in cut
                else [index for index in accounts if index not in cut]
            )
            group += left[:1]
        return group

    def _sharing(self, keyed_by: tuple[str, ...]) -> list[list[int]]:
        """Return the accounts of every set of values these tokens take, built once."""
        if keyed_by not in self._accounts_by_tokens:
            sharing: dict[tuple[str | None, ...], list[int]] = {}
            for index, token_values in enumerate(self._token_values):
                key = tuple(map(token_values.get, keyed_by))
                sharing.setdefault(key, []).append(index)
            self._accounts_by_tokens[keyed_by] = [
                accounts for key, accounts in sharing.items() if None not in key
            ]
        return self._accounts_by_tokens[keyed_by]

    def _candidates(self, pattern: _Pattern, group: list[int]) -> list[int]:
        """Return the accounts of a group that the listings above their paths allow."""
        if pattern.home_split is not None:
            return self._beside_homes(pattern.home_split, group)
        if pattern.folder_head is not None:
            return self._named_in(pattern.folder_head, group)
        if pattern.within_home:
            return [index for index in group if self._home_names[index] is not None]
        return group

    def _beside_homes(self, split: _HomeSplit, group: list[int]) -> list[int]:
        """Return the accounts whose key file's folder lists home name and suffix."""
        members = set(group)
        found = [index for index in self._homes_off_the_root if index in members]
        for folder, by_name in self._homes_by_folder.items():
            names = self._names_below("", f"{split.before}{folder}")
            if names is None:
                continue
            for name in (*names, *_UNLISTED_NAMES):
                if name.endswith(split.after):
                    home_name = name[: len(name) - len(split.after)]
                    found += (
                        index
                        for index in by_name.get(home_name, ())
                        if index in members
                    )
        return found

    def _named_in(self, head: _FolderHead, group: list[int]) -> list[int]:
        """Return the accounts whose first name below a fixed folder is listed there."""
        names = self._names_in(head.folder)
        if names is None:
            return []
        fill = head.first_name_format.format_map
        return [
            index
            for index in group
            if (name := _first_name(fill(self._token_values[index]))) in names
            or name in _UNLISTED_NAMES
        ]

    def _fitting(self, pattern: _Pattern, group: list[int]) -> list[int]:
        """Return the accounts whose path and names stay within the kernel's limits."""
        shape = pattern.template.shape
        if shape.length(self._longest) > _PATH_MAX_BYTES:
            group = [
                index
                for index in group
                if shape.length(self._lengths[index]) <= _PATH_MAX_BYTES
            ]
        for name in pattern.template.name_shapes:
            if name.length(self._longest) > _NAME_MAX_BYTES:
                group = [
                    index
                    for index in group
                    if not name.is_past_name_max(
                        self._lengths[index], self._slashed[index]
                    )
                ]
        return group

    @functools.cached_property
    def _homes_by_folder(self) -> dict[str, dict[str, list[int]]]:
        """Map the folder above each absolute home to its home names and accounts."""
        homes: dict[str, dict[str, list[int]]] = {}
        for index, token_values in enumerate(self._token_values):
            home = token_values[_HOME]
            if home.startswith("/"):
                folder, _separator, name = home.rpartition("/")
                homes.setdefault(folder, {}).setdefault(name, []).append(index)
        return homes

    @functools.cached_property
    def _homes_off_the_root(self) -> list[int]:
        """Return the accounts whose home is empty or relative."""
        return [
            index
            for index, token_values in enumerate(self._token_values)
            if not token_values[_HOME].startswith("/")
        ]

    @functools.cached_property
    def _home_names(self) -> list[dict[str, None] | None]:
        """Return the names in each account's home, None where the tree lacks it."""
        return [
            self._names_in(token_values[_HOME]) for token_values in self._token_values
        ]

    def _names_below(self, anchor: str, folder: str) -> dict[str, None] | None:
        """Return a folder's names, walked from a folder above it, None where absent."""
        names = self._names_in(anchor)
        position = len(anchor)
        while names is not None and position < len(folder):
            end = folder.find("/", position + 1)
            if end < 0:
                end = len(folder)
            names = self._child_names(names, folder[:end], folder[position + 1 : end])
            position = end
        return names

    def _names_in(self, folder: str) -> dict[str, None] | None:
        """Return the names in a folder, None where it or a folder above is absent."""
        known = self._names_by_folder
        below: list[str] = []
        while folder and folder not in known:
            below.append(folder)
            folder = folder.rpartition("/")[0]
        if folder not in known:
            known[folder] = self._listed(folder)
        names = known[folder]
        for child in reversed(below):
            if names is None:
                return None
            names = self._child_names(names, child, child.rpartition("/")[2])
            known[child] = names
        return names

    def _child_names(
        self, names: dict[str, None], child: str, name: str
    ) -> dict[str, None] | None:
        """Return the names in a folder from its parent's names, None if absent."""
        if name in ("", "."):
            return names
        if name != ".." and name not in names:
            return None
        if child not in self._names_by_folder:
            self._names_by_folder[child] = self._listed(child)
        return self._names_by_folder[child]

    def _listed(self, folder: str) -> dict[str, None] | None:
        """Return the names the tree lists in a folder, None where it lacks it."""
        place = located(self._filesystem, folder or "/", listings=self._listings)
        if place is None:
            return None
        return self._listings.names(self._filesystem, place.resolved)


def _lines_in_force(settings: Iterable[Setting]) -> list[list[str]]:
    """Return each block's first AuthorizedKeysFile line that names a file, as words."""
    in_force: dict[str, list[str]] = {}
    for setting in settings:
        if setting.keyword == "authorizedkeysfile" and not in_force.get(setting.block):
            in_force[setting.block] = words(setting.argument)
    return list(in_force.values())


def _fillable_patterns(
    line: list[str], homes: dict[str, str]
) -> Iterator[tuple[str, str]]:
    """Yield word and pattern of a line in order, up to one sshd fails to fill in."""
    for word in line:
        if word.lower() == "none":
            continue
        pattern = without_tilde(word, homes)
        if pattern is None:
            continue
        if any(token not in _TOKEN_FORMATS for token in _TOKEN.findall(pattern)):
            return
        yield word, pattern


def _orders(lines: list[list[str]], texts: set[str]) -> list[tuple[str, ...]]:
    """Return the order in which the given texts first come in each distinct line."""
    orders = (
        tuple(dict.fromkeys(text for text in line if text in texts)) for line in lines
    )
    return list(dict.fromkeys(orders))


def _named_patterns(lines: list[list[tuple[str, str]]]) -> list[str]:
    """Return the patterns of the lines beside the default files, by their words."""
    written = sorted({entry for line in lines for entry in line})
    return list(
        dict.fromkeys(
            pattern for _word, pattern in written if pattern not in DEFAULT_KEY_FILES
        )
    )


def _first_name(path: str) -> str:
    """Return the first name of a path."""
    return path.partition("/")[0]


def _escaped(text: str) -> str:
    """Return text with its braces doubled, so a format string keeps it as written."""
    return text.replace("{", "{{").replace("}", "}}")


def _shape(literal_bytes: int, tokens: Sequence[str]) -> _Shape:
    """Return the shape of a text from its literal bytes and the tokens it holds."""
    return _Shape(
        literal_bytes + tokens.count("%"),
        tuple(map(tokens.count, _ACCOUNT_TOKENS)),
    )


def _literal_text(literals: Sequence[str], tokens: Sequence[str]) -> str:
    """Return the text of literal pieces and the percent signs between them."""
    return "".join(map(operator.add, literals, (*tokens, "")))


def _template(text: str) -> _Template:
    """Cut a text sshd fills in at its tokens into a format string and its shapes."""
    pieces = _TOKEN.split(text)
    literals, tokens = pieces[::2], pieces[1::2]
    parts = [_escaped(literals[0])]
    for token, literal in zip(tokens, literals[1:], strict=True):
        parts += (_TOKEN_FORMATS[token], _escaped(literal))
    names: set[_Shape] = set()
    name_bytes, name_tokens = 0, list[str]()
    for literal, token in zip(literals, (*tokens, None), strict=True):
        *ended, last = literal.split("/")
        if ended:
            names.add(_shape(name_bytes + byte_length(ended[0]), name_tokens))
            name_bytes, name_tokens = byte_length(last), []
        else:
            name_bytes += byte_length(last)
        if token is not None:
            name_tokens.append(token)
    names.add(_shape(name_bytes, name_tokens))
    leading = next(
        index
        for index, literal in enumerate(literals)
        if literal or index == len(tokens)
    )
    return _Template(
        format_string="".join(parts),
        leading_tokens=tuple(tokens[:leading]),
        leading_literal=literals[leading],
        shape=_shape(sum(map(byte_length, literals)), tokens),
        name_shapes=tuple(name for name in names if any(name.token_counts)),
    )


def _home_split(pattern: str) -> _HomeSplit | None:
    """Return the fixed texts around the one %h of a pattern without other tokens."""
    pieces = _TOKEN.split(pattern)
    literals, tokens = pieces[::2], pieces[1::2]
    if [token for token in tokens if token in _ACCOUNT_TOKENS] != [_HOME]:
        return None
    at = tokens.index(_HOME)
    before = _literal_text(literals[: at + 1], tokens[:at])
    after = _literal_text(literals[at + 1 :], tokens[at + 1 :])
    if "/" in after or before[:1] not in ("", "/"):
        return None
    return _HomeSplit(before, after)


def _compiled(pattern: str) -> _Pattern:
    """Cut a pattern at its tokens, an absolute one at the folder it names first."""
    template = _template(pattern)
    counts = zip(_ACCOUNT_TOKENS, template.shape.token_counts, strict=True)
    held = {token for token, count in counts if count}
    absolute = pattern.startswith("/")
    keyed_by = tuple(
        token
        for token in _ACCOUNT_TOKENS
        if token in held or (token == _HOME and not absolute)
    )
    split = _home_split(pattern)
    if not absolute:
        within_home = pattern.startswith("%h/") or not pattern.startswith("%")
        return _Pattern(pattern, template, keyed_by, None, within_home, None, split)
    first = next(
        (token.start() for token in _TOKEN.finditer(pattern) if token.group(1) != "%"),
        len(pattern),
    )
    cut = pattern.rfind("/", 0, first)
    folder = pattern[:cut].replace("%%", "%")
    first_name_format = _template(_first_name(pattern[cut + 1 :])).format_string
    head = _FolderHead(folder, first_name_format) if held else None
    return _Pattern(pattern, template, keyed_by, folder, False, head, split)


def _written_values(account: Account) -> dict[str, str]:
    """Return what each token of a key file pattern stands for as sshd fills it in."""
    written = {_NAME: account.name, _HOME: account.home}
    if account.uid >= 0:
        written[_USER_ID] = str(account.uid)
    return written


def _real_default_key_files(filesystem: PosixImage, account: Account) -> set[str]:
    """Return the real paths of the default key files of an account."""
    return set(map(filesystem.real_path, default_key_files(account)))


@register_plugin
class SshAuthorizedKeysFile(LinuxPlugin):
    """Detects the keys in key files that sshd_config adds with AuthorizedKeysFile."""

    definition = CheckDefinition(
        id="ssh_authorized_keys_file",
        technique="SSH Authorized Keys File",
        mitre_id="T1098.004",
        description=(
            "AuthorizedKeysFile in sshd_config names further files sshd accepts "
            "keys from. A key in one logs in as the account without its password, "
            "and a command= option runs on every such login."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every key of every account in the files sshd_config adds."""
        settings = read_settings(self.context, _DAEMON_CONFIG, self.definition.id)
        homes = tilde_homes(self.context.accounts)
        lines = [
            list(_fillable_patterns(line, homes)) for line in _lines_in_force(settings)
        ]
        fitting: list[str] = []
        past_path_max: list[str] = []
        for pattern in _named_patterns(lines):
            if byte_length(pattern) <= _PATH_MAX_BYTES:
                fitting.append(pattern)
            else:
                past_path_max.append(pattern)
        patterns = self._followed(fitting, bool(past_path_max))
        accounts = self.context.accounts
        if not patterns or not accounts:
            return []
        listings = Listings(_MAX_LOOKS)
        search = _KeyFileSearch(self.filesystem, accounts, listings)
        cuts = search.line_cuts(
            [[pattern for _word, pattern in line] for line in lines],
            [*patterns, *map(_compiled, (*DEFAULT_KEY_FILES, *past_path_max))],
        )
        found = sorted(
            (index, number, key_file)
            for number, pattern in enumerate(patterns)
            for index, key_file in search.key_files(
                pattern, cuts.get(pattern.text, set())
            )
        )
        findings = self._read_key_files(found, accounts, listings)
        if listings.spent:
            self._record_cut()
        return findings

    def _followed(
        self, fitting: list[str], skipped_past_path_max: bool
    ) -> list[_Pattern]:
        """Return the patterns the scan follows, recording that it left the rest."""
        followed = fitting[:_MAX_PATTERNS]
        if skipped_past_path_max or len(followed) < len(fitting):
            self._record_cut()
        return [_compiled(pattern) for pattern in followed]

    def _read_key_files(
        self,
        found: list[tuple[int, int, str]],
        accounts: Sequence[Account],
        listings: Listings,
    ) -> list[Finding]:
        """Return the rows of each key file found, read once, for its first account."""
        reporters = set(self.context.user_homes)
        real_defaults: dict[str, set[str]] = {}
        read_files: set[str] = set()
        findings: list[Finding] = []
        for index, _number, key_file in found:
            account = accounts[index]
            place = located(self.filesystem, key_file, listings=listings)
            if place is None or place.real in read_files:
                continue
            if account in reporters:
                if account.home not in real_defaults:
                    real_defaults[account.home] = _real_default_key_files(
                        self.filesystem, account
                    )
                if place.real in real_defaults[account.home]:
                    continue
            read_files.add(place.real)
            text = self._read_text(place.resolved, MAX_KEY_FILE_BYTES)
            findings.extend(key_findings(self, key_file, text, account))
        return findings

    def _record_cut(self) -> None:
        """Record in the ledger that the scan left key files of sshd_config unread."""
        ledger.record_artifact_failure(
            self.definition.id,
            _DAEMON_CONFIG,
            f"AuthorizedKeysFile names more than {_MAX_PATTERNS} files, one past "
            f"{_PATH_MAX_BYTES} bytes or files whose folders take more than "
            f"{_MAX_LOOKS} looks to walk, and the rest was left unread",
        )
