"""Detection for the members of the groups that sudoers rules name."""

from __future__ import annotations

import enum
import re
import string
from collections.abc import Iterable, Iterator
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
    BLANKS,
    MAX_ACCOUNT_BYTES,
    account_number,
    database_lines,
    first_entries,
    is_compat_name,
    passwd_accounts,
)
from pyrsistencesniper.linux.sudoers import read_sudoers
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_GROUP_FILE = "/etc/group"
_NUL = "\0"
_GROUP_FIELDS = 4
_NAME_FIELD = 0
_ID_FIELD = 2
_PASSWD_GROUP_ID_FIELD = 3
_NIS_EMPTY_ID = 0
_MAX_LABEL_NAME_CHARS = 255

_WORD_CHARACTER = r'[^#>!=:,() "\\]|\\.'
_WORD = rf"(?:{_WORD_CHARACTER})++"
_WORD_END = rf"(?!{_WORD_CHARACTER})"
_DEFAULTS_KEYWORD = re.compile(
    rf'Defaults(?:(?P<binding>[:@>!] ?!*+)(?={_WORD_CHARACTER}|"|#-?[0-9])|{_WORD_END})'
)
_USER_ALIAS_KEYWORD = re.compile(rf"User_Alias{_WORD_END}")
_ALIAS_NAME = re.compile(r"[A-Z][A-Z0-9_]*+")
_ALIAS_DEFINITION = re.compile(rf" ?(?P<name>{_ALIAS_NAME.pattern}){_WORD_END} ?= ?")
_ALIAS_SEPARATOR = re.compile(r" ?: ?")
_USER_ITEM = re.compile(
    r"(?P<negations>(?:! ?)*+)"
    r'(?:"(?P<string>(?:\\.|[^"\\])*+)"'
    rf"|(?P<word>(?:%:?)?#-?[0-9]++|(?:%:)?{_WORD}))"
)
_LIST_COMMA = re.compile(r" ?, ?")
_BACKSLASH_ESCAPE = re.compile(
    rb"\\(?:x(?P<byte>[0-9A-Fa-f]{2})|(?P<kept>.))", re.DOTALL
)
_ASCII_LOWERCASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

_MATCH_GROUP_BY_GID = "match_group_by_gid"
_CASE_INSENSITIVE_GROUP = "case_insensitive_group"
_CASE_INSENSITIVE_USER = "case_insensitive_user"
_FLAG_DEFAULTS = {
    _MATCH_GROUP_BY_GID: False,
    _CASE_INSENSITIVE_GROUP: True,
    _CASE_INSENSITIVE_USER: True,
}
_BOUND_FLAG = re.compile(rf"(?<![a-z_])(?:{'|'.join(_FLAG_DEFAULTS)})(?![a-z_])")
_SETTING = re.compile(
    r" ?(?P<negations>(?:! ?)*+)(?P<name>[a-z_]++)"
    r'(?P<value> ?[-+]?= ?(?:"(?:\\.|[^"\\])*+"|(?:\\.|[^#=, "\\])*+))?'
    r" ?(?P<end>,|#|$)"
)

_MAX_READS = 1 << 20

_SIGNED_NUMBER = re.compile(r"(?:\+|(?P<minus>-))?(?P<digits>[0-9]++)")
_GROUP_ID_MODULUS = 1 << 32
_MOST_NEGATIVE_ID = -(1 << 31)
_NO_CHANGE_ID = _GROUP_ID_MODULUS - 1
_MAX_ID_DIGITS = len(str(_NO_CHANGE_ID))

_LookupKey = str | int


class _ReadCapReachedError(Exception):
    """Raised when reading the user lists takes more reads than _MAX_READS."""


class _Kind(enum.Enum):
    """What an item of a sudoers user list matches an account by."""

    ALL = enum.auto()
    GROUP = enum.auto()
    USER = enum.auto()
    ALIAS = enum.auto()
    NOTHING = enum.auto()


class _Item(NamedTuple):
    """One item of a user list: its "!", its kind and its name as sudo spells it."""

    negated: bool
    kind: _Kind
    name: str


class _Account(NamedTuple):
    """The name as sudo compares it, user ID and held group IDs the lists tell apart."""

    name: str | None
    uid: int | None
    gids: frozenset[int]


class _Verdict(NamedTuple):
    """The group lookups a user list grants an account by, and if a denial ended it."""

    keys: frozenset[_LookupKey]
    denied: bool


class _Reading(NamedTuple):
    """An account with the lookups it matches and the alias verdicts found for it."""

    account: _Account
    verdicts: dict[tuple[str, bool], _Verdict]
    matches: dict[_LookupKey, bool]


class _GroupLookups(NamedTuple):
    """The lookups sudo makes for each rule group name and the IDs each one finds."""

    keys_of: dict[str, tuple[_LookupKey, ...]]
    ids_of: dict[_LookupKey, frozenset[int]]


def _membership_lines(text: str) -> Iterator[str]:
    """Yield each /etc/group line as glibc cuts it, comments kept for initgroups."""
    for raw in text.split("\n"):
        yield raw.partition(_NUL)[0].lstrip(BLANKS)


def _groups(lines: Iterable[str]) -> Iterator[tuple[str, int, list[str]]]:
    """Yield the name, ID and members of each line that glibc parses as a group."""
    for line in lines:
        fields = line.split(":", _GROUP_FIELDS - 1)
        nis_empty_id = (
            len(fields) == _GROUP_FIELDS
            and not fields[_ID_FIELD]
            and is_compat_name(fields[_NAME_FIELD])
        )
        fields += [""] * (_GROUP_FIELDS - len(fields))
        name, _password, group_id, listed = fields
        gid = _NIS_EMPTY_ID if nis_empty_id else account_number(group_id)
        if gid is not None:
            members = (part.lstrip(BLANKS) for part in listed.split(","))
            yield name, gid, [member for member in members if member]


def _sudo_id(name: str) -> int | None:
    """Return the ID that a name of the form #ID stands for in sudo, else None."""
    if not name.startswith("#"):
        return None
    number = _SIGNED_NUMBER.fullmatch(name[1:].lstrip(BLANKS))
    if number is None:
        return None
    magnitude = number["digits"].lstrip("0") or "0"
    if len(magnitude) > _MAX_ID_DIGITS:
        return None
    value = int(magnitude)
    if number["minus"]:
        value = -value
    if not _MOST_NEGATIVE_ID <= value < _GROUP_ID_MODULUS:
        return None
    gid = value % _GROUP_ID_MODULUS
    return None if gid == _NO_CHANGE_ID else gid


def _folded(name: str) -> str:
    """Return a name with its ASCII capitals lowered, as strcasecmp compares it."""
    return name.translate(_ASCII_LOWERCASE)


def _unescaped(word: str) -> str:
    """Return a word with its escapes resolved as sudo's fill_txt does, cut at a NUL."""
    raw = _BACKSLASH_ESCAPE.sub(
        lambda escape: (
            bytes.fromhex(escape["byte"].decode()) if escape["byte"] else escape["kept"]
        ),
        word.encode(),
    )
    return raw.decode(errors="backslashreplace").partition(_NUL)[0]


def _is_negated(negations: str) -> bool:
    """Tell whether a run of "!" before an item is odd, as sudo drops them in pairs."""
    return any(len(run) % 2 for run in negations.split())


def _label(file: str, name: str) -> str:
    """Return the path a row shows for a line of a file, its name cut to a bound."""
    return f"{file} [{name[:_MAX_LABEL_NAME_CHARS]}]"


def _spelled_item(negated: bool, written: str, spelled: str) -> _Item:
    """Return the item a written user, group or netgroup stands for, by its mark."""
    if written.startswith("+"):
        return _Item(negated, _Kind.NOTHING, spelled)
    if not written.startswith("%"):
        return _Item(negated, _Kind.USER, spelled)
    group = spelled[1:]
    if not group or group.startswith(":"):
        return _Item(negated, _Kind.NOTHING, group)
    return _Item(negated, _Kind.GROUP, group)


def _user_item(item: re.Match[str]) -> _Item:
    """Return the item a match of the user list pattern stands for."""
    negated = _is_negated(item["negations"])
    quoted = item["string"]
    if quoted is not None:
        # sudo keeps each backslash of a string but the one before a quote.
        return _spelled_item(negated, quoted, quoted.replace('\\"', '"'))
    word = item["word"]
    if word == "ALL":
        return _Item(negated, _Kind.ALL, word)
    if _ALIAS_NAME.fullmatch(word):
        return _Item(negated, _Kind.ALIAS, word)
    return _spelled_item(negated, word, _unescaped(word))


def _user_list(statement: str, start: int) -> tuple[list[_Item], int]:
    """Return the items of the user list at start and the position where it ends."""
    items: list[_Item] = []
    position = start
    while (item := _USER_ITEM.match(statement, position)) is not None:
        items.append(_user_item(item))
        comma = _LIST_COMMA.match(statement, item.end())
        if comma is None:
            return items, item.end()
        position = comma.end()
    return items, position


def _alias_order(aliases: dict[str, list[_Item]], roots: Iterable[str]) -> list[str]:
    """Order the aliases roots reach so each follows those it uses, loops cut."""
    ordered: dict[str, None] = {}
    entered: set[str] = set()
    for root in roots:
        if root in entered:
            continue
        entered.add(root)
        stack = [(root, iter(aliases[root]))]
        while stack:
            name, items = stack[-1]
            used = next(
                (
                    item.name
                    for item in items
                    if item.kind is _Kind.ALIAS
                    and item.name in aliases
                    and item.name not in entered
                ),
                None,
            )
            if used is None:
                stack.pop()
                ordered[name] = None
                continue
            entered.add(used)
            stack.append((used, iter(aliases[used])))
    return list(ordered)


def _looping_aliases(aliases: dict[str, list[_Item]], order: list[str]) -> set[str]:
    """Return the ordered aliases that reach themselves through the aliases they use."""
    used_by: dict[str, list[str]] = {name: [] for name in order}
    looping: set[str] = set()
    for name in order:
        for item in aliases[name]:
            if item.kind is _Kind.ALIAS and item.name in aliases:
                used_by[item.name].append(name)
                if item.name == name:
                    looping.add(name)
    placed: set[str] = set()
    for root in reversed(order):
        if root in placed:
            continue
        placed.add(root)
        component = [root]
        for name in component:
            for user in used_by[name]:
                if user not in placed:
                    placed.add(user)
                    component.append(user)
        if len(component) > 1:
            looping.update(component)
    return looping


class _Policy:
    """The rule user lists, user aliases and group matching flags of a policy."""

    def __init__(self, statements: Iterable[str]) -> None:
        self.rule_lists: list[list[_Item]] = []
        self.aliases: dict[str, list[_Item]] = {}
        self._flags = dict(_FLAG_DEFAULTS)
        self._bound_flags: set[str] = set()
        for statement in statements:
            self._read(statement)

    def _read(self, statement: str) -> None:
        """Take in a statement: a Defaults line, a user alias line or a rule's users."""
        defaults = _DEFAULTS_KEYWORD.match(statement)
        if defaults is not None:
            self._read_defaults(statement, defaults)
            return
        user_alias = _USER_ALIAS_KEYWORD.match(statement)
        if user_alias is not None:
            self._read_user_aliases(statement, user_alias.end())
            return
        self.rule_lists.append(_user_list(statement, 0)[0])

    def _read_defaults(self, statement: str, defaults: re.Match[str]) -> None:
        """Set the flags an unbound Defaults line sets, note those a bound one sets."""
        if defaults["binding"] is not None:
            self._bound_flags.update(
                flag[0] for flag in _BOUND_FLAG.finditer(statement)
            )
            return
        position = defaults.end()
        while (setting := _SETTING.match(statement, position)) is not None:
            name = setting["name"]
            if setting["value"] is None and name in self._flags:
                self._flags[name] = not _is_negated(setting["negations"])
            if setting["end"] != ",":
                return
            position = setting.end()

    def _read_user_aliases(self, statement: str, position: int) -> None:
        """Keep each user alias a User_Alias line defines, a name's first definition."""
        while (definition := _ALIAS_DEFINITION.match(statement, position)) is not None:
            items, end = _user_list(statement, definition.end())
            self.aliases.setdefault(definition["name"], items)
            separator = _ALIAS_SEPARATOR.match(statement, end)
            if separator is None:
                return
            position = separator.end()

    def items(self) -> Iterator[_Item]:
        """Yield every item of the rule user lists and of the user aliases."""
        for items in (*self.rule_lists, *self.aliases.values()):
            yield from items

    def group_names(self) -> set[str]:
        """Return the names of the groups the user lists name."""
        return {item.name for item in self.items() if item.kind is _Kind.GROUP}

    def may_hold(self, flag: str) -> set[bool]:
        """Return each value a flag can take, both where a bound Defaults sets it."""
        if flag in self._bound_flags:
            return {True, False}
        return {self._flags[flag]}


def _group_lookups(names: set[str], policy: _Policy, text: str) -> _GroupLookups:
    """Return the #ID, getgrnam and getgrgid lookups of each name, one set a lookup."""
    first_name_of: dict[int, str] = {}
    first_id_of: dict[str, int] = {}
    for name, gid, _members in _groups(database_lines(text)):
        if not is_compat_name(name):
            first_name_of.setdefault(gid, name)
            first_id_of.setdefault(name, gid)
    by_gid = policy.may_hold(_MATCH_GROUP_BY_GID)
    fold = True in policy.may_hold(_CASE_INSENSITIVE_GROUP)
    spelled = _folded if fold else str
    held_by_name: dict[str, set[int]] = {}
    if False in by_gid:
        for gid, name in first_name_of.items():
            held_by_name.setdefault(spelled(name), set()).add(gid)
    keys_of: dict[str, tuple[_LookupKey, ...]] = {}
    ids_of: dict[_LookupKey, frozenset[int]] = {}
    for name in names:
        keys: list[_LookupKey] = []
        named = spelled(name)
        if named in held_by_name:
            keys.append(named)
            if named not in ids_of:
                ids_of[named] = frozenset(held_by_name[named])
        gids = [first_id_of[name]] if True in by_gid and name in first_id_of else []
        if (numbered := _sudo_id(name)) is not None:
            gids.append(numbered)
        for gid in gids:
            keys.append(gid)
            ids_of.setdefault(gid, frozenset((gid,)))
        keys_of[name] = tuple(keys)
    return _GroupLookups(keys_of, ids_of)


def _accounts(text: str) -> dict[str, tuple[int, int]]:
    """Map each account name to the user and group ID of the entry getpwnam returns."""
    return {
        fields[_NAME_FIELD]: (uid, gid)
        for fields, uid in first_entries(passwd_accounts(text))
        if (gid := account_number(fields[_PASSWD_GROUP_ID_FIELD])) is not None
    }


class _UserListReader:
    """Reads the user lists of a policy for an account as sudo does, last item first."""

    def __init__(self, policy: _Policy, lookups: _GroupLookups) -> None:
        self._policy = policy
        self._lookups = lookups
        self._alias_order = _alias_order(
            policy.aliases,
            (
                item.name
                for items in policy.rule_lists
                for item in items
                if item.kind is _Kind.ALIAS and item.name in policy.aliases
            ),
        )
        self._looping = _looping_aliases(policy.aliases, self._alias_order)
        self._fold_users = True in policy.may_hold(_CASE_INSENSITIVE_USER)
        named = {
            item.name
            for item in policy.items()
            if item.kind in (_Kind.USER, _Kind.ALIAS)
        }
        self._spelled_users = {name: self._spelled(name) for name in named}
        self._user_ids = {name: _sudo_id(name) for name in named}
        self._named_users = set(self._spelled_users.values())
        self._named_uids = {uid for uid in self._user_ids.values() if uid is not None}
        reached = (
            *policy.rule_lists,
            *(policy.aliases[name] for name in self._alias_order),
        )
        granting = {
            key
            for items in reached
            for item in items
            if item.kind is _Kind.GROUP and not item.negated
            for key in lookups.keys_of[item.name]
        }
        self._unread_grant = frozenset().union(
            *(lookups.ids_of[key] for key in granting)
        )
        self._reads_left = _MAX_READS
        self.exhausted = False
        self._granted: dict[_Account, frozenset[int]] = {}

    def granted_gids(
        self, name: str, uid: int | None, gids: frozenset[int]
    ) -> frozenset[int]:
        """Return the group IDs the rules grant an account, alike accounts read once."""
        spelled = self._spelled(name)
        account = _Account(
            spelled if spelled in self._named_users else None,
            uid if uid in self._named_uids else None,
            gids,
        )
        if account in self._granted:
            return self._granted[account]
        try:
            granted = self._grant(_Reading(account, {}, {}))
        except _ReadCapReachedError:
            self.exhausted = True
            return self._unread_grant & gids
        self._granted[account] = granted
        return granted

    def _charge(self, reads: int) -> None:
        """Count reads against the cap, raising _ReadCapReachedError once past it."""
        self._reads_left -= reads
        if self._reads_left < 0:
            raise _ReadCapReachedError

    def _spelled(self, name: str) -> str:
        """Return a user name in the form sudo compares it in."""
        return _folded(name) if self._fold_users else name

    def _grant(self, reading: _Reading) -> frozenset[int]:
        """Return the group IDs the rules grant, the reached loop-free aliases first."""
        for name in self._alias_order:
            if name not in self._looping:
                items = self._policy.aliases[name]
                for inverted in (False, True):
                    reading.verdicts[name, inverted] = self._verdict(
                        items, inverted, reading
                    )
        keys: set[_LookupKey] = set()
        for items in self._policy.rule_lists:
            keys |= self._verdict(items, False, reading).keys
        held = reading.account.gids
        granted: set[int] = set()
        for key in keys:
            ids = self._lookups.ids_of[key]
            self._charge(min(len(ids), len(held)))
            granted |= ids & held
        return frozenset(granted)

    def _verdict(
        self, items: list[_Item], inverted: bool, reading: _Reading
    ) -> _Verdict:
        """Return the lookups a list grants behind the last item denying the account."""
        self._charge(1)
        keys: set[_LookupKey] = set()
        expanding: set[str | None] = set()
        frames: list[tuple[str | None, bool, Iterator[_Item]]] = [
            (None, inverted, reversed(items))
        ]
        while frames:
            alias, frame_inverted, pending = frames[-1]
            item = next(pending, None)
            if item is None:
                frames.pop()
                expanding.discard(alias)
                continue
            self._charge(1)
            denies = item.negated != frame_inverted
            if self._expands(item, expanding):
                if item.name in self._looping:
                    expanding.add(item.name)
                    frames.append(
                        (item.name, denies, reversed(self._policy.aliases[item.name]))
                    )
                    continue
                nested = reading.verdicts[item.name, denies]
                self._charge(len(nested.keys))
                keys |= nested.keys
                if nested.denied:
                    return _Verdict(frozenset(keys), True)
                continue
            if not self._matches(item, reading):
                continue
            if denies:
                return _Verdict(frozenset(keys), True)
            if item.kind is _Kind.GROUP:
                keys.update(self._lookups.keys_of[item.name])
        return _Verdict(frozenset(keys), False)

    def _expands(self, item: _Item, expanding: set[str | None]) -> bool:
        """Tell whether an item names a user alias that alias_get hands out."""
        return (
            item.kind is _Kind.ALIAS
            and item.name in self._policy.aliases
            and item.name not in expanding
        )

    def _matches(self, item: _Item, reading: _Reading) -> bool:
        """Tell whether an item other than an expanded alias matches the account."""
        if item.kind is _Kind.ALL:
            return True
        if item.kind is _Kind.GROUP:
            return any(
                self._holds(key, reading) for key in self._lookups.keys_of[item.name]
            )
        if item.kind is _Kind.NOTHING:
            return False
        return self._names(item.name, reading.account)

    def _holds(self, key: _LookupKey, reading: _Reading) -> bool:
        """Tell whether the account holds an ID a lookup finds, a lookup read once."""
        if key not in reading.matches:
            ids = self._lookups.ids_of[key]
            self._charge(min(len(ids), len(reading.account.gids)))
            reading.matches[key] = not ids.isdisjoint(reading.account.gids)
        return reading.matches[key]

    def _names(self, name: str, account: _Account) -> bool:
        """Tell whether a user name or #ID names an account, as userpw_matches does."""
        uid = self._user_ids[name]
        if uid is not None and uid == account.uid:
            return True
        return self._spelled_users[name] == account.name


@register_plugin
class SudoGroupMember(LinuxPlugin):
    """Detects the accounts in groups that the sudoers policy grants rights to."""

    definition = CheckDefinition(
        id="sudo_group_member",
        technique="Sudo Group Member",
        mitre_id="T1098.007",
        description=(
            "A member of a group that a sudoers rule names may run what that "
            "rule allows. Adding an account to the group grants this without a "
            "change to the sudoers files."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each member of a group whose membership a sudoers rule matches."""
        policy = _Policy(
            statement
            for _file, statement in read_sudoers(self.context, self.definition.id)
        )
        names = policy.group_names()
        if not names:
            return []
        group_text = self._read_text(_GROUP_FILE, MAX_ACCOUNT_BYTES)
        lookups = _group_lookups(names, policy, group_text)
        relevant = frozenset().union(*lookups.ids_of.values())
        accounts = _accounts(self._read_text(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES))
        held: dict[str, set[int]] = {}
        for _name, gid, listed in _groups(_membership_lines(group_text)):
            if gid in relevant:
                for member in listed:
                    held.setdefault(member, set()).add(gid)
        primary: dict[int, list[str]] = {}
        for name, (_uid, gid) in accounts.items():
            if gid in relevant:
                held.setdefault(name, set()).add(gid)
                primary.setdefault(gid, []).append(name)
        reader = _UserListReader(policy, lookups)
        granted = {
            name: reader.granted_gids(
                name, accounts[name][0] if name in accounts else None, frozenset(gids)
            )
            for name, gids in held.items()
        }
        if reader.exhausted:
            ledger.record_artifact_failure(
                self.definition.id,
                _GROUP_FILE,
                f"matching the accounts took more than {_MAX_READS} reads of user "
                "list items and group IDs, and each account left counts for every "
                'group a rule names without "!"',
            )
        findings = self._group_rows(group_text, relevant, granted, primary)
        findings += [
            self._row(_label(ACCOUNTS_FILE, name), name, ACCOUNTS_FILE)
            for gid, unlisted in primary.items()
            for name in unlisted
            if gid in granted[name]
        ]
        return findings

    def _group_rows(
        self,
        text: str,
        relevant: frozenset[int],
        granted: dict[str, frozenset[int]],
        primary: dict[int, list[str]],
    ) -> list[Finding]:
        """Return a row per granted member of each group line, primary members taken."""
        findings: list[Finding] = []
        reported: set[tuple[str, str]] = set()
        for name, gid, listed in _groups(_membership_lines(text)):
            if gid not in relevant:
                continue
            label = _label(_GROUP_FILE, name)
            for member in (*listed, *primary.pop(gid, [])):
                if gid in granted[member] and (label, member) not in reported:
                    reported.add((label, member))
                    findings.append(self._row(label, member, _GROUP_FILE))
        return findings

    def _row(self, label: str, member: str, source: str) -> Finding:
        """Return the row for an account that a membership grants sudo rights to."""
        return self.make_finding(
            path=label,
            value=member,
            access=AccessLevel.ROOT,
            command="",
            time_evidence=(FileWriteTime(path=source),),
        )
