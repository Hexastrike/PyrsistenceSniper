"""Detection for commands the SSH daemon and the SSH client are configured to run."""

from __future__ import annotations

import bisect
import math
import re
from collections.abc import Iterator, Mapping
from operator import attrgetter
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.linux.ssh_config import (
    SYSTEM_DIRECTORY,
    TOP_BLOCK,
    USER_DIRECTORY,
    Setting,
    read_settings,
    tilde_homes,
    without_tilde,
    words,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_DAEMON_CONFIG = f"{SYSTEM_DIRECTORY}/sshd_config"
_DAEMON_COMMAND_LABELS = {
    "authorizedkeyscommand": "AuthorizedKeysCommand",
    "authorizedprincipalscommand": "AuthorizedPrincipalsCommand",
    "forcecommand": "ForceCommand",
    "subsystem": "Subsystem",
    "sshdsessionpath": "SshdSessionPath",
    "sshdauthpath": "SshdAuthPath",
}
_USER_KEYWORD_OF_LOOKUP_COMMAND = {
    "authorizedkeyscommand": "authorizedkeyscommanduser",
    "authorizedprincipalscommand": "authorizedprincipalscommanduser",
}
_LOOKUP_COMMANDS = frozenset(_USER_KEYWORD_OF_LOOKUP_COMMAND)
_LOOKUP_USER_KEYWORDS = frozenset(_USER_KEYWORD_OF_LOOKUP_COMMAND.values())
_PROGRAM_PATH_KEYWORDS = frozenset({"sshdsessionpath", "sshdauthpath"})
_FORCED_INTERNAL_SFTP = re.compile(r"internal-sftp(?:[ \t]|\Z)")
_ASSEMBLED_ESCAPES = str.maketrans({mark: "\\" + mark for mark in "\\'\""})
_LEVELS_HIGHEST_FIRST = (AccessLevel.ROOT, AccessLevel.USER)
_PERCENT_TOKEN = re.compile("%(.?)")
_MAX_SUPERUSER_CHARS_TRIED = 1 << 18

_CLIENT_CONFIG = f"{SYSTEM_DIRECTORY}/ssh_config"
_USER_CLIENT_CONFIG = f"{USER_DIRECTORY}/config"
_CLIENT_COMMAND_LABELS = {
    "proxycommand": "ProxyCommand",
    "localcommand": "LocalCommand",
    "knownhostscommand": "KnownHostsCommand",
}
_CRITERIA_WITHOUT_ARGUMENT = frozenset({"all", "canonical", "final"})


class _DaemonCommand(NamedTuple):
    """A daemon command line, its login rank, row name, command and program path."""

    setting: Setting
    rank: int
    name: str
    command: str
    program: str


class _UserLine(NamedTuple):
    """A lookup user line in force: its login rank, its block and the level it names."""

    rank: int
    block: str
    level: AccessLevel | None


def _first_word(argument: str) -> str:
    """Return the first word OpenSSH reads from an argument, empty if it has no word."""
    return "".join(words(argument, limit=1))


def _applies_everywhere(setting: Setting) -> bool:
    """Report whether a block line is Match all or a Host line that takes every host."""
    if setting.keyword == "match":
        criteria = [word.lower() for word in words(setting.argument, limit=2)]
        return criteria == ["all"]
    if setting.keyword != "host":
        return False
    patterns = words(setting.argument)
    negated = any(pattern.startswith("!") for pattern in patterns)
    return "*" in patterns and not negated


def _always_applied_blocks(settings: list[Setting]) -> set[str]:
    """Return the blocks that always apply: the top level, Match all and Host *."""
    blocks = {TOP_BLOCK}
    blocks.update(setting.block for setting in settings if _applies_everywhere(setting))
    return blocks


def _from_start_folder(path: str) -> str:
    """Return a path as sshd reaches it from the folder it starts in."""
    return path if path.startswith("/") else f"/{path}"


def _program_path(word: str, homes: dict[str, str]) -> str:
    """Return the path sshd keeps for a program path word, empty where it refuses it."""
    if word.lower() == "none":
        return "none"
    path = without_tilde(word, homes) if word else None
    return "" if path is None else _from_start_folder(path)


def _assembled_word(word: str) -> str:
    """Return a word as argv_assemble writes it: marks escaped, blanks in quotes."""
    escaped = word.translate(_ASSEMBLED_ESCAPES)
    if any(separator in word for separator in " \t"):
        return f'"{escaped}"'
    return escaped


def _subsystem(argument: str) -> tuple[str, str]:
    """Return a Subsystem's name and assembled command, empty when no program runs."""
    name, *command = words(argument) or [""]
    if not name or not command or not command[0] or command[0] == "internal-sftp":
        return name, ""
    program = _assembled_word(command[0])
    arguments = " ".join(map(_assembled_word, command[1:]))
    return name, f"{program} {arguments}" if arguments else program


def _lookup_command(argument: str) -> str:
    """Return a lookup command, empty for none and for one starting without a slash."""
    return argument if argument.startswith("/") else ""


def _forced_command(argument: str) -> str:
    """Return a forced command, empty for none and for sshd's own internal-sftp."""
    if argument.lower() == "none" or _FORCED_INTERNAL_SFTP.match(argument):
        return ""
    return argument


def _daemon_command(
    setting: Setting, label: str, homes: dict[str, str]
) -> tuple[str, str, str]:
    """Return a daemon keyword's row name, its command and the program path it names."""
    argument = setting.argument
    if setting.keyword in _PROGRAM_PATH_KEYWORDS:
        path = _program_path(_first_word(argument), homes)
        return label, path, _from_start_folder(path) if path else ""
    if setting.keyword == "subsystem":
        name, command = _subsystem(argument)
        return f"{label} {name}", command, ""
    if setting.keyword in _LOOKUP_COMMANDS:
        return label, _lookup_command(argument), ""
    return label, _forced_command(argument), ""


def _login_ranks(settings: list[Setting]) -> Iterator[tuple[int, Setting]]:
    """Yield each line with its login rank: Match lines in read order, the top last."""
    for index, setting in enumerate(settings):
        top_level = setting.block == TOP_BLOCK
        yield (index + len(settings) if top_level else index), setting


def _first_lines(settings: list[Setting]) -> dict[tuple[str, str], tuple[int, Setting]]:
    """Map each block and keyword to the login rank and line of its first setting."""
    first: dict[tuple[str, str], tuple[int, Setting]] = {}
    for rank, setting in _login_ranks(settings):
        first.setdefault((setting.block, setting.keyword), (rank, setting))
    return first


def _daemon_commands(
    settings: list[Setting], startup_blocks: set[str], homes: dict[str, str]
) -> list[_DaemonCommand]:
    """Return each command keyword's first line per block, a program path's once."""
    commands: list[_DaemonCommand] = []
    already_set: set[tuple[str, str]] = set()
    for rank, setting in _login_ranks(settings):
        label = _DAEMON_COMMAND_LABELS.get(setting.keyword)
        if label is None:
            continue
        program_path = setting.keyword in _PROGRAM_PATH_KEYWORDS
        if program_path and setting.block not in startup_blocks:
            continue
        name, command, program = _daemon_command(setting, label, homes)
        place = (TOP_BLOCK if program_path else setting.block, name)
        if place in already_set:
            continue
        already_set.add(place)
        commands.append(_DaemonCommand(setting, rank, name, command, program))
    return commands


def _unshadowed(
    commands: list[_DaemonCommand], startup_blocks: set[str]
) -> list[_DaemonCommand]:
    """Return the commands that no Match all line ahead in login order replaces."""
    first_everywhere: dict[str, int] = {}
    for entry in commands:
        if entry.setting.block in startup_blocks:
            first_everywhere[entry.name] = min(
                entry.rank, first_everywhere.get(entry.name, entry.rank)
            )
    return [
        entry
        for entry in commands
        if entry.setting.keyword in _PROGRAM_PATH_KEYWORDS
        or entry.rank <= first_everywhere.get(entry.name, entry.rank)
    ]


def _name_pieces(word: str) -> list[str] | None:
    """Return the text around each %u of a lookup user word, None if sshd refuses it."""
    if not word:
        return None
    pieces: list[list[str]] = [[]]
    end = 0
    for token in _PERCENT_TOKEN.finditer(word):
        pieces[-1].append(word[end : token.start()])
        end = token.end()
        if token[1] == "u":
            pieces.append([])
        elif token[1] == "%":
            pieces[-1].append("%")
        else:
            return None
    pieces[-1].append(word[end:])
    return ["".join(piece) for piece in pieces]


def _token_value(name: str, pieces: list[str]) -> str:
    """Return the text that fills each gap between pieces to spell a name, or empty."""
    gaps = len(pieces) - 1
    if gaps > len(name):
        return ""
    size, rest = divmod(len(name) - sum(map(len, pieces)), gaps)
    start = len(pieces[0])
    value = name[start : start + size]
    return value if size > 0 and not rest and value.join(pieces) == name else ""


def _prefix_range(names: list[str], prefix: str) -> range:
    """Return where the sorted names that start with a prefix stand in their list."""

    def head(name: str) -> str:
        """Return as much of a name as the prefix is long."""
        return name[: len(prefix)]

    low = bisect.bisect_left(names, prefix, key=head)
    return range(low, bisect.bisect_right(names, prefix, lo=low, key=head))


class _LookupUsers:
    """The level of the account each lookup user word names, for any login."""

    def __init__(
        self, user_ids: Mapping[str, int], empty_login_uid: int | None
    ) -> None:
        named_ids = dict(user_ids)
        if empty_login_uid is not None:
            named_ids[""] = empty_login_uid
        self._account_levels = {
            name: AccessLevel.ROOT if uid == 0 else AccessLevel.USER
            for name, uid in named_ids.items()
        }
        self._superusers = sorted(
            name
            for name, level in self._account_levels.items()
            if level is AccessLevel.ROOT
        )
        self._superusers_backwards = sorted(name[::-1] for name in self._superusers)
        self._chars_left = _MAX_SUPERUSER_CHARS_TRIED
        self._word_levels: dict[str, AccessLevel | None] = {}

    @property
    def cut(self) -> bool:
        """Report whether the budget ran out before every superuser name was tried."""
        return self._chars_left < 0

    def level(self, word: str) -> AccessLevel | None:
        """Return the level of the account a word names, None if sshd refuses it."""
        if word not in self._word_levels:
            self._word_levels[word] = self._look_up(word)
        return self._word_levels[word]

    def _look_up(self, word: str) -> AccessLevel | None:
        """Return a word's level, filling it in and looking the name up as sshd does."""
        pieces = _name_pieces(word)
        if pieces is None:
            return None
        if len(pieces) == 1:
            return self._account_levels.get(pieces[0], AccessLevel.USER)
        if self._spells_superuser(pieces):
            return AccessLevel.ROOT
        return AccessLevel.USER

    def _spells_superuser(self, pieces: list[str]) -> bool:
        """Report whether a login in %u spells a superuser, False past the budget."""
        empty_fill_level = self._account_levels.get("".join(pieces))
        if "" in self._account_levels and empty_fill_level is AccessLevel.ROOT:
            return True
        starts = _prefix_range(self._superusers, pieces[0])
        ends = _prefix_range(self._superusers_backwards, pieces[-1][::-1])
        candidates = (
            (self._superusers[index] for index in starts)
            if len(starts) <= len(ends)
            else (self._superusers_backwards[index][::-1] for index in ends)
        )
        for name in candidates:
            self._chars_left -= len(name)
            if self._chars_left < 0:
                return False
            login = _token_value(name, pieces)
            if login and login in self._account_levels:
                return True
        return False


def _refused_at_start(
    settings: list[Setting],
    command_keyword: str,
    users: list[_UserLine],
    startup_blocks: set[str],
) -> bool:
    """Report whether sshd stops at start for a lookup command without its user."""
    startup_command = next(
        (
            setting
            for setting in settings
            if setting.keyword == command_keyword and setting.block in startup_blocks
        ),
        None,
    )
    if startup_command is None or startup_command.argument.lower() == "none":
        return False
    return all(user.block not in startup_blocks for user in users)


def _run_as_levels(
    command_ranks: dict[str, int],
    users: list[_UserLine],
    startup_blocks: set[str],
    refused_at_start: bool,
) -> dict[str, AccessLevel | None]:
    """Map each lookup command's block to the highest level any login runs it with."""
    startup_user_rank = next(
        (user.rank for user in users if user.block in startup_blocks), math.inf
    )
    own_user_rank = {user.block: user.rank for user in users}
    reach: dict[AccessLevel, tuple[list[int], list[float]]] = {
        level: ([], [-math.inf]) for level in _LEVELS_HIGHEST_FIRST
    }
    for user in users:
        if user.level is None:
            continue
        user_ranks, latest_commands = reach[user.level]
        user_ranks.append(user.rank)
        block_command = command_ranks.get(user.block, math.inf)
        latest_commands.append(max(latest_commands[-1], block_command))
    levels: dict[str, AccessLevel | None] = {}
    for block, command_rank in command_ranks.items():
        levels[block] = None
        if refused_at_start and block in startup_blocks:
            continue
        limit = min(startup_user_rank, own_user_rank.get(block, math.inf))
        for level, (user_ranks, latest_commands) in reach.items():
            # A user line counts where its block sets no command ahead of this one.
            if latest_commands[bisect.bisect_right(user_ranks, limit)] >= command_rank:
                levels[block] = level
                break
    return levels


def _match_commands(argument: str) -> Iterator[str]:
    """Yield the commands the exec criteria of a client Match line run to test it."""
    criteria = iter(words(argument))
    for criterion in criteria:
        name, joined, criterion_argument = criterion.removeprefix("!").partition("=")
        name = name.lower()
        if name in _CRITERIA_WITHOUT_ARGUMENT:
            continue
        if not criterion_argument:
            criterion_argument = next(criteria, "")
            # OpenSSH up to 9.6 also takes an equals sign set apart by blanks.
            if not joined and criterion_argument.startswith("="):
                criterion_argument = criterion_argument.removeprefix("=") or next(
                    criteria, ""
                )
        if name == "exec" and criterion_argument:
            yield criterion_argument


class _SshCommandCheck(LinuxPlugin):
    """Base of the two SSH command checks, building the row of one command."""

    def _command_finding(
        self,
        setting: Setting,
        name: str,
        command: str,
        access: AccessLevel,
        program: str = "",
    ) -> Finding:
        """Create the row of one command, its path naming the keyword and the block."""
        return self.make_finding(
            path=f"{setting.file} [{setting.label(name)}]",
            value=command,
            access=access,
            resolve_target=program,
            time_evidence=(FileWriteTime(path=setting.file),),
        )


@register_plugin
class SshdConfigCommand(_SshCommandCheck):
    """Detects the commands and programs sshd starts for a connection or a login."""

    definition = CheckDefinition(
        id="sshd_config_command",
        technique="SSH Daemon Command",
        mitre_id="T1546",
        description=(
            "sshd runs the command of a line at the logins the line applies to: "
            "AuthorizedKeysCommand when a login offers a public key, "
            "AuthorizedPrincipalsCommand when it offers a certificate signed by a "
            "key TrustedUserCAKeys lists, ForceCommand at each of them, and a "
            "Subsystem when the client asks for it. It starts the program of "
            "SshdSessionPath and SshdAuthPath for every connection."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every command keyword in force in sshd_config and its includes."""
        settings = read_settings(self.context, _DAEMON_CONFIG, self.definition.id)
        startup_blocks = _always_applied_blocks(settings)
        lookup_levels = self._lookup_levels(settings, startup_blocks)
        homes = tilde_homes(self.context.accounts)
        commands = _daemon_commands(settings, startup_blocks, homes)
        findings: list[Finding] = []
        for entry in _unshadowed(commands, startup_blocks):
            setting = entry.setting
            access = (
                lookup_levels[(setting.block, setting.keyword)]
                if setting.keyword in _LOOKUP_COMMANDS
                else AccessLevel.ROOT
            )
            if entry.command and access is not None:
                findings.append(
                    self._command_finding(
                        setting, entry.name, entry.command, access, entry.program
                    )
                )
        return findings

    def _lookup_levels(
        self, settings: list[Setting], startup_blocks: set[str]
    ) -> dict[tuple[str, str], AccessLevel | None]:
        """Map each block's lookup command to its user level, noting a spent budget."""
        first_lines = _first_lines(settings)
        lookup_users = _LookupUsers(
            self.context.user_ids,
            empty_login_uid=next(
                (account.uid for account in self.context.accounts if not account.name),
                None,
            ),
        )
        user_lines = {
            (block, keyword): _UserLine(
                rank, block, lookup_users.level(_first_word(setting.argument))
            )
            for (block, keyword), (rank, setting) in first_lines.items()
            if keyword in _LOOKUP_USER_KEYWORDS
        }
        if lookup_users.cut:
            ledger.record_artifact_failure(
                self.definition.id,
                _DAEMON_CONFIG,
                "names lookup users with %u whose checks take more than "
                f"{_MAX_SUPERUSER_CHARS_TRIED} characters of superuser names in "
                "all, and the lookup commands of the rest count as run by an "
                "ordinary user",
            )
        levels: dict[tuple[str, str], AccessLevel | None] = {}
        for command_keyword, user_keyword in _USER_KEYWORD_OF_LOOKUP_COMMAND.items():
            command_ranks = {
                block: rank
                for (block, keyword), (rank, _) in first_lines.items()
                if keyword == command_keyword
            }
            users = sorted(
                (
                    user
                    for (_, keyword), user in user_lines.items()
                    if keyword == user_keyword
                ),
                key=attrgetter("rank"),
            )
            refused_at_start = _refused_at_start(
                settings, command_keyword, users, startup_blocks
            )
            run_as = _run_as_levels(
                command_ranks, users, startup_blocks, refused_at_start
            )
            levels.update(
                ((block, command_keyword), level) for block, level in run_as.items()
            )
        return levels


@register_plugin
class SshClientCommand(_SshCommandCheck):
    """Detects the commands the SSH client runs when an account connects out."""

    definition = CheckDefinition(
        id="ssh_client_command",
        technique="SSH Client Command",
        mitre_id="T1546",
        description=(
            "The SSH client runs the command of ProxyCommand and KnownHostsCommand, "
            "of LocalCommand where PermitLocalCommand allows it, and of Match exec "
            "each time the account connects to a host the line applies to."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the client commands of the system file, then of each account's own."""
        parsed_by_level: dict[AccessLevel, dict[tuple[str, str], list[Setting]]] = {}
        reported_by_level: dict[AccessLevel, set[Setting]] = {}
        findings = self._client_findings(
            _CLIENT_CONFIG, AccessLevel.ROOT, parsed_by_level, reported_by_level
        )
        for account in self.context.user_homes:
            findings.extend(
                self._client_findings(
                    f"{account.home.rstrip('/')}/{_USER_CLIENT_CONFIG}",
                    access_for(account),
                    parsed_by_level,
                    reported_by_level,
                    account.home,
                )
            )
        return findings

    def _client_findings(
        self,
        config: str,
        access: AccessLevel,
        parsed_by_level: dict[AccessLevel, dict[tuple[str, str], list[Setting]]],
        reported_by_level: dict[AccessLevel, set[Setting]],
        home: str = "",
    ) -> list[Finding]:
        """Report the commands a client file and its includes set, once per level."""
        settings = read_settings(
            self.context,
            config,
            self.definition.id,
            home,
            client=True,
            shared=parsed_by_level.setdefault(access, {}),
        )
        everywhere = _always_applied_blocks(settings)
        reported = reported_by_level.setdefault(access, set())
        findings: list[Finding] = []
        already_set: set[tuple[str, str]] = set()
        set_everywhere: set[str] = set()
        for setting in settings:
            label = _CLIENT_COMMAND_LABELS.get(setting.keyword)
            if label is not None:
                if (setting.block, label) in already_set or label in set_everywhere:
                    continue
                already_set.add((setting.block, label))
                if setting.block in everywhere:
                    set_everywhere.add(label)
            elif setting.keyword != "match":
                continue
            if setting in reported:
                continue
            reported.add(setting)
            if label is None:
                findings.extend(self._match_findings(setting, access))
                continue
            command = setting.argument.lstrip(" \t\r=")
            if command and command.lower() != "none":
                findings.append(self._command_finding(setting, label, command, access))
        return findings

    def _match_findings(self, match: Setting, access: AccessLevel) -> Iterator[Finding]:
        """Yield a row for each command a Match line runs, all under one label."""
        path = f"{match.file} [{match.shown_block}]"
        evidence = (FileWriteTime(path=match.file),)
        for command in dict.fromkeys(_match_commands(match.argument)):
            yield self.make_finding(
                path=path, value=command, access=access, time_evidence=evidence
            )
