"""Detection for commands the package manager runs around its own work."""

from __future__ import annotations

import enum
import re
from collections.abc import Callable, Iterable, Iterator
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.apt_config import (
    CLEAR_DIRECTIVE,
    INCLUDE_DIRECTIVE,
    INDEX_DIRECTIVE,
    LIST_ENTRY,
    NAME_SEPARATOR,
    TOP_SCOPE,
    Scope,
    as_c_string,
    assignments,
    config_lines,
    option_key,
    spelled_name,
)
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.linux.files import MAX_LOOKUP_PARTS, Ending, Lookup, look_up
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import byte_length, join_path

_PARTS_FOLDER = "/etc/apt/apt.conf.d"
_READ_FILE_NAME = re.compile(r"[A-Za-z0-9_:-]+|[A-Za-z0-9_:-][A-Za-z0-9_:.-]*\.conf")
_MAX_CONFIG_BYTES = 1 << 20
_BYTE_ESCAPE = re.compile(r"\\x[89a-f][0-9a-f]")
_SHELL_BLANKS = " \t\n"

_HOOK_LISTS = frozenset(
    {
        ("dpkg", "pre-invoke"),
        ("dpkg", "post-invoke"),
        ("dpkg", "pre-install-pkgs"),
        ("apt", "update", "pre-invoke"),
        ("apt", "update", "post-invoke"),
        ("apt", "update", "post-invoke-success"),
        ("apt", "update", "post-invoke-stats"),
        ("apt", "install", "pre-invoke"),
        ("apt", "install", "post-invoke-success"),
        ("aptcli", "hooks", "install"),
        ("aptcli", "hooks", "search"),
        ("aptcli", "hooks", "upgrade"),
    }
)
_PROGRAM_SCOPE = "binary"
_PROGRAM_SCOPE_PARTS = 2
_MAX_HOOK_ENTRY_PARTS = _PROGRAM_SCOPE_PARTS + max(map(len, _HOOK_LISTS)) + 1
_MAX_NAME_BYTES = 255
_ESCAPED_BYTE_CHARS = len(r"\xff")
_MAX_PROGRAM_CHARS = _ESCAPED_BYTE_CHARS * _MAX_NAME_BYTES
_MAX_LIST_CHARS = max(len(NAME_SEPARATOR.join(parts)) for parts in _HOOK_LISTS)
_MAX_SCOPE_CHARS = (
    len(_PROGRAM_SCOPE + NAME_SEPARATOR)
    + _MAX_PROGRAM_CHARS
    + len(NAME_SEPARATOR)
    + _MAX_LIST_CHARS
    + len(NAME_SEPARATOR)
)

_DirValues = dict[tuple[str, ...], str | None]
_ROOT_KEY = ("rootdir",)
_DIR_KEY = ("dir",)
_ETC_KEY = ("dir", "etc")
_MAIN_KEY = ("dir", "etc", "main")
_MAIN_FILE_KEYS = frozenset({_ROOT_KEY, _DIR_KEY, _ETC_KEY, _MAIN_KEY})
_DEFAULT_DIRS: _DirValues = {
    _ROOT_KEY: "",
    _DIR_KEY: "/",
    _ETC_KEY: "etc/apt/",
    _MAIN_KEY: "apt.conf",
}
_UNJOINED_STARTS = ("/", "~/", "./", "../")
_NULL_DEVICE = "/dev/null"
_MAX_MAIN_FILE_CHOICES = 8

_MAX_INCLUDE_DEPTH = 10
_MAX_INCLUDE_TARGETS = 1024
_MAX_HOST_LOOKUP_PARTS = _MAX_INCLUDE_TARGETS * MAX_LOOKUP_PARTS
_MAX_PATH_BYTES = 4095
_MIN_FOLDER_PATH_CHARS = 3
_RUNTIME_FOLDERS = frozenset({"dev", "proc", "run", "sys"})
_BEYOND_LOOKUP_PARTS = (
    f"this path, or one it leads to, has more than {MAX_LOOKUP_PARTS} parts to "
    "look up and was left unread"
)


class _Kind(enum.Enum):
    """What the host holds at a path."""

    FOLDER = enum.auto()
    FILE = enum.auto()
    OTHER = enum.auto()
    ABSENT = enum.auto()


class _Change(NamedTuple):
    """A change to a hook list: its option parts, scope and name, and its command."""

    key: tuple[str, ...]
    scope: Scope
    name: str
    command: str


class _DirSetting(NamedTuple):
    """A setting of a name the main file is built from, its value None for a clear."""

    key: tuple[str, ...]
    value: str | None


class _Segment(NamedTuple):
    """What a file sets up to an index or a statement apt rejects, in reading order."""

    hooks: list[tuple[str, str]]
    includes_and_dirs: list[str | _DirSetting]
    rejected: bool


class _Target(NamedTuple):
    """An include target: its real path and whether apt lists it as a folder."""

    real_path: str
    listed: bool


_EMPTY_TARGET = _Target("", False)


def _in_hook_list(key: tuple[str, ...]) -> bool:
    """Report whether option parts name a hook entry, at the top or below Binary."""
    if key[0] == _PROGRAM_SCOPE:
        in_list = key[_PROGRAM_SCOPE_PARTS:-1] in _HOOK_LISTS
        return in_list and len(key[_PROGRAM_SCOPE_PARTS - 1]) <= _MAX_PROGRAM_CHARS
    return key[:-1] in _HOOK_LISTS


def _label(change: _Change) -> str:
    """Return the option a hook entry is reported under, its list for an unnamed one."""
    spelled = spelled_name(change.scope, change.name)
    if change.key[-1] == LIST_ENTRY:
        return spelled.removesuffix(NAME_SEPARATOR)
    return spelled


def _standing_hooks(changes: list[_Change]) -> list[tuple[str, str]]:
    """Return the hooks that stand once the changes of a segment are read in order."""
    hooks: list[tuple[str, str]] = []
    emptied: set[tuple[str, ...]] = set()
    hidden: dict[tuple[str, ...], bool] = {}
    labels: dict[tuple[Scope, str], str] = {}
    for change in reversed(changes):
        key = change.key
        if key not in hidden:
            hidden[key] = any(key[:size] in emptied for size in range(1, len(key) + 1))
        if hidden[key]:
            continue
        if key[-1] != LIST_ENTRY and not _may_spell_a_raw_byte("".join(key)):
            emptied.add(key)
            hidden.clear()
        if change.command:
            label = labels.get((change.scope, change.name))
            if label is None:
                label = labels[change.scope, change.name] = _label(change)
            hooks.append((label, change.command))
    hooks.reverse()
    return hooks


def _followed_key(scope: Scope, name: str) -> tuple[str, ...] | None:
    """Return the parts of a hook entry or main-file name, None for another option."""
    key = option_key(scope, name, max_parts=_MAX_HOOK_ENTRY_PARTS)
    return key if _in_hook_list(key) or key in _MAIN_FILE_KEYS else None


def _file_segments(lines: Iterable[str]) -> list[_Segment]:
    """Return the segments of a file, parted at its index directives."""
    segments: list[_Segment] = []
    changes: list[_Change] = []
    includes_and_dirs: list[str | _DirSetting] = []
    tracked: dict[tuple[Scope, str], tuple[str, ...] | None] = {}
    for scope, name, written in assignments(
        lines, max_parts=_MAX_HOOK_ENTRY_PARTS, max_scope_chars=_MAX_SCOPE_CHARS
    ):
        value = as_c_string(written)
        if scope is not None:
            if (scope, name) not in tracked:
                tracked[scope, name] = _followed_key(scope, name)
            key = tracked[scope, name]
            if key is None:
                continue
            if key in _MAIN_FILE_KEYS:
                includes_and_dirs.append(_DirSetting(key, value))
            else:
                command = value.strip(_SHELL_BLANKS)
                changes.append(_Change(key, scope, name, command))
        elif name == INCLUDE_DIRECTIVE:
            includes_and_dirs.append(value)
        elif name == CLEAR_DIRECTIVE:
            cleared = option_key(TOP_SCOPE, value, max_parts=_MAX_HOOK_ENTRY_PARTS)
            changes.append(_Change(cleared, TOP_SCOPE, "", ""))
            if any(key[: len(cleared)] == cleared for key in _MAIN_FILE_KEYS):
                includes_and_dirs.append(_DirSetting(cleared, None))
        elif name == INDEX_DIRECTIVE:
            segment = _Segment(
                _standing_hooks(changes), includes_and_dirs, rejected=False
            )
            segments.append(segment)
            changes, includes_and_dirs = [], []
        else:
            segment = _Segment(
                _standing_hooks(changes), includes_and_dirs, rejected=True
            )
            return [*segments, segment]
    segment = _Segment(_standing_hooks(changes), includes_and_dirs, rejected=False)
    return [*segments, segment]


def _set_keys(setting: _DirSetting) -> frozenset[tuple[str, ...]]:
    """Return the main-file names a setting sets, every name below it for a clear."""
    keys = _MAIN_FILE_KEYS if setting.value is None else (setting.key,)
    return frozenset(key for key in keys if key[: len(setting.key)] == setting.key)


def _applied(dirs: _DirValues, setting: _DirSetting) -> _DirValues:
    """Return Dir values with a setting, or a clear, of a main-file name applied."""
    return {**dirs, **dict.fromkeys(_set_keys(setting), setting.value)}


def _cut_at_null_device(path: str) -> str:
    """Return /dev/null for a path that starts with it, as apt cuts such a path."""
    return _NULL_DEVICE if path.startswith(_NULL_DEVICE) else path


def _main_file(dirs: _DirValues) -> str:
    """Return the path apt reads its main file from once the parts set these names."""
    values: _DirValues = {**_DEFAULT_DIRS, **dirs}
    path = values[_MAIN_KEY] or _NULL_DEVICE
    for above in (values[_ETC_KEY], values[_DIR_KEY]):
        if not above:
            continue
        path = _cut_at_null_device(path)
        if path.startswith(_UNJOINED_STARTS):
            break
        path = f"{above}{path}" if above.endswith("/") else f"{above}/{path}"
    if root := values[_ROOT_KEY]:
        path = f"{root}/{path}"
    while "/./" in path:
        path = path.replace("/./", "/")
    while "//" in path:
        path = path.replace("//", "/")
    return _cut_at_null_device(path)


def _main_file_fixed(dirs: _DirValues, cut_keys: frozenset[tuple[str, ...]]) -> bool:
    """Report whether Dir values give one main file whatever the cut names hold."""
    if not cut_keys:
        return True
    main = dirs.get(_MAIN_KEY, _DEFAULT_DIRS[_MAIN_KEY]) or ""
    named_alone = main.startswith("/") and not main.startswith(_NULL_DEVICE)
    return named_alone and cut_keys.isdisjoint((_ROOT_KEY, _MAIN_KEY))


def _may_spell_a_raw_byte(text: str) -> bool:
    """Report whether a text holds a byte escape, which a raw byte or a name gives."""
    return _BYTE_ESCAPE.search(text) is not None


def _each_once(choices: Iterable[_DirValues]) -> tuple[list[_DirValues], bool]:
    """Return Dir values each once up to the cap, and whether more were left out."""
    kept: dict[frozenset[tuple[tuple[str, ...], str | None]], _DirValues] = {}
    for choice in choices:
        kept.setdefault(frozenset(choice.items()), choice)
        if len(kept) > _MAX_MAIN_FILE_CHOICES:
            kept.popitem()
            return list(kept.values()), True
    return list(kept.values()), False


class _Records:
    """Ledger records of one scan, written once apt's verdict on the setup is known."""

    def __init__(self, check_id: str) -> None:
        self._check_id = check_id
        self._reasons: dict[str, str] = {}

    def note(self, artifact: str, reason: str) -> None:
        """Keep the first reason a file was left in part unread."""
        self._reasons.setdefault(artifact, reason)

    def write(self) -> None:
        """Write every kept reason to the ledger."""
        for artifact, reason in self._reasons.items():
            ledger.record_artifact_failure(self._check_id, artifact, reason)


class _Includes:
    """Looks up the paths apt reads on one host, each spelling and target once."""

    def __init__(self, filesystem: PosixImage, records: _Records) -> None:
        self._filesystem = filesystem
        self._records = records
        self._targets: dict[str, _Target | None] = {}
        self._lost: dict[str, str] = {}
        self._files: dict[_Target, list[tuple[str, str]]] = {_EMPTY_TARGET: []}
        self._listings: dict[str, dict[str, None]] = {}
        self._parts_left = _MAX_HOST_LOOKUP_PARTS

    def folder(self, path: str) -> list[tuple[str, str]]:
        """Return the files apt reads from a folder, each with its real path."""
        lookup = look_up(self._filesystem, path)
        reached = self._reached(lookup, _BEYOND_LOOKUP_PARTS, path)
        if reached is None or not self._filesystem.is_dir(reached):
            return []
        return self._listing(path, reached, path)

    def main(self, path: str) -> tuple[str, str] | None:
        """Return a main file and its real path, None for a relative path or no file."""
        if not path.startswith("/"):
            return None
        lookup = look_up(self._filesystem, path)
        reached = self._reached(lookup, _BEYOND_LOOKUP_PARTS, path)
        if reached is None or not self._filesystem.is_file(reached):
            return None
        return path, self._filesystem.real_path(reached)

    def target(self, file: str, path: str) -> _Target | None:
        """Return an include line's target, None where apt refuses, noting a cut."""
        if path not in self._targets and path not in self._lost:
            self._look_up(file, path)
        if path in self._lost:
            self._records.note(file, self._lost[path])
            return _EMPTY_TARGET
        return self._targets[path]

    def files(self, included: _Target) -> list[tuple[str, str]]:
        """Return the files apt reads for an include target, each with its real path."""
        return self._files[included]

    def _look_up(self, file: str, path: str) -> None:
        """Note what one spelling of an include path names, or why it went unread."""
        if not path or byte_length(path) > _MAX_PATH_BYTES:
            self._targets[path] = None
            return
        # A relative path starts in the working directory of apt, unknown to the tree.
        if not path.startswith("/"):
            self._targets[path] = _EMPTY_TARGET
            return
        lookup, reason = self._walk(path)
        if lookup.ending is Ending.CUT:
            self._lost[path] = reason
            return
        listed = len(path) >= _MIN_FOLDER_PATH_CHARS and path.endswith("/")
        target = self._named(lookup, listed)
        if target is not None and target not in self._files:
            if len(self._files) > _MAX_INCLUDE_TARGETS:
                self._lost[path] = (
                    f"more than {_MAX_INCLUDE_TARGETS} included files and "
                    "directories were found, and the rest was left unread"
                )
                return
            real = target.real_path
            files = self._listing(file, real, real) if listed else [(real, real)]
            self._files[target] = files
        self._targets[path] = target

    def _named(self, lookup: Lookup, listed: bool) -> _Target | None:
        """Return the target a lookup ends at, None where apt refuses the path."""
        kind = self._kind(lookup.reached)
        if kind is None:
            return _EMPTY_TARGET
        if lookup.ending is not Ending.REACHED:
            return None
        if kind is (_Kind.FOLDER if listed else _Kind.FILE):
            real = self._filesystem.real_path(join_path(lookup.reached))
            return _Target(real, listed)
        # apt reads a device or a pipe as a file, whose text the tree lacks.
        return _EMPTY_TARGET if kind is _Kind.OTHER and not listed else None

    def _kind(self, parts: list[str]) -> _Kind | None:
        """Return what the host holds at a path, None where the tree leaves it open."""
        path = join_path(parts)
        folder = self._filesystem.is_dir(path)
        if folder is None:
            return None
        if folder:
            return _Kind.FOLDER
        if self._filesystem.is_file(path):
            return _Kind.FILE
        names = self._names_in(join_path(parts[:-1]))
        if parts[-1] in names:
            return _Kind.OTHER
        # An image lacks the filesystems of the running host, and any mounted on a
        # folder it holds empty.
        if parts[0] in _RUNTIME_FOLDERS or not names:
            return None
        return _Kind.ABSENT

    def _names_in(self, folder: str) -> dict[str, None]:
        """Return the names in a folder of the tree, listed once."""
        names = self._listings.get(folder)
        if names is None:
            names = dict.fromkeys(self._filesystem.list_names(folder))
            self._listings[folder] = names
        return names

    def _listing(self, file: str, folder: str, named: str) -> list[tuple[str, str]]:
        """Return the files apt reads from a folder, named below a path given."""
        parent = named.rstrip("/")
        entries = (
            f"{parent}/{name}"
            for name in self._names_in(folder)
            if _READ_FILE_NAME.fullmatch(name)
        )
        return [
            (entry, self._filesystem.real_path(entry))
            for entry in entries
            if self._reads_entry(file, entry)
        ]

    def _reads_entry(self, file: str, entry: str) -> bool:
        """Report whether a folder entry is a file, a link walked on the host budget."""
        if not self._filesystem.link_target(entry):
            return bool(self._filesystem.is_file(entry))
        reached = self._reached(*self._walk(entry), file)
        return reached is not None and bool(self._filesystem.is_file(reached))

    def _reached(self, lookup: Lookup, reason: str, file: str) -> str | None:
        """Return the path a lookup reached, None short of the end, noting a cut."""
        if lookup.ending is Ending.CUT:
            self._records.note(file, reason)
        return join_path(lookup.reached) if lookup.ending is Ending.REACHED else None

    def _walk(self, path: str) -> tuple[Lookup, str]:
        """Look a path up on the budget of the host, with what a cut records."""
        limit = min(MAX_LOOKUP_PARTS, self._parts_left)
        if limit == MAX_LOOKUP_PARTS:
            reason = _BEYOND_LOOKUP_PARTS
        else:
            reason = (
                "the paths the configuration of this host leads to have more than "
                f"{_MAX_HOST_LOOKUP_PARTS} parts to look up, and the rest was left "
                "unread"
            )
        lookup = look_up(self._filesystem, path, limit)
        self._parts_left -= lookup.walked
        return lookup, reason


class _Choices(NamedTuple):
    """The Dir values apt may hold at one point, and the names the cap left open."""

    values: list[_DirValues]
    cut_keys: frozenset[tuple[str, ...]]


_NOTHING_SET = _Choices([{}], frozenset())
_NO_CHOICE = _Choices([], frozenset())


class _Outcome(NamedTuple):
    """What apt makes of a file or of an include target at one depth of includes."""

    refused_at: str
    standing_segments: int
    dir_choices: _Choices


def _refusal(site: str) -> _Outcome:
    """Return the outcome of a read at which apt refuses the configuration."""
    return _Outcome(site, 0, _NO_CHOICE)


class _Reading:
    """Reads the configuration of one host in the order apt reads it."""

    def __init__(
        self, includes: _Includes, records: _Records, read: Callable[[str], bytes]
    ) -> None:
        self._includes = includes
        self._records = records
        self._read = read
        self._segments_by_file: dict[str, list[_Segment]] = {}
        self._file_outcomes: dict[tuple[str, int], _Outcome] = {}
        self._target_outcomes: dict[tuple[_Target, int], _Outcome] = {}
        self._standing_files: dict[str, tuple[str, int]] = {}
        self._reached: set[tuple[str, int]] = set()
        self._reached_targets: set[tuple[_Target, int]] = set()

    def segments(self, path: str, real: str) -> list[_Segment]:
        """Return the segments of a file, read once per real path."""
        if real not in self._segments_by_file:
            self._segments_by_file[real] = _file_segments(
                config_lines(self._read(path))
            )
        return self._segments_by_file[real]

    def outcome_of_file(self, path: str, real: str, depth: int) -> _Outcome:
        """Return what apt makes of a file it reads at one depth of includes."""
        if (real, depth) not in self._file_outcomes:
            self._file_outcomes[real, depth] = self._read_file(path, real, depth)
        return self._file_outcomes[real, depth]

    def outcome_of_files(self, pairs: list[tuple[str, str]], depth: int) -> _Outcome:
        """Return what apt makes of files read in turn, up to the first it refuses."""
        choices = _NOTHING_SET
        for path, real in pairs:
            outcome = self.outcome_of_file(path, real, depth)
            if outcome.refused_at:
                return outcome
            choices = self._combined(path, choices, outcome.dir_choices)
        return _Outcome("", 0, choices)

    def outcome_of_target(self, included: _Target, depth: int) -> _Outcome:
        """Return what apt makes of the files of an include target at one depth."""
        if (included, depth) not in self._target_outcomes:
            pairs = self._includes.files(included)
            self._target_outcomes[included, depth] = self.outcome_of_files(pairs, depth)
        return self._target_outcomes[included, depth]

    def standing(self, roots: list[tuple[str, str]]) -> dict[str, tuple[str, int]]:
        """Return each file read from the roots on, its path and standing segments."""
        for path, real in roots:
            self._reach(path, real, 0)
        return self._standing_files

    def _read_file(self, path: str, real: str, depth: int) -> _Outcome:
        """Read a file at one depth, where apt may stop at an index at depth 0."""
        choices = _NOTHING_SET
        stops = _NO_CHOICE
        segments = self.segments(path, real)
        for index, segment in enumerate(segments):
            stoppable = depth == 0 and index > 0
            if stoppable:
                stops = self._merged(path, stops, choices)
                if segment.rejected:
                    return _Outcome("", index, stops)
            refused_at, choices = self._read_segment(path, segment, depth, choices)
            if refused_at and stoppable:
                return _Outcome("", index, stops)
            if refused_at:
                return _refusal(refused_at)
        return _Outcome("", len(segments), self._merged(path, choices, stops))

    def _read_segment(
        self, path: str, segment: _Segment, depth: int, choices: _Choices
    ) -> tuple[str, _Choices]:
        """Read a segment's includes and Dir settings, with where apt refuses."""
        for step in segment.includes_and_dirs:
            if isinstance(step, _DirSetting):
                applied = [_applied(choice, step) for choice in choices.values]
                choices = _Choices(applied, choices.cut_keys - _set_keys(step))
                continue
            if depth > _MAX_INCLUDE_DEPTH:
                return path, choices
            included = self._includes.target(path, step)
            if included is None:
                outcome = _refusal(path)
            else:
                outcome = self.outcome_of_target(included, depth + 1)
            doubtful = _may_spell_a_raw_byte(step)
            if outcome.refused_at and not doubtful:
                return outcome.refused_at, choices
            if not outcome.refused_at:
                combined = self._combined(path, choices, outcome.dir_choices)
                if doubtful:
                    combined = self._merged(path, combined, choices)
                choices = combined
        return (path if segment.rejected else ""), choices

    def _combined(self, path: str, before: _Choices, after: _Choices) -> _Choices:
        """Return each mix of Dir values set before and after, up to the cap."""
        mixed = ({**early, **late} for early in before.values for late in after.values)
        set_after = frozenset.intersection(*map(frozenset, after.values or [{}]))
        return self._kept(path, mixed, (before.cut_keys - set_after) | after.cut_keys)

    def _merged(self, path: str, *groups: _Choices) -> _Choices:
        """Return the Dir values of the groups each once up to the cap."""
        values = (value for group in groups for value in group.values)
        cut_keys = frozenset().union(*(group.cut_keys for group in groups))
        return self._kept(path, values, cut_keys)

    def _kept(
        self,
        path: str,
        values: Iterable[_DirValues],
        cut_keys: frozenset[tuple[str, ...]],
    ) -> _Choices:
        """Return Dir values each once up to the cap, noting a cut at a file."""
        kept, cut_here = _each_once(values)
        if cut_here:
            self._records.note(
                path,
                "the settings up to this file leave more than "
                f"{_MAX_MAIN_FILE_CHOICES} main files possible, and the rest was left "
                "unread",
            )
        return _Choices(kept, _MAIN_FILE_KEYS if cut_here else cut_keys)

    def _reach(self, path: str, real: str, depth: int) -> None:
        """Note a file read at one depth, and the files its standing segments name."""
        if (real, depth) in self._reached:
            return
        self._reached.add((real, depth))
        standing = self.outcome_of_file(path, real, depth).standing_segments
        shown, before = self._standing_files.get(real, (path, 0))
        self._standing_files[real] = (shown, max(before, standing))
        for segment in self.segments(path, real)[:standing]:
            for step in segment.includes_and_dirs:
                if isinstance(step, _DirSetting):
                    continue
                included = self._includes.target(path, step)
                if included is None or (included, depth + 1) in self._reached_targets:
                    continue
                self._reached_targets.add((included, depth + 1))
                # Only a line with a byte escape leads to a target apt refuses.
                if not self.outcome_of_target(included, depth + 1).refused_at:
                    for file, file_real in self._includes.files(included):
                        self._reach(file, file_real, depth + 1)


@register_plugin
class AptHook(LinuxPlugin):
    """Detects the shell commands apt runs around its own work."""

    definition = CheckDefinition(
        id="apt_hook",
        technique="APT Hook",
        mitre_id="T1546.016",
        description=(
            "apt hands each entry of its hook lists to the shell, with the rights of "
            "the account that runs apt, when it updates, installs, removes, upgrades "
            "or searches packages."
        ),
        targets=(FileTarget(paths=(_main_file({}), _PARTS_FOLDER)),),
    )

    def run(self) -> list[Finding]:
        """Report every hook command apt runs, with the option that holds it."""
        records = _Records(self.definition.id)
        findings = self._hooks(records)
        records.write()
        return findings

    def _hooks(self, records: _Records) -> list[Finding]:
        """Return a row per hook apt runs, recording the file where apt refuses."""
        includes = _Includes(self.filesystem, records)
        reading = _Reading(includes, records, self._content)
        roots = includes.folder(_PARTS_FOLDER)
        parts = reading.outcome_of_files(roots, 0)
        if parts.refused_at:
            return self._refused(parts.refused_at)
        mains = dict.fromkeys(_main_file(dirs) for dirs in parts.dir_choices.values)
        cut_keys = parts.dir_choices.cut_keys
        one_main_file = len(mains) == 1 and all(
            _main_file_fixed(dirs, cut_keys) for dirs in parts.dir_choices.values
        )
        for main_path in mains:
            main_file = includes.main(main_path)
            if main_file is None:
                continue
            refused_at = reading.outcome_of_file(*main_file, 0).refused_at
            if not refused_at:
                roots.append(main_file)
            elif one_main_file and not _may_spell_a_raw_byte(main_path):
                return self._refused(refused_at)
        return [
            finding
            for real, (path, standing) in reading.standing(roots).items()
            for finding in self._findings(path, reading.segments(path, real)[:standing])
        ]

    def _findings(self, path: str, segments: list[_Segment]) -> Iterator[Finding]:
        """Yield a row per command and option of a file, one path text per option."""
        hooks = dict.fromkeys(hook for segment in segments for hook in segment.hooks)
        options = dict.fromkeys(option for option, _ in hooks)
        reported = {option: f"{path} [{option}]" for option in options}
        evidence = (FileWriteTime(path=path),)
        for option, command in hooks:
            yield self.make_finding(
                path=reported[option],
                value=command,
                access=AccessLevel.ROOT,
                time_evidence=evidence,
            )

    def _content(self, path: str) -> bytes:
        """Return a configuration as the bytes apt counts, recording a failed read."""
        return self._read_bytes(path, _MAX_CONFIG_BYTES)

    def _refused(self, file: str) -> list[Finding]:
        """Record the file at which apt refuses the configuration, so no hook runs."""
        ledger.record_artifact_failure(
            self.definition.id,
            file,
            "apt refuses the configuration at this file and runs none of its hooks",
        )
        return []
