"""Detection for systemd timers of the system manager and of user managers."""

from __future__ import annotations

import bisect
import functools
import heapq
import math
import re
import string
from collections import Counter
from collections.abc import Iterable, Iterator
from typing import NamedTuple, TypeVar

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
    is_compat_name,
    passwd_accounts,
)
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.linux.systemd import (
    ARGV0_PREFIX,
    COMMAND_SEPARATOR,
    ESCAPE_MARK,
    EXEC_PIECE,
    EXEC_QUOTES,
    EXEC_WORD_SEPARATORS,
    IGNORE_FAILURE_PREFIX,
    INSTANCE_MARK,
    MAX_UNIT_NAME_CHARS,
    SHELL_PREFIX,
    SYSTEM_UNIT_DIRECTORIES,
    TYPE_MARK,
    UNIT_NAME_CHARACTERS,
    UNIT_TYPES,
    Directive,
    command_of,
    environment_assignments,
    escape_bytes,
    is_unit_name,
    runs_privileged,
    split_prefixes,
    template_of,
)
from pyrsistencesniper.linux.units import (
    GLOBAL_USER_UNIT_DIRECTORIES,
    AccountLinks,
    UnitHome,
    UnitLoader,
    enabled_state,
    lies_below,
    lingering_note,
    links_below,
    manager_links,
    shaped_below,
    unit_homes,
    user_unit_directories,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.passwd import Account

_TIMER_SUFFIX = ".timer"
_MOMENT_KEYS = frozenset(
    {
        "OnActiveSec",
        "OnBootSec",
        "OnStartupSec",
        "OnUnitActiveSec",
        "OnUnitInactiveSec",
        "OnCalendar",
    }
)
_CLOCK_EVENT_KEYS = frozenset({"OnClockChange", "OnTimezoneChange"})
_TRUE_WORDS = frozenset({"1", "yes", "y", "true", "t", "on"})
_FALSE_WORDS = frozenset({"0", "no", "n", "false", "f", "off"})
_MOMENT_SEPARATOR = ", "
_MAX_SCHEDULE_CHARS = 255

_MAX_UNIT_TYPE_CHARS = max(map(len, UNIT_TYPES))
_UNIT_TYPE_PIECES = frozenset(
    kind[start:end]
    for kind in UNIT_TYPES
    for start in range(len(kind) + 1)
    for end in range(start, len(kind) + 1)
)
_OPEN_NAME_CHARACTERS = UNIT_NAME_CHARACTERS | {"%"}
_TYPE_CHARACTERS = frozenset(string.ascii_lowercase)
_UNFIT_FILLING = "/"

_SPECIFIER = re.compile("%(.?)", re.DOTALL)
_NAME = "n"
_STEM = "N"
_PREFIX = "p"
_INSTANCE = "i"
_LAST_COMPONENT = "j"
_USER = "u"
_USER_ID = "U"
_GROUP = "g"
_GROUP_ID = "G"
_CREDENTIAL_SPECIFIERS = frozenset({_USER, _USER_ID, _GROUP, _GROUP_ID})
_UNESCAPED_NAME_PARTS = {"P": _PREFIX, "I": _INSTANCE, "J": _LAST_COMPONENT}
_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
# Architecture, boot ID, kernel release, host names and machine ID.
_HOST_SPECIFIERS = "abvHlqm"
_OS_RELEASE_FIELDS = {
    "A": "IMAGE_VERSION",
    "B": "BUILD_ID",
    "M": "IMAGE_ID",
    "o": "ID",
    "w": "VERSION_ID",
    "W": "VARIANT_ID",
}
_OS_RELEASE_FILES = ("/etc/os-release", "/usr/lib/os-release")
_MAX_OS_RELEASE_BYTES = 1 << 20

_SUPERUSER = "root"
_SUPERUSER_ID = 0
_SUPERUSER_ID_TEXT = str(_SUPERUSER_ID)
_ROOT_CREDENTIALS = {
    _USER: _SUPERUSER,
    _USER_ID: _SUPERUSER_ID_TEXT,
    _GROUP: _SUPERUSER,
    _GROUP_ID: _SUPERUSER_ID_TEXT,
}
_MAX_USER_ID = (1 << 32) - 2
_MAX_USER_ID_DIGITS = len(str(_MAX_USER_ID))
_SHORT_MINUS_ONE = (1 << 16) - 1
_MAX_LINE_CHARS = 1 << 20
_DIGITS = frozenset(string.digits)
_DOT_NAMES = frozenset({".", ".."})
_USER_REFUSED_CHARACTERS = frozenset((*map(chr, range(0x20)), "\x7f", ":", "/"))
_GROUP_FILE = "/etc/group"
_NAME_FIELD = 0
_GROUP_ID_FIELD = 2
_PASSWD_GROUP_ID_FIELD = 3

_KEEP_RAW_BYTES = "surrogateescape"
# systemd's UTF-8 check refuses noncharacters too, and the decoding turns an
# invalid byte into a surrogate.
_INVALID_UTF8 = re.compile(
    "["
    + "".join(
        f"{chr(low)}-{chr(high)}" for low, high in ((0xD800, 0xDFFF), (0xFDD0, 0xFDEF))
    )
    + "".join(
        chr(plane + 0xFFFE) + chr(plane + 0xFFFF)
        for plane in range(0, 0x110000, 0x10000)
    )
    + "]"
)

_EXEC_SPECIFIER_LETTERS = frozenset("aAbBcCdDEfgGhHiIjJlLmMnNopPqrRsStTuUvVwWyY%")
_EXEC_UNSAFE_CHARACTERS = frozenset(
    (*map(chr, range(0x20)), "\x7f", ESCAPE_MARK, *EXEC_QUOTES)
)
_MAX_FILE_NAME_BYTES = 255
_MAX_PATH_BYTES = 4096

_Piece = TypeVar("_Piece")


def _kept_open(letters: Iterable[str]) -> dict[str, str]:
    """Map each specifier letter to the specifier as written, as an open one stays."""
    return {letter: f"%{letter}" for letter in letters}


_OPEN_HOST_SPECIFIERS = _kept_open(_HOST_SPECIFIERS)
_OPEN_OS_RELEASE = _kept_open(_OS_RELEASE_FIELDS)
_OPEN_CREDENTIALS = _kept_open(sorted(_CREDENTIAL_SPECIFIERS))


class _Holed(NamedTuple):
    """Fixed texts with holes between them that a timer's name or its manager fills."""

    pieces: tuple[str, ...]
    holes: tuple[str, ...]
    size: int


class _Marks(NamedTuple):
    """Whether a text is empty, fits a name, and where its @ and last dot stand."""

    empty: bool
    opens_with_at: bool
    first_at_ends_it: bool
    holds_at: bool
    last_dot_opens_it: bool
    holds_dot: bool
    at_before_last_dot: bool
    name_characters_only: bool


_Shape = tuple[tuple[str, ...], tuple[_Marks, ...]]
_HoleCounts = tuple[tuple[str, int], ...]
_Region = tuple[tuple[bool, str], ...]
_Fit = tuple[int, str | None, str | None]
_Run = tuple[str, AccessLevel]


class _Group(NamedTuple):
    """Values of one shape in file order, with their fixed sizes for lookups."""

    positions: list[int]
    sizes: list[int]
    smaller: list[int]

    def first_within(self, budget: int, after: int) -> int | None:
        """Return the first place past another whose fixed size fits in a budget."""
        index = bisect.bisect_right(self.positions, after)
        while index < len(self.sizes) and self.sizes[index] > budget:
            index = self.smaller[index]
        return self.positions[index] if index < len(self.sizes) else None


class _Cut(NamedTuple):
    """A file's Unit values cut at their holes, grouped by shape in file order."""

    values: dict[int, _Holed]
    shapes: list[_Shape]
    groups: list[_Group]
    letters: frozenset[str]
    typed: frozenset[str]
    regions: dict[tuple[int, int], dict[_Region, _Group]]


class _Candidates(NamedTuple):
    """Values of one shape and type region, with how often each hole sizes them."""

    counts: _HoleCounts
    region: _Region | None
    group: _Group

    def budget(self, texts: dict[str, str]) -> int | None:
        """Return the fixed size a reading leaves the values, None if it takes none."""
        budget = MAX_UNIT_NAME_CHARS - sum(
            count * len(texts[hole]) for hole, count in self.counts
        )
        if budget < 0:
            return None
        if self.region is None or _filled_type(self.region, texts) in UNIT_TYPES:
            return budget
        return None


class _Reading(NamedTuple):
    """The texts a timer's name and its manager put in the holes of Unit values."""

    template: bool
    texts: dict[str, str]

    @property
    def instance_hole(self) -> str:
        """Return the hole whose text a template named by a Unit value takes."""
        return _INSTANCE if self.template else _PREFIX

    @property
    def template_instance(self) -> str:
        """Return the instance this name gives a template that a Unit value names."""
        return self.texts[self.instance_hole]


class _NameParts(NamedTuple):
    """A unit name cut where systemd's name specifiers take their texts."""

    stem: str
    prefix: str
    template: bool
    instance: str
    last_component: str


class _TimerFile(NamedTuple):
    """What the [Timer] settings of one file add to those read before it."""

    resets_moments: bool
    moments: str
    switches: dict[str, str]
    switched_off: frozenset[str]
    unit_values: _UnitValues
    credentialed: bool


class _ExecWord(NamedTuple):
    """An Exec word as written, as systemd reads it, None if left open, and its end."""

    written: str
    text: str | None
    end: int


class _ServiceCommand(NamedTuple):
    """A command a service runs, and whether it runs without User= and Group=."""

    text: str
    privileged: bool


class _Service(NamedTuple):
    """A started unit's commands, its User value, and whether a drop-in sets it."""

    commands: list[_ServiceCommand]
    user: str
    in_drop_in: bool


class _ServiceFile(NamedTuple):
    """What the [Service] settings of one file add to those read before it."""

    resets_commands: bool
    commands: tuple[_ServiceCommand, ...]
    user: str | None
    refused: bool


class _Plan(NamedTuple):
    """A timer that elapses: unit file, row label, parsed files and started units."""

    source: str
    label: str
    files: list[_TimerFile]
    started: tuple[tuple[str, str], ...]

    @property
    def credentialed(self) -> bool:
        """Report whether the manager's user or group fills in a Unit value of it."""
        return any(file.credentialed for file in self.files)


class _HostSpecifiers(NamedTuple):
    """What the specifiers the host decides fill in to unit names and to User values."""

    in_unit_names: dict[str, str]
    in_user_values: dict[str, str]


class _Shared(NamedTuple):
    """What the timers every user manager shares lead each account to look at."""

    timers: dict[str, str]
    plans: dict[str, _Plan]
    timers_of_unit: dict[str, list[str]]
    credentialed: tuple[str, ...]
    links: dict[str, str] | None
    aliases: dict[str, list[str]]


def _hole(letter: str) -> _Holed:
    """Return a specifier that leaves a hole of its own letter."""
    return _Holed(("", ""), (letter,), 0)


def _fixed(text: str) -> _Holed:
    """Return a specifier that fills in one text."""
    return _Holed((text,), (), len(text))


_PLAIN_NAME_SPECIFIERS = {
    _NAME: _Holed(("", _TIMER_SUFFIX), (_PREFIX,), len(_TIMER_SUFFIX)),
    _STEM: _hole(_PREFIX),
    _PREFIX: _hole(_PREFIX),
    _INSTANCE: _fixed(""),
    _LAST_COMPONENT: _hole(_LAST_COMPONENT),
}
_TEMPLATE_NAME_SPECIFIERS = {
    _NAME: _Holed(
        ("", INSTANCE_MARK, _TIMER_SUFFIX),
        (_PREFIX, _INSTANCE),
        len(INSTANCE_MARK + _TIMER_SUFFIX),
    ),
    _STEM: _Holed(("", INSTANCE_MARK, ""), (_PREFIX, _INSTANCE), len(INSTANCE_MARK)),
    _PREFIX: _hole(_PREFIX),
    _INSTANCE: _hole(_INSTANCE),
    _LAST_COMPONENT: _hole(_LAST_COMPONENT),
}
_CREDENTIAL_HOLES = {letter: _hole(letter) for letter in sorted(_CREDENTIAL_SPECIFIERS)}


class _Opening(NamedTuple):
    """The first value of a group a reading takes, with the size budget it leaves."""

    place: int
    budget: int
    group: _Group


class _Lookup:
    """A file's values sorted out shape by shape for the readings of one kind."""

    def __init__(
        self, cut: _Cut, hole_marks: dict[str, _Marks], instance_hole: str
    ) -> None:
        """Keep the cut values and the marks the readings of the kind hold."""
        self._cut = cut
        self._hole_marks = hole_marks
        self._instance_hole = instance_hole
        self._candidates: list[list[_Candidates]] = []
        self._openings: dict[tuple[_Fit, ...], _Openings] = {}

    def candidates(self, shape: int) -> list[_Candidates]:
        """Return the values of a shape that name a unit for this kind, made once."""
        while len(self._candidates) <= shape:
            self._candidates.append(
                _group_values(
                    self._cut,
                    len(self._candidates),
                    self._hole_marks,
                    self._instance_hole,
                )
            )
        return self._candidates[shape]

    def openings(self, texts: dict[str, str]) -> _Openings:
        """Return the openings shared by readings whose texts fit the values alike."""
        fit = tuple(
            _fit(texts[letter], typed=letter in self._cut.typed)
            for letter in sorted(self._hole_marks)
        )
        if fit not in self._openings:
            self._openings[fit] = _Openings(self, self._cut, texts)
        return self._openings[fit]


class _Openings:
    """The groups that readings of one fit take, in the order of their first values."""

    def __init__(self, lookup: _Lookup, cut: _Cut, texts: dict[str, str]) -> None:
        """Keep the texts of one reading of the fit, with no shape looked at yet."""
        self._lookup = lookup
        self._cut = cut
        self._texts = texts
        self._scanned = 0
        self._pending: list[tuple[int, int, int]] = []
        self._groups: list[_Group] = []
        self._settled: list[_Opening] = []

    def opening(self, rank: int, below: float) -> _Opening | None:
        """Return the opening of a rank, None where none of it lies below a place."""
        while rank >= len(self._settled):
            if self._frontier() >= below:
                return None
            self._scan()
        return self._settled[rank]

    def _frontier(self) -> float:
        """Return the first place of the next shape to look at, past the end if none."""
        if self._scanned < len(self._cut.shapes):
            return self._cut.groups[self._scanned].positions[0]
        return math.inf

    def _scan(self) -> None:
        """Note what the next shape gives the fit, then settle what comes before it."""
        for candidate in self._lookup.candidates(self._scanned):
            budget = candidate.budget(self._texts)
            if budget is None:
                continue
            place = candidate.group.first_within(budget, -1)
            if place is not None:
                heapq.heappush(self._pending, (place, budget, len(self._groups)))
                self._groups.append(candidate.group)
        self._scanned += 1
        frontier = self._frontier()
        while self._pending and self._pending[0][0] < frontier:
            place, budget, group = heapq.heappop(self._pending)
            self._settled.append(_Opening(place, budget, self._groups[group]))


class _UnitValues:
    """The distinct Unit values of one file, looked up for each reading of a name."""

    def __init__(
        self, written: tuple[str, ...], specifiers: dict[bool, dict[str, _Holed]]
    ) -> None:
        """Keep a file's Unit values and what each of their specifiers fills in."""
        self.written = written
        self._specifiers = specifiers
        self._cuts: dict[bool, _Cut] = {}
        self._lookups: dict[tuple[bool, tuple[_Marks, ...]], _Lookup] = {}

    def names(self, reading: _Reading) -> Iterator[str]:
        """Yield the unit each value names for a reading, in file order."""
        texts = reading.texts
        cut = self._cut_values(reading.template)
        openings = self._lookup(reading).openings(texts)
        opened: list[_Group] = []
        waiting: list[tuple[int, int, int]] = []
        while True:
            below = waiting[0][0] if waiting else math.inf
            opening = openings.opening(len(opened), below)
            if opening is not None and opening.place < below:
                heapq.heappush(waiting, (opening.place, opening.budget, len(opened)))
                opened.append(opening.group)
                continue
            if not waiting:
                return
            place, budget, index = heapq.heappop(waiting)
            yield _instantiated(
                _filled(cut.values[place], texts), reading.template_instance
            )
            following = opened[index].first_within(budget, place)
            if following is not None:
                heapq.heappush(waiting, (following, budget, index))

    def _lookup(self, reading: _Reading) -> _Lookup:
        """Return the lookup shared by readings whose used holes mark alike."""
        cut = self._cut_values(reading.template)
        letters = sorted(cut.letters | {reading.instance_hole})
        hole_marks = tuple(_marks(reading.texts[letter]) for letter in letters)
        kind = (reading.template, hole_marks)
        if kind not in self._lookups:
            self._lookups[kind] = _Lookup(
                cut, dict(zip(letters, hole_marks, strict=True)), reading.instance_hole
            )
        return self._lookups[kind]

    def _cut_values(self, template: bool) -> _Cut:
        """Return each value cut at its holes by place, a repeat of one left out."""
        if template not in self._cuts:
            marks = functools.cache(_marks)
            values: dict[int, _Holed] = {}
            seen: set[_Holed] = set()
            places: dict[_Shape, list[int]] = {}
            for position, text in enumerate(self.written):
                value = _cut(text, self._specifiers[template])
                if value is None or value in seen:
                    continue
                seen.add(value)
                values[position] = value
                shape = (value.holes, tuple(map(marks, value.pieces)))
                places.setdefault(shape, []).append(position)
            groups = [_group(values, positions) for positions in places.values()]
            letters = frozenset(letter for holes, _ in places for letter in holes)
            typed = frozenset(
                letter for value in values.values() for letter in _typed_holes(value)
            )
            self._cuts[template] = _Cut(
                values, list(places), groups, letters, typed, {}
            )
        return self._cuts[template]


def _marks(text: str) -> _Marks:
    """Return whether a text is empty, fits a name, and where its @ and dots stand."""
    at = text.find(INSTANCE_MARK)
    dot = text.rfind(TYPE_MARK)
    return _Marks(
        empty=not text,
        opens_with_at=at == 0,
        first_at_ends_it=at >= 0 and at == len(text) - 1,
        holds_at=at >= 0,
        last_dot_opens_it=dot == 0,
        holds_dot=dot >= 0,
        at_before_last_dot=at >= 0 and at + 1 == dot,
        name_characters_only=_OPEN_NAME_CHARACTERS.issuperset(text),
    )


def _parts(
    pieces: tuple[_Piece, ...], holes: tuple[str, ...]
) -> Iterator[tuple[str | None, _Piece]]:
    """Yield each piece in order with the hole ahead of it, None ahead of the first."""
    yield None, pieces[0]
    yield from zip(holes, pieces[1:], strict=True)


def _cut(text: str, specifiers: dict[str, _Holed]) -> _Holed | None:
    """Return a Unit value cut at its holes, None for one every reading refuses."""
    pieces = [""]
    holes: list[str] = []
    size = position = 0
    for match in _SPECIFIER.finditer(text):
        literal = text[position : match.start()]
        position = match.end()
        specifier = specifiers.get(match[1])
        if specifier is None or not UNIT_NAME_CHARACTERS.issuperset(literal):
            return None
        size += len(literal) + specifier.size
        if size > MAX_UNIT_NAME_CHARS:
            return None
        pieces[-1] += literal + specifier.pieces[0]
        pieces += specifier.pieces[1:]
        holes += specifier.holes
    literal = text[position:]
    size += len(literal)
    if size > MAX_UNIT_NAME_CHARS or not UNIT_NAME_CHARACTERS.issuperset(literal):
        return None
    pieces[-1] += literal
    _, dot, kind = pieces[-1].rpartition(TYPE_MARK)
    if dot and kind not in UNIT_TYPES:
        return None
    return _Holed(tuple(pieces), tuple(holes), size)


def _group(values: dict[int, _Holed], positions: list[int]) -> _Group:
    """Return values at places in file order as a group sized for lookups."""
    sizes = [values[position].size for position in positions]
    return _Group(positions, sizes, _next_smaller(sizes))


def _group_values(
    cut: _Cut, shape: int, hole_marks: dict[str, _Marks], instance_hole: str
) -> list[_Candidates]:
    """Group the values of a shape that name a unit for these marks, by type."""
    layout = _shape_layout(cut.shapes[shape], hole_marks, instance_hole)
    if layout is None:
        return []
    counts, region_start = layout
    if region_start is None:
        return [_Candidates(counts, None, cut.groups[shape])]
    return [
        _Candidates(counts, region, group)
        for region, group in _regions(cut, shape, region_start).items()
    ]


def _regions(cut: _Cut, shape: int, start: int) -> dict[_Region, _Group]:
    """Return the values of a shape by the type region from one part on, made once."""
    key = (shape, start)
    if key not in cut.regions:
        places: dict[_Region, list[int]] = {}
        for position in cut.groups[shape].positions:
            region = _type_region(cut.values[position], start)
            if region is not None:
                places.setdefault(region, []).append(position)
        cut.regions[key] = {
            region: _group(cut.values, positions)
            for region, positions in places.items()
        }
    return cut.regions[key]


def _shape_layout(
    shape: _Shape, hole_marks: dict[str, _Marks], instance_hole: str
) -> tuple[_HoleCounts, int | None] | None:
    """Return how often a shape takes each text, and where holes make its type."""
    letters, piece_marks = shape
    if not all(hole_marks[letter].name_characters_only for letter in set(letters)):
        return None
    elements: list[_Marks] = []
    for hole, marks in _parts(piece_marks, letters):
        if hole is not None:
            elements.append(hole_marks[hole])
        elements.append(marks)
    layout = _name_layout(elements)
    if layout is None:
        return None
    template, dotted = layout
    counts = Counter(letters)
    if template and not hole_marks[instance_hole].empty:
        counts[instance_hole] += 1
    region_start = dotted if dotted < len(elements) - 1 else None
    return tuple(sorted(counts.items())), region_start


def _name_layout(elements: list[_Marks]) -> tuple[bool, int] | None:
    """Return whether texts in a row make a template, and which holds the last dot."""
    first = next((index for index, marks in enumerate(elements) if not marks.empty), -1)
    if first < 0 or elements[first].opens_with_at:
        return None
    dotted = next(
        (
            index
            for index in range(len(elements) - 1, first - 1, -1)
            if elements[index].holds_dot
        ),
        -1,
    )
    if dotted < 0 or (dotted == first and elements[first].last_dot_opens_it):
        return None
    at = next((index for index, marks in enumerate(elements) if marks.holds_at), -1)
    if at < 0 or at > dotted:
        return False, dotted
    if at == dotted:
        return elements[at].at_before_last_dot, dotted
    return (
        elements[at].first_at_ends_it
        and elements[dotted].last_dot_opens_it
        and all(marks.empty for marks in elements[at + 1 : dotted])
    ), dotted


def _type_region(value: _Holed, start: int) -> _Region | None:
    """Return the fixed texts and holes from the one holding the last dot on."""
    elements: list[tuple[bool, str]] = []
    for hole, piece in _parts(value.pieces, value.holes):
        if hole is not None:
            elements.append((True, hole))
        elements.append((False, piece))
    (opens_in_hole, opening), *rest = elements[start:]
    if not opens_in_hole:
        opening = opening.rpartition(TYPE_MARK)[2]
    region = ((opens_in_hole, opening), *rest)
    fixed = "".join(text for is_hole, text in region if not is_hole)
    if len(fixed) > _MAX_UNIT_TYPE_CHARS or not _TYPE_CHARACTERS.issuperset(fixed):
        return None
    return region


def _filled_type(region: _Region, texts: dict[str, str]) -> str:
    """Return the type a reading's texts make of a type region."""
    (opens_in_hole, opening), *rest = region
    parts = [texts[opening].rpartition(TYPE_MARK)[2] if opens_in_hole else opening]
    parts += (texts[text] if is_hole else text for is_hole, text in rest)
    return "".join(parts)


def _typed_holes(value: _Holed) -> tuple[str, ...]:
    """Return the holes of a value past its last fixed dot, where its type may lie."""
    dotted = max(
        (index for index, piece in enumerate(value.pieces) if TYPE_MARK in piece),
        default=0,
    )
    return value.holes[dotted:]


def _fit(text: str, *, typed: bool) -> _Fit:
    """Return what of a hole's text decides which values a reading takes."""
    if not typed:
        return len(text), None, None
    tail = text.rpartition(TYPE_MARK)[2]
    return (
        len(text),
        text if text in _UNIT_TYPE_PIECES else None,
        tail if tail in _UNIT_TYPE_PIECES else None,
    )


def _next_smaller(sizes: list[int]) -> list[int]:
    """Return, for each place, the next place of a smaller size, or the end."""
    following = [len(sizes)] * len(sizes)
    waiting: list[int] = []
    for index, size in enumerate(sizes):
        while waiting and sizes[waiting[-1]] > size:
            following[waiting.pop()] = index
        waiting.append(index)
    return following


def _filled(value: _Holed, texts: dict[str, str]) -> str:
    """Return a value with each of its holes filled in by a reading's text."""
    parts: list[str] = []
    for hole, piece in _parts(value.pieces, value.holes):
        if hole is not None:
            parts.append(texts[hole])
        parts.append(piece)
    return "".join(parts)


def _instantiated(name: str, instance: str) -> str:
    """Return a template name with an instance put in, any other name as it is."""
    head, _, tail = name.partition(INSTANCE_MARK)
    if instance and tail.rfind(TYPE_MARK) == 0:
        return f"{head}{INSTANCE_MARK}{instance}{tail}"
    return name


def _name_parts(name: str) -> _NameParts:
    """Return the stem, prefix, instance and last prefix component of a unit name."""
    stem = name.rpartition(TYPE_MARK)[0]
    prefix, mark, instance = stem.partition(INSTANCE_MARK)
    last_component = prefix.rpartition("-")[2]
    return _NameParts(stem, prefix, bool(mark), instance, last_component)


def _reading(name: str, credentials: dict[str, str]) -> _Reading:
    """Return what a timer's name and its manager put in the holes of Unit values."""
    parts = _name_parts(name)
    texts = {
        _PREFIX: parts.prefix,
        _LAST_COMPONENT: parts.last_component,
        **credentials,
    }
    if parts.template:
        texts[_INSTANCE] = parts.instance
    return _Reading(parts.template, texts)


def _schedule(files: list[_TimerFile], *, collected: bool) -> str:
    """Return the moments and clock events a timer elapses on, cut to fit a row."""
    moments = [] if collected else ["unit file not collected"]
    switches: dict[str, str] = {}
    for file in files:
        if file.resets_moments:
            moments.clear()
        if file.moments:
            moments.append(file.moments)
        for key in file.switched_off:
            switches.pop(key, None)
        switches.update(file.switches)
    schedule = _MOMENT_SEPARATOR.join([*moments, *switches.values()])
    if len(schedule) > _MAX_SCHEDULE_CHARS:
        return schedule[:_MAX_SCHEDULE_CHARS] + "..."
    return schedule


def _linked_aliases(
    search: UnitLoader, link_names: Iterable[str]
) -> dict[str, list[str]]:
    """Map each timer to the alias names that dependency links pull it in under."""
    aliases: dict[str, list[str]] = {}
    for name in sorted(set(link_names)):
        if name.endswith(_TIMER_SUFFIX) and (timer := search.unit_named(name)) != name:
            aliases.setdefault(timer, []).append(name)
    return aliases


def _alias_note(name: str, load: str) -> str:
    """Return the note for a row a timer starts under an alias, empty under its name."""
    if load == name:
        return ""
    return f" The timer starts this when loaded under its alias {load}."


def _keeps_units(home: UnitHome) -> bool:
    """Report whether the unit folders below a home list anything a unit loads."""
    return any(name.rpartition(TYPE_MARK)[2] in UNIT_TYPES for name in home.units)


def _runs_below(home: UnitHome, search: UnitLoader, unit: str) -> bool:
    """Report whether a file below a home is read for a started unit."""
    named = search.unit_named(unit)
    loaded = search.loaded_from(named)
    if not loaded:
        return False
    return lies_below(home, search, search.sources(loaded, named))


def _names_started(search: UnitLoader, unit: str) -> dict[str, None]:
    """Return a started unit's name, the unit it stands for and their templates."""
    named = search.unit_named(unit)
    return dict.fromkeys((unit, template_of(unit), named, template_of(named)))


def _timer_sources(search: UnitLoader, name: str) -> list[str] | None:
    """Return the files a manager loads a timer from, None if none or refused."""
    source = search.loaded_from(name) if is_unit_name(name) else None
    if not source or search.header_refused(source):
        return None
    return search.sources(source, name)


def _unescaped(text: str) -> str | None:
    """Return a part of a unit name with its escapes undone, None for a bad one."""
    decoded = bytearray()
    position = 0
    while position < len(text):
        if text[position] == ESCAPE_MARK:
            escape = _HEX_ESCAPE.match(text, position)
            if escape is None:
                return None
            decoded.append(int(escape[1], 16))
            position = escape.end()
            continue
        character = text[position]
        decoded += b"/" if character == "-" else character.encode()
        position += 1
    try:
        return decoded.partition(b"\0")[0].decode()
    except UnicodeDecodeError:
        return None


def _name_specifiers(name: str) -> dict[str, str]:
    """Return what the specifiers a unit's name decides fill in to a User value."""
    parts = _name_parts(name)
    specifiers = {
        _NAME: name,
        _STEM: parts.stem,
        _PREFIX: parts.prefix,
        _INSTANCE: parts.instance,
        _LAST_COMPONENT: parts.last_component,
    }
    for unescaped_letter, letter in _UNESCAPED_NAME_PARTS.items():
        text = _unescaped(specifiers[letter])
        if text is not None:
            specifiers[unescaped_letter] = text
    return specifiers


def _filled_user(user: str, known: dict[str, str]) -> str | None:
    """Return a User value with its specifiers filled in, None where it is refused."""
    pieces: list[str] = []
    length = position = 0
    for match in _SPECIFIER.finditer(user):
        letter = match[1]
        piece = known.get(letter)
        if piece is None:
            # systemd refuses an unknown letter or a failed unescape, and the other
            # letters it knows here fill in a path, which no user name holds.
            if letter.isascii() and letter.isalnum():
                return None
            piece = match[0]
        pieces += (user[position : match.start()], piece)
        length += match.start() - position + len(piece)
        position = match.end()
        if length > _MAX_LINE_CHARS:
            return None
    pieces.append(user[position:])
    length += len(user) - position
    return "".join(pieces) if length <= _MAX_LINE_CHARS else None


def _user_id(text: str) -> int | None:
    """Return the user ID a text names as systemd parses one, None for any other."""
    if not (0 < len(text) <= _MAX_USER_ID_DIGITS and _DIGITS.issuperset(text)):
        return None
    if text.startswith("0") and text != "0":
        return None
    uid = int(text)
    return uid if uid <= _MAX_USER_ID and uid != _SHORT_MINUS_ONE else None


def _is_user_name(text: str) -> bool:
    """Report whether systemd takes a filled-in User value for an account."""
    if not text:
        return False
    if _user_id(text) is not None:
        return True
    return not (
        text.startswith(" ")
        or text.endswith(" ")
        or _DIGITS.issuperset(text)
        or (text.startswith("-") and _DIGITS.issuperset(text[1:]))
        or text in _DOT_NAMES
        or not _USER_REFUSED_CHARACTERS.isdisjoint(text)
    )


def _fitted(name: str) -> str:
    """Return a user or group name as it fills in to a unit name, unfit if refused."""
    return name if UNIT_NAME_CHARACTERS.issuperset(name) else _UNFIT_FILLING


def _exec_words(value: str) -> Iterator[_ExecWord]:
    """Yield each word of a trimmed Exec value, as written and as read, with its end."""
    word = bytearray()
    start = 0
    quote = ""
    for piece in EXEC_PIECE.finditer(value):
        text = piece[0]
        mark = text[0]
        if mark in EXEC_WORD_SEPARATORS and not quote:
            read = word.decode(errors=_KEEP_RAW_BYTES)
            yield _ExecWord(value[start : piece.start()], read, piece.start())
            word.clear()
            start = piece.end()
        elif mark == ESCAPE_MARK:
            word += escape_bytes(text)
        elif mark in EXEC_QUOTES and quote in ("", mark):
            quote = "" if quote else mark
        else:
            word += text.encode(errors=_KEEP_RAW_BYTES)
    last = None if quote else word.decode(errors=_KEEP_RAW_BYTES)
    yield _ExecWord(value[start:], last, len(value))


def _resolves(word: str) -> bool:
    """Report whether systemd knows the letter of every specifier of an Exec word."""
    return all(
        match[1] in _EXEC_SPECIFIER_LETTERS
        for match in _SPECIFIER.finditer(word)
        if match[1]
    )


def _is_program_path(path: str) -> bool:
    """Report whether systemd may run a path, specifiers filled in, as a program."""
    if (
        not _EXEC_UNSAFE_CHARACTERS.isdisjoint(path)
        or path.endswith("/")
        or (not path.startswith(("/", "%")) and "/" in path)
    ):
        return False
    if "%" in path:
        return True
    encoded = path.encode(errors=_KEEP_RAW_BYTES)
    if not path.startswith("/"):
        return path not in _DOT_NAMES and len(encoded) <= _MAX_FILE_NAME_BYTES
    return len(encoded) < _MAX_PATH_BYTES and all(
        len(component) <= _MAX_FILE_NAME_BYTES for component in encoded.split(b"/")
    )


def _command_end(
    program: str, prefixes: str, end: int, words: Iterator[_ExecWord]
) -> int | None:
    """Return where a command of an Exec value ends, None where systemd fails it."""
    if not _resolves(program):
        return None
    if SHELL_PREFIX not in prefixes and not (program and _is_program_path(program)):
        return None
    arguments = 0
    for word in words:
        if word.written == COMMAND_SEPARATOR:
            break
        if word.text is None or not _resolves(word.text):
            return None
        arguments += 1
        end = word.end
    if ARGV0_PREFIX in prefixes and SHELL_PREFIX not in prefixes and not arguments:
        return None
    return end


def _kept_exec(value: str) -> tuple[str, bool]:
    """Return what of an Exec value systemd keeps, and whether it refuses the unit."""
    words = _exec_words(value)
    kept = 0
    for first in words:
        if first.text == COMMAND_SEPARATOR:
            continue
        if first.text is None:
            break
        prefixes, program = split_prefixes(first.text)
        end = _command_end(program, prefixes, first.end, words)
        if end is None:
            if IGNORE_FAILURE_PREFIX in prefixes:
                break
            return "", True
        kept = end
    return value[:kept], False


def _service_file(settings: list[Directive]) -> _ServiceFile:
    """Return what the [Service] settings of one file add to those read before it."""
    resets_commands = refused = False
    commands: list[_ServiceCommand] = []
    user: str | None = None
    for setting in settings:
        if setting.section != "Service":
            continue
        if setting.key == "User":
            user = setting.value
        elif setting.key == "ExecStart":
            if not setting.value:
                resets_commands = True
                commands.clear()
                continue
            kept, refuses = _kept_exec(setting.value)
            refused = refused or refuses
            if command := command_of(kept):
                commands.append(_ServiceCommand(command, runs_privileged(kept)))
    return _ServiceFile(resets_commands, tuple(commands), user, refused)


def _environment(text: str) -> dict[str, str] | None:
    """Return the fields of an environment file, None for one systemd refuses."""
    if "\0" in text:
        return None
    fields: dict[str, str] = {}
    for key, value in environment_assignments(text):
        if _INVALID_UTF8.search(key) or _INVALID_UTF8.search(value):
            return None
        fields[key] = value
    return fields


class _TimerCheck(LinuxPlugin):
    """What the system and the user timer checks share: timers and services."""

    def __init__(self, context: LinuxContext) -> None:
        """Set the check up with no service read yet."""
        super().__init__(context)
        self._services: dict[tuple[str, ...], _Service | None] = {}

    @functools.cached_property
    def _host(self) -> _HostSpecifiers:
        """Return what the host's specifiers fill in to unit names and User values."""
        fields, kept_open = self._os_release()
        if kept_open:
            fields = in_unit_names = _OPEN_OS_RELEASE
        else:
            in_unit_names = {
                letter: text
                for letter, text in fields.items()
                if UNIT_NAME_CHARACTERS.issuperset(text)
            }
        return _HostSpecifiers(
            _OPEN_HOST_SPECIFIERS | in_unit_names, _OPEN_HOST_SPECIFIERS | fields
        )

    def _tree_file(self, path: str, limit: int) -> tuple[bytes | None, bool]:
        """Return a file's bytes, None for none, and whether the tree leaves it open."""
        try:
            content = self.filesystem.read_bytes(path, limit)
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(self.definition.id, path, error)
            return None, True
        if content is None:
            return None, self.filesystem.is_file(path) is not False
        return content, False

    def _os_release(self) -> tuple[dict[str, str], bool]:
        """Return the os-release fields, and whether the tree leaves them open."""
        for path in _OS_RELEASE_FILES:
            content, kept_open = self._tree_file(path, _MAX_OS_RELEASE_BYTES)
            if kept_open:
                return {}, True
            if content is None:
                continue
            fields = _environment(content.decode(errors=_KEEP_RAW_BYTES))
            if fields is None:
                return {}, False
            return {
                letter: fields.get(field, "")
                for letter, field in _OS_RELEASE_FIELDS.items()
            }, False
        return {}, False

    @functools.cached_property
    def _specifiers(self) -> dict[bool, dict[str, _Holed]]:
        """Map each kind of timer name to what each specifier of Unit fills in."""
        host = {
            letter: _fixed(text) for letter, text in self._host.in_unit_names.items()
        }
        return {
            False: _PLAIN_NAME_SPECIFIERS | _CREDENTIAL_HOLES | host,
            True: _TEMPLATE_NAME_SPECIFIERS | _CREDENTIAL_HOLES | host,
        }

    def _timer_file(self, settings: list[Directive]) -> _TimerFile:
        """Return what the [Timer] settings of one file add to those before it."""
        resets_moments = False
        moments: list[str] = []
        switches: dict[str, str] = {}
        switched_off: set[str] = set()
        values: dict[str, None] = {}
        for setting in settings:
            if setting.section != "Timer":
                continue
            key, value = setting.key, setting.value
            if key in _MOMENT_KEYS:
                if value:
                    moments.append(f"{key}={value}")
                else:
                    resets_moments = True
                    moments.clear()
            elif key in _CLOCK_EVENT_KEYS:
                if value.lower() in _TRUE_WORDS:
                    switches[key] = f"{key}={value}"
                elif value.lower() in _FALSE_WORDS:
                    switches.pop(key, None)
                    switched_off.add(key)
            elif key == "Unit":
                values[value] = None
        credentialed = any(
            match[1] in _CREDENTIAL_SPECIFIERS
            for value in values
            for match in _SPECIFIER.finditer(value)
        )
        return _TimerFile(
            resets_moments,
            _MOMENT_SEPARATOR.join(moments)[: _MAX_SCHEDULE_CHARS + 1],
            switches,
            frozenset(switched_off),
            _UnitValues(tuple(values), self._specifiers),
            credentialed,
        )

    def _started_unit(
        self,
        search: UnitLoader,
        name: str,
        load: str,
        files: list[_TimerFile],
        credentials: dict[str, str],
    ) -> str:
        """Return the unit a timer loaded under a name starts, by its Unit values."""
        timer = search.unit_named(name)
        unit_file, *drop_ins = files
        # systemd parses the unit file under the load name and passes that name over;
        # a value naming another name of the timer takes the slot and merges away.
        for unit in unit_file.unit_values.names(_reading(load, credentials)):
            if unit == load:
                continue
            if search.unit_named(unit) != timer:
                return unit
            break
        # Drop-ins are parsed after the merge, under the file name, every alias known.
        reading = _reading(name, credentials)
        for file in drop_ins:
            for unit in file.unit_values.names(reading):
                if search.unit_named(unit) != timer:
                    return unit
        return _name_parts(name).stem + ".service"

    def _started_units(
        self,
        search: UnitLoader,
        name: str,
        files: list[_TimerFile],
        credentials: dict[str, str],
        aliases: Iterable[str],
    ) -> tuple[tuple[str, str], ...]:
        """Return the unit a timer starts, then each other unit an alias starts."""
        started: dict[str, str] = {}
        for load in (name, *aliases):
            unit = self._started_unit(search, name, load, files, credentials)
            started.setdefault(unit, load)
        return tuple((load, unit) for unit, load in started.items())

    def _plan(
        self,
        search: UnitLoader,
        name: str,
        timer: str,
        sources: list[str],
        credentials: dict[str, str],
        aliases: Iterable[str],
    ) -> _Plan | None:
        """Return a timer's row label and units, None for one without a schedule."""
        files = search.folded(sources, self._timer_file)
        collected = self.filesystem.size(sources[0]) is not None
        schedule = _schedule(files, collected=collected)
        if not schedule:
            return None
        started = self._started_units(search, name, files, credentials, aliases)
        return _Plan(sources[0], f"{timer} [{schedule}]", files, started)

    def _loaded_plan(
        self,
        search: UnitLoader,
        name: str,
        timer: str,
        credentials: dict[str, str],
        aliases: Iterable[str],
    ) -> _Plan | None:
        """Return the plan of a timer its manager loads, None where it is refused."""
        sources = _timer_sources(search, name)
        if sources is None:
            return None
        return self._plan(search, name, timer, sources, credentials, aliases)

    def _service(self, search: UnitLoader, unit: str) -> _Service | None:
        """Return a started unit's commands and User, None where systemd refuses it."""
        named = search.unit_named(unit)
        loaded = search.loaded_from(named)
        if not loaded:
            return _Service([], "", in_drop_in=False)
        if search.header_refused(loaded):
            return None
        sources = search.sources(loaded, named)
        key = tuple(sources)
        if key not in self._services:
            commands: list[_ServiceCommand] = []
            user = ""
            in_drop_in = refused = False
            for index, file in enumerate(search.folded(sources, _service_file)):
                refused = refused or file.refused
                if file.resets_commands:
                    commands.clear()
                commands.extend(file.commands)
                if file.user is not None:
                    user, in_drop_in = file.user, index > 0
            self._services[key] = (
                None if refused else _Service(commands, user, in_drop_in=in_drop_in)
            )
        return self._services[key]

    def _commands(
        self, search: UnitLoader, unit: str, access: AccessLevel
    ) -> list[_Run]:
        """Return what a started unit runs at an access, none if lost or refused."""
        service = self._service(search, unit)
        commands = [] if service is None else service.commands
        return [(command.text, access) for command in commands]

    def _rows(
        self,
        plan: _Plan,
        unit: str,
        runs: list[_Run],
        access: AccessLevel,
        description: str,
    ) -> list[Finding]:
        """Return a row per command with its access, or one row naming the unit."""
        return [
            self.make_finding(
                path=plan.label,
                value=command,
                access=command_access,
                description=description,
                command=None if runs else "",
                time_evidence=(FileWriteTime(path=plan.source),),
            )
            for command, command_access in runs or [(unit, access)]
        ]


@register_plugin
class SystemdSystemTimer(_TimerCheck):
    """Detects the commands systemd system timers run on schedule."""

    definition = CheckDefinition(
        id="systemd_system_timer",
        technique="Systemd System Timer",
        mitre_id="T1053.006",
        description=(
            "A system timer starts a service on its schedule, and the command of "
            "that service runs each time."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every system timer with its schedule and the commands it starts."""
        search = UnitLoader(self.filesystem, SYSTEM_UNIT_DIRECTORIES, self._read_text)
        links = manager_links(search)
        aliases = _linked_aliases(search, search.dependency_links() or {})
        run_as: dict[str, tuple[list[_Run], AccessLevel]] = {}
        findings: list[Finding] = []
        for name, timer in search.unit_files(_TIMER_SUFFIX).items():
            plan = self._loaded_plan(
                search, name, timer, _ROOT_CREDENTIALS, aliases.get(name, ())
            )
            if plan is None:
                continue
            state = enabled_state(timer, links)
            for load, unit in plan.started:
                if unit not in run_as:
                    run_as[unit] = self._started_service(search, unit)
                commands, access = run_as[unit]
                description = (
                    self.definition.description + state + _alias_note(name, load)
                )
                findings.extend(self._rows(plan, unit, commands, access, description))
        return findings

    def _started_service(
        self, search: UnitLoader, unit: str
    ) -> tuple[list[_Run], AccessLevel]:
        """Return what a started service runs at which access, none if refused."""
        service = self._service(search, unit)
        if service is not None:
            # The unit file is parsed under the started name, its drop-ins after
            # the merge into the name its alias links lead to.
            named = search.unit_named(unit) if service.in_drop_in else unit
            access = self._access(named, service.user)
            if access is not None:
                runs = [
                    (command.text, AccessLevel.ROOT if command.privileged else access)
                    for command in service.commands
                ]
                return runs, access
        return [], AccessLevel.ROOT

    def _access(self, unit: str, user: str) -> AccessLevel | None:
        """Return who a started service runs as, root by name too, None if refused."""
        if not user:
            return AccessLevel.ROOT
        known = self._host.in_user_values | _ROOT_CREDENTIALS | _name_specifiers(unit)
        name = _filled_user(user, known | {"%": "%"})
        if name is None or not _is_user_name(name):
            return None
        uid = _user_id(name)
        if uid is None:
            if name == _SUPERUSER:
                return AccessLevel.ROOT
            return self.context.access_of(name)
        return AccessLevel.ROOT if uid == _SUPERUSER_ID else AccessLevel.USER


@register_plugin
class SystemdUserTimer(_TimerCheck):
    """Detects the commands systemd user timers run on schedule."""

    definition = CheckDefinition(
        id="systemd_user_timer",
        technique="Systemd User Timer",
        mitre_id="T1053.006",
        description=(
            "A user timer starts a service of an account's user manager on its "
            "schedule, and the command of that service runs each time."
        ),
    )

    def __init__(self, context: LinuxContext) -> None:
        """Set the check up with no account's manager worked out yet."""
        super().__init__(context)
        self._managers: dict[int, dict[str, str]] = {}

    def run(self) -> list[Finding]:
        """Report the timers every user manager finds, then each account's own."""
        homes = unit_homes(self.filesystem, self.context.user_homes, self._read_text)
        search = UnitLoader(
            self.filesystem, GLOBAL_USER_UNIT_DIRECTORIES, self._read_text
        )
        links = manager_links(search)
        shared = self._shared(search, links)
        pulled_below_homes: dict[str, list[str]] = {}
        own: list[Finding] = []
        for home in homes:
            manager = search.beside(user_unit_directories(home.account.home))
            for pulled, folder in links_below(home, manager):
                pulled_below_homes.setdefault(pulled, []).append(folder)
            own.extend(self._account_findings(home, manager, shared))
        findings: list[Finding] = []
        for name, plan in shared.plans.items():
            state = enabled_state(
                shared.timers[name], links, pulled_below_homes.get(name, ())
            )
            for load, unit in plan.started:
                description = (
                    self.definition.description + state + _alias_note(name, load)
                )
                commands = self._commands(search, unit, AccessLevel.ROOT)
                findings.extend(
                    self._rows(plan, unit, commands, AccessLevel.ROOT, description)
                )
        return [*findings, *own]

    def _shared(self, search: UnitLoader, links: dict[str, str] | None) -> _Shared:
        """Plan the timers every user manager shares, by the units each one starts."""
        timers = search.unit_files(_TIMER_SUFFIX)
        aliases = _linked_aliases(search, search.dependency_links() or {})
        plans: dict[str, _Plan] = {}
        timers_of_unit: dict[str, list[str]] = {}
        for name, timer in timers.items():
            if (template := template_of(name)) != name:
                timers_of_unit.setdefault(template, []).append(name)
            plan = self._loaded_plan(
                search, name, timer, _OPEN_CREDENTIALS, aliases.get(name, ())
            )
            if plan is None:
                continue
            plans[name] = plan
            for _load, unit in plan.started:
                for each in _names_started(search, unit):
                    timers_of_unit.setdefault(each, []).append(name)
        return _Shared(
            timers,
            plans,
            timers_of_unit,
            tuple(name for name, plan in plans.items() if plan.credentialed),
            links,
            aliases,
        )

    def _account_findings(
        self, home: UnitHome, search: UnitLoader, shared: _Shared
    ) -> list[Finding]:
        """Report the rows an account's own files, links or user add to its timers."""
        credentials = self._manager(home.account)
        own_aliases = _linked_aliases(search, home.links)
        access = access_for(home.account)
        links = AccountLinks(home, search, shared.links)
        note = lingering_note(self.filesystem, home.account.name)
        findings: list[Finding] = []
        names = self._account_timers(home, search, shared, credentials)
        names.update(own_aliases)
        for name in sorted(names):
            sources = _timer_sources(search, name)
            if sources is None:
                continue
            timer = search.unit_file(name) or sources[0]
            shaped = lies_below(home, search, sources)
            pulled = own_aliases.get(name, [])
            plan = shared.plans.get(name)
            if (
                shaped
                or name not in shared.timers
                or (plan is not None and (plan.credentialed or pulled))
            ):
                aliases = (*shared.aliases.get(name, ()), *pulled)
                plan = self._plan(search, name, timer, sources, credentials, aliases)
            if plan is None:
                continue
            state = links.state(timer)
            for load, unit in plan.started:
                if shaped or load in pulled or _runs_below(home, search, unit):
                    description = (
                        self.definition.description
                        + state
                        + note
                        + _alias_note(name, load)
                    )
                    commands = self._commands(search, unit, access)
                    findings.extend(
                        self._rows(plan, unit, commands, access, description)
                    )
        return findings

    def _account_timers(
        self,
        home: UnitHome,
        search: UnitLoader,
        shared: _Shared,
        credentials: dict[str, str],
    ) -> set[str]:
        """Return the timers an account's own files or its user may change."""
        named = {search.unit_named(name) for name in home.units}
        names = {name for name in home.units | named if name.endswith(_TIMER_SUFFIX)}
        names.update(shaped_below(home, shared.timers))
        units = home.units | named | shaped_below(home, shared.timers_of_unit)
        names.update(
            timer for unit in units for timer in shared.timers_of_unit.get(unit, ())
        )
        if not _keeps_units(home):
            return names
        for name in shared.credentialed:
            if name in names:
                continue
            started = self._started_units(
                search,
                name,
                shared.plans[name].files,
                credentials,
                shared.aliases.get(name, ()),
            )
            if any(
                home.units.intersection(_names_started(search, unit))
                for _load, unit in started
            ):
                names.add(name)
        return names

    def _manager(self, account: Account) -> dict[str, str]:
        """Return what an account's user manager fills in for its user and group."""
        if account.uid < 0:
            return _OPEN_CREDENTIALS
        if account.uid not in self._managers:
            self._managers[account.uid] = self._credentials_of(account.uid)
        return self._managers[account.uid]

    def _credentials_of(self, uid: int) -> dict[str, str]:
        """Return the user and group the manager of a user ID runs as, root for ID 0."""
        if uid == _SUPERUSER_ID:
            name = _SUPERUSER
            gid = self._user_records.get(uid, (_SUPERUSER, _SUPERUSER_ID_TEXT))[1]
        else:
            name, gid = self._user_records[uid]
        groups = self._group_names
        if gid == _SUPERUSER_ID_TEXT:
            group = _SUPERUSER
        elif groups is None:
            group = _OPEN_CREDENTIALS[_GROUP]
        else:
            group = _fitted(groups.get(gid, gid))
        return {_USER: _fitted(name), _USER_ID: str(uid), _GROUP: group, _GROUP_ID: gid}

    @functools.cached_property
    def _user_records(self) -> dict[int, tuple[str, str]]:
        """Map each user ID to the name and group ID of the entry glibc finds by it."""
        records: dict[int, tuple[str, str]] = {}
        text = self._read_text(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES)
        for fields, uid in passwd_accounts(text):
            gid = account_number(fields[_PASSWD_GROUP_ID_FIELD])
            records.setdefault(uid, (fields[_NAME_FIELD], str(gid)))
        return records

    @functools.cached_property
    def _group_names(self) -> dict[str, str] | None:
        """Map each group ID to the name glibc finds by it, None where left open."""
        content, kept_open = self._tree_file(_GROUP_FILE, MAX_ACCOUNT_BYTES)
        if kept_open:
            return None
        names: dict[str, str] = {}
        for line in database_lines((content or b"").decode(errors=_KEEP_RAW_BYTES)):
            fields = line.split(":", _GROUP_ID_FIELD + 1)
            if len(fields) <= _GROUP_ID_FIELD or is_compat_name(fields[_NAME_FIELD]):
                continue
            gid = account_number(fields[_GROUP_ID_FIELD])
            if gid is not None:
                names.setdefault(str(gid), fields[_NAME_FIELD])
        return names
