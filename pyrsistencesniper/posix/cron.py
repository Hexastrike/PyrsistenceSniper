"""Crontab parsing shared by the POSIX platforms."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

_C_SPACES = " \t\v\f\r"
_BLANK_RUN = re.compile("[ \t]+")
_KEYWORD_END = re.compile("[ \t]+|(?=\0)")
_NON_BLANK = re.compile("[^ \t]")
_USER_NAME_END = re.compile("[ \t\0]")
_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TIME_FIELDS = 5
_SCHEDULE_KEYWORDS: frozenset[str] = frozenset(
    {"annually", "daily", "hourly", "midnight", "monthly", "reboot", "weekly", "yearly"}
)


@dataclass(frozen=True, slots=True)
class CronEntry:
    """A crontab command, its schedule as written, and the user its line names."""

    schedule: str
    user: str
    command: str

    @property
    def shell_command(self) -> str:
        """Return the command up to its first unescaped %, with each \\% read as %."""
        characters: list[str] = []
        escaped = False
        for character in self.command:
            if escaped:
                escaped = False
                if character == "%":
                    characters[-1] = character
                    continue
            elif character == "%":
                break
            else:
                escaped = character == "\\"
            characters.append(character)
        return "".join(characters)


def _sets_variable(line: str, has_user_field: bool) -> bool:
    """Report whether a crontab line sets an environment variable for its commands."""
    name, assignment, _value = line.partition("=")
    if not assignment:
        return False
    if has_user_field:
        name = name.rstrip(_C_SPACES)
        return not any(space in name for space in _C_SPACES)
    return _VARIABLE_NAME.fullmatch(name.rstrip()) is not None


def _up_to_nul(line: str, start: int) -> tuple[str, int | None]:
    """Return the text from start to the next NUL and the index past it, if any."""
    end = line.find("\0", start)
    return (line[start:], None) if end < 0 else (line[start:end], end + 1)


def _read_schedule(line: str, start: int) -> tuple[str, int] | None:
    """Return the schedule at start and where the next field starts, None if invalid."""
    if line.startswith("@", start):
        end = _KEYWORD_END.search(line, start)
        if end is None or line[start + 1 : end.start()] not in _SCHEDULE_KEYWORDS:
            return None
        return line[start : end.start()], end.end()
    fields: list[str] = []
    position = start
    for _ in range(_TIME_FIELDS):
        end = _BLANK_RUN.search(line, position)
        if end is None:
            return None
        fields.append(line[position : end.start()])
        position = end.end()
    return " ".join(fields), position


def _read_entry(
    line: str, start: int, has_user_field: bool
) -> tuple[CronEntry | None, int | None]:
    """Return the entry at start, None if none runs, and where cron reads next."""
    schedule_end = _read_schedule(line, start)
    if schedule_end is None:
        return None, None
    schedule, position = schedule_end
    user = ""
    if has_user_field:
        user_end = _USER_NAME_END.search(line, position)
        if user_end is None or user_end.start() == position:
            return None, None
        user, position = line[position : user_end.start()], user_end.end()
    command, after = _up_to_nul(line, position)
    command = command.strip(" \t")
    entry = CronEntry(schedule, user, command) if command else None
    return entry, after


def _line_entries(line: str, has_user_field: bool) -> Iterator[CronEntry]:
    """Yield a line's entries, reading on past a NUL that ends a setting or command."""
    start: int | None = 0
    while start is not None:
        first = _NON_BLANK.search(line, start)
        if first is None or line.startswith("#", first.start()):
            return
        setting, after_setting = _up_to_nul(line, first.start())
        if _sets_variable(setting, has_user_field):
            start = after_setting
            continue
        entry, start = _read_entry(line, first.start(), has_user_field)
        if entry is not None:
            yield entry


def parse_crontab(text: str, *, has_user_field: bool) -> list[CronEntry]:
    """Return a crontab's commands, a system table naming the user before each one."""
    return [
        entry
        for line in text.split("\n")
        for entry in _line_entries(line, has_user_field)
    ]
