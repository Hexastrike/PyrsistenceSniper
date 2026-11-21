"""Crontab parsing shared by the POSIX platforms."""

from __future__ import annotations

import re
from dataclasses import dataclass

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_TIME_FIELDS = 5


@dataclass(frozen=True, slots=True)
class CronEntry:
    """One scheduled command of a crontab."""

    # Five time fields, or a keyword such as "@reboot", as the table wrote them
    schedule: str
    # The account the table names for the command, empty when it names none
    user: str
    command: str


def parse_crontab(text: str, *, has_user_field: bool) -> list[CronEntry]:
    """Return the commands a crontab schedules, skipping comments and settings."""
    # System tables (/etc/crontab, /etc/cron.d) name the account before the
    # command; a user's own table does not, and reading one as the other would
    # report the first word of every command as an account.
    entries: list[CronEntry] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or _ASSIGNMENT.match(line):
            continue
        schedule_fields = 1 if line.startswith("@") else _TIME_FIELDS
        wanted = schedule_fields + (2 if has_user_field else 1)
        fields = line.split(None, wanted - 1)
        if len(fields) < wanted:
            continue
        entries.append(
            CronEntry(
                schedule=" ".join(fields[:schedule_fields]),
                user=fields[schedule_fields] if has_user_field else "",
                command=fields[-1],
            )
        )
    return entries
