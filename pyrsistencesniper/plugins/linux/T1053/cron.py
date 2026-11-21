"""Detection for cron tables and the periodic cron directories."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.cron import parse_crontab

_SYSTEM_TABLE = "/etc/crontab"
_SYSTEM_TABLE_DIRECTORY = "/etc/cron.d"

# Where each cron implementation keeps the tables users install with crontab(1):
# Debian, Red Hat, SUSE and Alpine in turn. The Red Hat directory is the parent
# of the other two, so only the files directly inside it are tables.
_USER_TABLE_DIRECTORIES = (
    "/var/spool/cron/crontabs",
    "/var/spool/cron",
    "/var/spool/cron/tabs",
    "/etc/crontabs",
)

# A crontab is a short text file, so one past this size is refused.
_MAX_TABLE_BYTES = 1 << 20


class _CronTableCheck(LinuxPlugin):
    """Shared reading of one crontab into a finding per scheduled command."""

    def _table_findings(self, table: str, owner: str = "") -> list[Finding]:
        """Report each command of a table, run as its owner or as the line says."""
        # The schedule is part of the reported path: it tells a job that runs at
        # every boot from a daily one, and keeps two lines that run the same
        # command at different times apart.
        text = self._read_text(table, _MAX_TABLE_BYTES)
        return [
            self.make_finding(
                path=f"{table} [{entry.schedule}]",
                value=entry.command,
                access=self.context.access_of(owner or entry.user),
                time_evidence=(FileWriteTime(path=table),),
            )
            for entry in parse_crontab(text, has_user_field=not owner)
        ]


@register_plugin
class CronSystemTable(_CronTableCheck):
    """Detects commands scheduled in the system crontab and /etc/cron.d."""

    definition = CheckDefinition(
        id="cron_system_table",
        technique="Cron System Table",
        mitre_id="T1053.003",
        description=(
            "Each line of /etc/crontab and of a file in /etc/cron.d runs its "
            "command on schedule as the account the line names."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every scheduled command with the account it runs as."""
        tables = [_SYSTEM_TABLE]
        tables.extend(
            f"{_SYSTEM_TABLE_DIRECTORY}/{name}"
            for name in self.filesystem.list_names(_SYSTEM_TABLE_DIRECTORY)
        )
        return [finding for table in tables for finding in self._table_findings(table)]


@register_plugin
class CronUserTable(_CronTableCheck):
    """Detects commands scheduled in the per-user crontabs."""

    definition = CheckDefinition(
        id="cron_user_table",
        technique="Cron User Table",
        mitre_id="T1053.003",
        description=(
            "A table installed with crontab(1) runs its commands on schedule as "
            "the account the table is named after."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every command in every user's own table."""
        # On Alpine one spool directory is a link to another, so the same table
        # is reachable twice; it is reported once, under the first path found.
        findings: list[Finding] = []
        reported: set[str] = set()
        for directory in _USER_TABLE_DIRECTORIES:
            for user in self.filesystem.list_names(directory):
                table = f"{directory}/{user}"
                real = self.filesystem.real_path(table)
                if real in reported or not self.filesystem.is_file(table):
                    continue
                reported.add(real)
                findings.extend(self._table_findings(table, owner=user))
        return findings


@register_plugin
class CronPeriodicScript(LinuxPlugin):
    """Detects scripts in the periodic cron directories."""

    definition = CheckDefinition(
        id="cron_periodic_script",
        technique="Cron Periodic Script",
        mitre_id="T1053.003",
        description=(
            "Every executable in the hourly, daily, weekly and monthly cron "
            "directories is run as root by run-parts on that interval."
        ),
        targets=(
            FileTarget(
                paths=(
                    "/etc/cron.hourly",
                    "/etc/cron.daily",
                    "/etc/cron.weekly",
                    "/etc/cron.monthly",
                    "/etc/cron.yearly",
                    "/etc/periodic/15min",
                    "/etc/periodic/hourly",
                    "/etc/periodic/daily",
                    "/etc/periodic/weekly",
                    "/etc/periodic/monthly",
                ),
            ),
        ),
    )
