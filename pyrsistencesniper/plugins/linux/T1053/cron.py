"""Detection for cron tables and the periodic cron directories."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.cron import parse_crontab

_USER_TABLE_DIRECTORIES = (
    "/var/spool/cron/crontabs",
    "/var/spool/cron",
    "/var/spool/cron/tabs",
    "/etc/crontabs",
)
_PERIODIC_DIRECTORIES = (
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
)
_MAX_TABLE_BYTES = 1 << 20


class _CronTableCheck(LinuxPlugin):
    """Shared reading of one crontab into a finding per scheduled command."""

    def _table_findings(self, table: str, owner: str = "") -> list[Finding]:
        """Report each command of a table, labelled with its schedule, as its user."""
        text = self._read_text(table, _MAX_TABLE_BYTES)
        return [
            self.make_finding(
                path=f"{table} [{entry.schedule}]",
                value=entry.command,
                access=self.context.access_of(owner or entry.user),
                command=entry.shell_command,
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
        tables = ["/etc/crontab"]
        tables.extend(
            f"/etc/cron.d/{name}" for name in self.filesystem.list_names("/etc/cron.d")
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
        """Report every command of each user's table, once for a table reached twice."""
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
            "Every executable in a periodic cron directory such as /etc/cron.daily "
            "is run as root by run-parts on the interval the directory names."
        ),
        targets=(FileTarget(paths=_PERIODIC_DIRECTORIES),),
    )
