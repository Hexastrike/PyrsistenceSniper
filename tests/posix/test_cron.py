"""Tests for posix/cron.py: system and user crontab lines."""

from __future__ import annotations

from pyrsistencesniper.posix.cron import CronEntry, parse_crontab

_SYSTEM_TABLE = """\
# m h dom mon dow user command
SHELL=/bin/sh
MAILTO=""

17 *  * * *  root  cd / && run-parts --report /etc/cron.hourly
@reboot alice /home/alice/.cache/update --quiet
*/5 * * * *
"""


def test_system_table_names_the_account_before_the_command() -> None:
    """The sixth field of a system table is the account the command runs as."""
    entries = parse_crontab(_SYSTEM_TABLE, has_user_field=True)

    assert entries == [
        CronEntry("17 * * * *", "root", "cd / && run-parts --report /etc/cron.hourly"),
        CronEntry("@reboot", "alice", "/home/alice/.cache/update --quiet"),
    ]


def test_user_table_has_no_account_field() -> None:
    """Reading a user's table as a system one would eat the command's first word."""
    entries = parse_crontab(
        "*/45 * * * * /usr/local/bin/job --now\n", has_user_field=False
    )

    assert entries == [CronEntry("*/45 * * * *", "", "/usr/local/bin/job --now")]


def test_settings_comments_and_short_lines_are_not_commands() -> None:
    """Assignments, comments and incomplete lines schedule nothing."""
    assert parse_crontab("PATH=/usr/bin\n# note\n* * *\n", has_user_field=False) == []
