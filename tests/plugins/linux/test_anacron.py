"""Tests for the anacron job check (T1053.003)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.plugins.linux.T1053.anacron import AnacronJob

from .conftest import linux_context


def test_each_job_is_a_row_labelled_with_period_delay_and_identifier(
    tmp_path: Path,
) -> None:
    """Every job line of /etc/anacrontab is one row, and its command runs as root."""
    table = """\
1\t5\tcron.daily\tnice run-parts /etc/cron.daily
7\t25\tcron.weekly\tnice run-parts /etc/cron.weekly
  3 10 planted /opt/implant --quiet
"""
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    findings = AnacronJob(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/anacrontab [1 5 cron.daily]", "nice run-parts /etc/cron.daily"),
        ("/etc/anacrontab [7 25 cron.weekly]", "nice run-parts /etc/cron.weekly"),
        ("/etc/anacrontab [3 10 planted]", "/opt/implant --quiet"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)
    dated_by = (FileWriteTime(path="/etc/anacrontab"),)
    assert all(f.time_evidence == dated_by for f in findings)


def test_job_with_a_period_keyword_is_reported(tmp_path: Path) -> None:
    """A job whose period is a keyword such as @monthly is reported like any other."""
    table = "@monthly 45 cron.monthly nice run-parts /etc/cron.monthly\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == "/etc/anacrontab [@monthly 45 cron.monthly]"
    assert finding.value == "nice run-parts /etc/cron.monthly"
    assert "once its period has passed" in finding.description


@pytest.mark.parametrize(
    "line",
    [
        "SHELL=/bin/sh",
        "START_HOURS_RANGE=3-22",
        "#1 5 disabled /opt/disabled",
        "1 5 nocommand",
        "1 soon planted /opt/implant",
    ],
)
def test_line_without_the_fields_of_a_job_yields_no_finding(
    tmp_path: Path, line: str
) -> None:
    """A setting, a comment and a line lacking a job field yield no finding."""
    context = linux_context(tmp_path, {"etc/anacrontab": line + "\n"})

    assert AnacronJob(context).run() == []


def test_table_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized table yields no finding and is named in the ledger."""
    padded = "1 5 planted /opt/implant\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {"etc/anacrontab": padded})

    assert AnacronJob(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("anacron_job", "/etc/anacrontab")
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_an_anacron_table_yields_no_findings(tmp_path: Path) -> None:
    """A host without /etc/anacrontab yields no findings."""
    assert AnacronJob(linux_context(tmp_path, {})).run() == []


def test_job_continued_with_a_backslash_is_one_row(tmp_path: Path) -> None:
    """A backslash at the end of a line continues the job on the next line."""
    table = "1 5 planted /bin/true;\\\n/opt/implant --quiet\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    values = [finding.value for finding in AnacronJob(context).run()]

    assert values == ["/bin/true; /opt/implant --quiet"]


@pytest.mark.parametrize("character", ["\x0c", "\r", "\x0b", "\x85"])
def test_table_line_ends_at_a_newline_only(tmp_path: Path, character: str) -> None:
    """A form feed or carriage return in an identifier is one more character of it."""
    table = f"1 5 plan{character}ted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == f"/etc/anacrontab [1 5 plan{character}ted]"
    assert finding.value == "/opt/implant"


def test_carriage_return_before_the_newline_belongs_to_the_command(
    tmp_path: Path,
) -> None:
    """anacron hands the shell the command with the carriage return of the line."""
    table = "1 5 planted /opt/implant\r\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    assert [finding.value for finding in AnacronJob(context).run()] == [
        "/opt/implant\r"
    ]


def test_blanks_that_end_a_job_line_are_left_out_of_the_command(
    tmp_path: Path,
) -> None:
    """Blanks and tabs after the command mean nothing to the shell that runs it."""
    table = "1 5 planted /opt/implant \t \n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    assert [finding.value for finding in AnacronJob(context).run()] == ["/opt/implant"]


@pytest.mark.parametrize("period", ["@monthly-x", "@daily.1", "@bogus"])
def test_job_with_any_word_after_the_at_sign_as_period_is_reported(
    tmp_path: Path, period: str
) -> None:
    """anacron runs a job whose period is "@" and any word, a known keyword or none."""
    table = f"{period} 5 planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == f"/etc/anacrontab [{period} 5 planted]"
    assert finding.value == "/opt/implant"


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("1 5 a/b /opt/tool", id="slash_in_identifier"),
        pytest.param("@monthly=x 5 planted /opt/implant", id="keyword_with_equals"),
        pytest.param("1\x0c5 planted /opt/implant", id="form_feed_between_fields"),
        pytest.param(
            "\N{ARABIC-INDIC DIGIT ONE} 5 planted /opt/implant",
            id="digit_outside_ascii",
        ),
    ],
)
def test_line_anacron_skips_or_takes_for_a_setting_yields_no_finding(
    tmp_path: Path, line: str
) -> None:
    """A line anacron calls invalid syntax or takes for a setting yields no finding."""
    context = linux_context(tmp_path, {"etc/anacrontab": line + "\n"})

    assert AnacronJob(context).run() == []


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param("2147483648 5", id="period"),
        pytest.param("1 2147483648", id="delay"),
        pytest.param("@monthly 2147483648", id="delay_of_a_keyword_job"),
        pytest.param("0002147483648 5", id="period_with_leading_zeroes"),
        pytest.param(f"{'9' * 5000} 5", id="period_of_5000_digits"),
    ],
)
def test_job_with_a_number_past_a_c_int_yields_no_finding(
    tmp_path: Path, fields: str
) -> None:
    """anacron calls a period or delay above 2147483647 out of range and skips it."""
    table = f"{fields} planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    assert AnacronJob(context).run() == []


@pytest.mark.parametrize(
    "fields", ["2147483647 2147483647", f"{'0' * 30}7 {'0' * 30}", "@monthly 0005"]
)
def test_job_with_numbers_a_c_int_holds_is_reported(
    tmp_path: Path, fields: str
) -> None:
    """The largest C int and numbers with leading zeroes are in range for anacron."""
    table = f"{fields} planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == f"/etc/anacrontab [{fields} planted]"


def test_nul_bytes_are_dropped_before_the_fields_are_read(tmp_path: Path) -> None:
    """anacron drops NUL bytes, so a line with some inside its fields stays a job."""
    table = "1\x00 5 plan\x00ted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == "/etc/anacrontab [1 5 planted]"
    assert finding.value == "/opt/implant"


def test_line_that_is_a_job_once_its_backslashes_are_dropped_is_reported(
    tmp_path: Path,
) -> None:
    """Builds that drop every backslash of the table run this line as a job."""
    table = "1\\ 5 planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    (finding,) = AnacronJob(context).run()

    assert finding.path == "/etc/anacrontab [1 5 planted]"
    assert finding.value == "/opt/implant"


def test_job_keeps_the_backslashes_of_its_command(tmp_path: Path) -> None:
    """A line that is a job as written is reported with its backslashes in place."""
    table = "1 5 planted find /tmp -name \\*.core -delete\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    values = [finding.value for finding in AnacronJob(context).run()]

    assert values == ["find /tmp -name \\*.core -delete"]


def test_comment_continued_with_a_backslash_takes_the_line_below(
    tmp_path: Path,
) -> None:
    """Lines are joined before comments are told apart, so the job is comment text."""
    table = "# note \\\n1 5 planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    assert AnacronJob(context).run() == []


def test_backslash_before_a_nul_byte_continues_no_line(tmp_path: Path) -> None:
    """A backslash joins lines right before the newline; a NUL between ends that."""
    table = "# note \\\x00\n1 5 planted /opt/implant\n"
    context = linux_context(tmp_path, {"etc/anacrontab": table})

    assert [finding.value for finding in AnacronJob(context).run()] == ["/opt/implant"]
