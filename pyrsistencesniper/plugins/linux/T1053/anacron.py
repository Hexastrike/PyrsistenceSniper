"""Detection for the jobs of the anacron table."""

from __future__ import annotations

import re

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_JOB_LINE = re.compile(
    r"[ \t]*(?P<period>(?P<days>[0-9]+)|@[^ \t=]+)[ \t]+(?P<delay>[0-9]+)"
    r"[ \t]+(?P<identifier>[^ \t/]+)[ \t]+(?P<command>[^ \t].*)"
)
_INT_MAX = (1 << 31) - 1
_INT_DIGITS = len(str(_INT_MAX))
_MAX_TABLE_BYTES = 1 << 20


def _fits_int(number: str) -> bool:
    """Report whether a run of digits spells a number a C int holds."""
    digits = number.lstrip("0")
    return len(digits) <= _INT_DIGITS and int(digits or "0") <= _INT_MAX


def _table_lines(text: str) -> list[str]:
    """Return the lines anacron reads, each backslash-newline a blank, NULs dropped."""
    return text.replace("\\\n", " ").replace("\x00", "").split("\n")


def _job(line: str) -> re.Match[str] | None:
    """Return a job line as written, or as builds that drop every backslash read it."""
    return _JOB_LINE.fullmatch(line) or _JOB_LINE.fullmatch(line.replace("\\", ""))


def _registered(job: re.Match[str]) -> bool:
    """Report whether anacron keeps a job, whose numbers each fit a C int."""
    return _fits_int(job["delay"]) and (job["days"] is None or _fits_int(job["days"]))


def _jobs(text: str) -> list[re.Match[str]]:
    """Return the job lines anacron registers from the text of its table."""
    jobs = (_job(line) for line in _table_lines(text))
    return [job for job in jobs if job is not None and _registered(job)]


def _label(job: re.Match[str]) -> str:
    """Return the period, delay and identifier that label a job in its path."""
    return " ".join(job.group("period", "delay", "identifier"))


@register_plugin
class AnacronJob(LinuxPlugin):
    """Detects the commands anacron runs once their period has passed."""

    definition = CheckDefinition(
        id="anacron_job",
        technique="Anacron Job",
        mitre_id="T1053.003",
        description=(
            "Each job of /etc/anacrontab runs its command as root once its "
            "period has passed, including runs missed while the host was off."
        ),
        targets=(FileTarget(paths=("/etc/anacrontab",)),),
    )

    def run(self) -> list[Finding]:
        """Report every job anacron registers, with its period, delay and identifier."""
        return [
            self.make_finding(
                path=f"{hit.path} [{_label(job)}]",
                value=job["command"].rstrip(" \t"),
                access=AccessLevel.ROOT,
                time_evidence=(FileWriteTime(path=hit.path),),
            )
            for hit in read_targets(self.definition.targets, self.context)
            for job in _jobs(self._read_text(hit.path, _MAX_TABLE_BYTES))
        ]
