"""Report the actions of the task XML files under System32\\Tasks (T1053.005)."""

from __future__ import annotations

import functools
import itertools
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath

from defusedxml.ElementTree import ParseError, fromstring

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
    TimeEvidence,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import (
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
)
from pyrsistencesniper.windows.timeline import EventLogTime

TASKS_DIRECTORY = r"Windows\System32\Tasks"

# A stock Windows registers a few hundred tasks, a handful of folders deep and a
# few kilobytes each. The bounds sit far above that and still stop a tree the
# image inflated, and whatever one of them cuts is recorded as lost coverage.
_MAX_DEPTH = 16
_MAX_TASK_FILES = 4096
_MAX_TASK_BYTES = 1 << 20

_CLSID_KEY = r"Classes\CLSID"


def task_event_evidence(task_name: str) -> tuple[TimeEvidence, ...]:
    """Name the event log records that date a registration of this task."""
    event_key = f"\\{task_name}"
    return (
        EventLogTime(
            channel="Security",
            event_ids=(4698, 4699),
            match_field="TaskName",
            match_value=event_key,
        ),
        EventLogTime(
            channel="Microsoft-Windows-TaskScheduler/Operational",
            event_ids=(106, 140, 141),
            match_field="TaskName",
            match_value=event_key,
        ),
    )


def _task_actions(document: bytes) -> tuple[list[str], list[str]]:
    """Return the Exec command lines and ComHandler class ids of a task document."""
    root = fromstring(document)
    commands: list[str] = []
    for action in root.findall(".//{*}Exec"):
        command = action.findtext("{*}Command", "")
        arguments = action.findtext("{*}Arguments", "")
        if command:
            commands.append(f"{command} {arguments}".strip() if arguments else command)
    class_ids = [
        action.findtext("{*}ClassId", "").strip()
        for action in root.findall(".//{*}ComHandler")
    ]
    return commands, class_ids


@register_plugin
class ScheduledTaskFiles(WindowsPlugin):
    """Reports each Exec command and ComHandler server a task XML file declares."""

    definition = CheckDefinition(
        id="scheduled_task_files",
        technique="Scheduled Task (XML Files)",
        mitre_id="T1053.005",
        description=(
            "Scheduled task XML files under System32\\Tasks define the actions a task "
            "runs on its triggers: an Exec action starts a command line and a "
            "ComHandler action loads the COM server its CLSID registers."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every Exec and ComHandler action of the task files in the image."""
        tasks_root = self.filesystem.resolve(TASKS_DIRECTORY)
        if tasks_root is None:
            return []
        findings: list[Finding] = []
        for task_file in self._task_files(tasks_root):
            task_name = str(PureWindowsPath(task_file.relative_to(tasks_root)))
            findings.extend(self._task_findings(task_file, task_name))
        return findings

    def _task_files(self, tasks_root: Path) -> list[Path]:
        """List the task files below the Tasks directory, up to the file bound."""
        task_files = list(
            itertools.islice(self._walk(tasks_root, 0), _MAX_TASK_FILES + 1)
        )
        if len(task_files) > _MAX_TASK_FILES:
            record_artifact_failure(
                self.definition.id,
                TASKS_DIRECTORY,
                f"more than {_MAX_TASK_FILES} task files, only the first "
                f"{_MAX_TASK_FILES} were read; a tree this large is itself an anomaly",
            )
        return task_files[:_MAX_TASK_FILES]

    # The listing leaves links out, so the walk cannot leave the image or loop;
    # the depth bound is what stops a tree nested without end.
    def _walk(self, directory: Path, depth: int) -> Iterator[Path]:
        """Yield the files of a task folder, then of its subfolders to the bound."""
        yield from self.filesystem.files(directory)
        subdirectories = self.filesystem.directories(directory)
        if depth < _MAX_DEPTH:
            for subdirectory in subdirectories:
                yield from self._walk(subdirectory, depth + 1)
        elif subdirectories:
            record_artifact_failure(
                self.definition.id,
                self.filesystem.image_relative(directory),
                f"task folders nested more than {_MAX_DEPTH} deep were not read",
            )

    def _task_findings(self, task_file: Path, task_name: str) -> list[Finding]:
        """Report the actions of one task file, recording one that will not parse."""
        try:
            commands, class_ids = _task_actions(
                read_bounded(task_file, _MAX_TASK_BYTES)
            )
        except (OSError, ValueError, LookupError, ParseError) as error:
            record_artifact_failure(
                self.definition.id, f"{TASKS_DIRECTORY}\\{task_name}", error
            )
            return []
        findings = [self._action_finding(task_name, command) for command in commands]
        for clsid in class_ids:
            server = self._com_server(clsid)
            if server:
                findings.append(
                    self._action_finding(
                        task_name,
                        server,
                        description=(
                            f"ComHandler action activating COM class {clsid} in the "
                            "Task Scheduler host process."
                        ),
                    )
                )
        return findings

    @functools.cached_property
    def _software(self) -> HiveProtocol | None:
        """Return the SOFTWARE hive, opened once for every ComHandler lookup."""
        return self.context.machine_hive("SOFTWARE")

    # A CLSID registering neither server is left out: it yields nothing to
    # hash, sign or classify, so the pipeline cannot assess it.
    def _com_server(self, clsid: str) -> str:
        """Return the image a ComHandler class loads: its DLL, else its local server."""
        software = self._software
        if software is None:
            return ""
        # The class id is text from the task file. Both lookups find it among
        # the subkeys of a CLSID key that is read once, where a key path built
        # from it would search the hive once per class a hostile file names.
        views = [(software, class_root) for class_root in MACHINE_CLASS_ROOTS]
        return self.registry.inproc_server(clsid, views) or self.registry.local_server(
            clsid, views[:1]
        )

    def _action_finding(
        self, task_name: str, value: str, description: str = ""
    ) -> Finding:
        """Build the finding for one task action, carrying the task's time evidence."""
        task_path = f"{TASKS_DIRECTORY}\\{task_name}"
        return self.make_finding(
            path=task_path,
            value=value,
            access=AccessLevel.SYSTEM,
            description=description,
            time_evidence=(
                FileWriteTime(path=task_path),
                *task_event_evidence(task_name),
            ),
        )
