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
from pyrsistencesniper.windows.registry import MACHINE_CLASS_ROOTS, HiveProtocol
from pyrsistencesniper.windows.timeline import EventLogTime

TASKS_DIRECTORY = r"Windows\System32\Tasks"
_MAX_TASK_FOLDER_DEPTH = 16
_MAX_TASK_FILES = 4096
_MAX_TASK_FILE_BYTES = 1 << 20

_TASK_CREATED_EVENT = 4698
_TASK_UPDATED_EVENT = 4702
_TASK_DELETED_EVENT = 4699
_TASK_REGISTERED_EVENT = 106
_TASK_REGISTRATION_UPDATED_EVENT = 140
_TASK_REGISTRATION_DELETED_EVENT = 141


def task_event_evidence(task_name: str) -> tuple[TimeEvidence, ...]:
    """Name the event log records of a task being registered, updated or deleted."""
    logged_name = f"\\{task_name}"
    return (
        EventLogTime(
            channel="Security",
            event_ids=(_TASK_CREATED_EVENT, _TASK_UPDATED_EVENT, _TASK_DELETED_EVENT),
            match_field="TaskName",
            match_value=logged_name,
        ),
        EventLogTime(
            channel="Microsoft-Windows-TaskScheduler/Operational",
            event_ids=(
                _TASK_REGISTERED_EVENT,
                _TASK_REGISTRATION_UPDATED_EVENT,
                _TASK_REGISTRATION_DELETED_EVENT,
            ),
            match_field="TaskName",
            match_value=logged_name,
        ),
    )


def _task_actions(document: bytes) -> tuple[list[str], list[str]]:
    """Return the Exec command lines and ComHandler class ids under a task's Actions."""
    task = fromstring(document)
    commands: list[str] = []
    for action in task.findall("{*}Actions/{*}Exec"):
        command = action.findtext("{*}Command", "")
        arguments = action.findtext("{*}Arguments", "")
        if command:
            commands.append(f"{command} {arguments}".strip() if arguments else command)
    class_ids = [
        action.findtext("{*}ClassId", "").strip()
        for action in task.findall("{*}Actions/{*}ComHandler")
    ]
    return commands, class_ids


@register_plugin
class ScheduledTaskFiles(WindowsPlugin):
    """Reports each task file's Exec commands and its ComHandler classes' servers."""

    definition = CheckDefinition(
        id="scheduled_task_files",
        technique="Scheduled Task (XML Files)",
        mitre_id="T1053.005",
        description=(
            "Scheduled task XML files under System32\\Tasks define the actions a task "
            "runs on its triggers: an Exec action starts a command line and a "
            "ComHandler action activates a COM class by its CLSID."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each Exec command and ComHandler server of the image's task files."""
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

    def _walk(self, directory: Path, depth: int) -> Iterator[Path]:
        """Yield the files of a task folder, then of its subfolders to the bound."""
        yield from self.filesystem.files(directory)
        subdirectories = self.filesystem.directories(directory)
        if depth < _MAX_TASK_FOLDER_DEPTH:
            for subdirectory in subdirectories:
                yield from self._walk(subdirectory, depth + 1)
        elif subdirectories:
            record_artifact_failure(
                self.definition.id,
                self.filesystem.image_relative(directory),
                f"task folders nested more than {_MAX_TASK_FOLDER_DEPTH} deep were "
                "left unread",
            )

    def _task_findings(self, task_file: Path, task_name: str) -> list[Finding]:
        """Report one file's commands and servers, recording a read or parse failure."""
        task_path = f"{TASKS_DIRECTORY}\\{task_name}"
        try:
            commands, class_ids = _task_actions(
                read_bounded(task_file, _MAX_TASK_FILE_BYTES)
            )
        except (OSError, ValueError, LookupError, ParseError) as error:
            record_artifact_failure(self.definition.id, task_path, error)
            return []
        actions = [(command, self.definition.description) for command in commands]
        for clsid in class_ids:
            server = self._com_server(clsid)
            if server:
                description = (
                    f"ComHandler action activating COM class {clsid} through its "
                    "registered COM server."
                )
                actions.append((server, description))
        time_evidence = (FileWriteTime(path=task_path), *task_event_evidence(task_name))
        return [
            self.make_finding(
                path=task_path,
                value=program,
                access=AccessLevel.SYSTEM,
                description=description,
                time_evidence=time_evidence,
            )
            for program, description in actions
        ]

    @functools.cached_property
    def _software(self) -> HiveProtocol | None:
        """Return the SOFTWARE hive, opened once for every ComHandler lookup."""
        return self.context.machine_hive("SOFTWARE")

    def _com_server(self, clsid: str) -> str:
        """Return a class's native DLL, else its local server, else its 32-bit DLL."""
        software = self._software
        if software is None:
            return ""
        native_classes, wow64_classes = MACHINE_CLASS_ROOTS
        native = (software, native_classes)
        wow64 = (software, wow64_classes)
        return (
            self.registry.inproc_server(clsid, [native])
            or self.registry.local_server(clsid, [native, wow64])
            or self.registry.inproc_server(clsid, [wow64])
        )
