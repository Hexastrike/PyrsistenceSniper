"""Detect scheduled tasks whose TaskCache keys disagree or hide them (T1053.005)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PureWindowsPath

from pyrsistencesniper.core.filesystem import safe_is_dir
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.plugins.windows.T1053.scheduled_task_files import (
    TASKS_DIRECTORY,
    task_event_evidence,
)
from pyrsistencesniper.windows.paths import (
    image_relative_path,
    is_representable_windows_path,
)
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_SOFTWARE_HIVE = "SOFTWARE"
_TASK_CACHE_KEY = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
_TREE_KEY = f"{_TASK_CACHE_KEY}\\Tree"
_TASKS_KEY = f"{_TASK_CACHE_KEY}\\Tasks"
_TREE_REPORT_KEY = f"HKLM\\{_SOFTWARE_HIVE}\\{_TREE_KEY}"
_TASKS_REPORT_KEY = f"HKLM\\{_SOFTWARE_HIVE}\\{_TASKS_KEY}"


@dataclass(frozen=True, slots=True)
class _TreeEntry:
    """A TaskCache\\Tree key that registers a task, read from the hive."""

    report_key: str
    task_path: str
    task_id: str
    tasks_key_name: str
    has_security_descriptor: bool


def _tree_entries(
    folder: RegistryNode,
    folder_report_key: str = _TREE_REPORT_KEY,
    folder_task_path: str = "",
) -> Iterator[_TreeEntry]:
    """Yield every key below a TaskCache\\Tree folder that registers a task."""
    for name, key in folder.children():
        report_key = f"{folder_report_key}\\{name}"
        task_path = f"{folder_task_path}\\{name}" if folder_task_path else name
        stored_id = key.get("Id")
        if stored_id is not None:
            task_id = registry_value_to_str(stored_id) or ""
            descriptor = key.get("SD")
            yield _TreeEntry(
                report_key=report_key,
                task_path=task_path,
                task_id=task_id,
                tasks_key_name=stored_id if isinstance(stored_id, str) else task_id,
                has_security_descriptor=descriptor not in (None, b"", "", []),
            )
        yield from _tree_entries(key, report_key, task_path)


def _relative_task_path(task_path: str) -> PureWindowsPath:
    """Return a task path relative to System32\\Tasks, leading separators dropped."""
    return PureWindowsPath(task_path.replace("/", "\\").lstrip("\\"))


def _task_path(task_key: RegistryNode | None, fallback: str) -> str:
    """Return the task path a TaskCache\\Tasks key's Path names, else the fallback."""
    recorded = None if task_key is None else task_key.get("Path")
    if isinstance(recorded, str) and _relative_task_path(recorded).parts:
        return recorded.lstrip("\\")
    return fallback


def _task_file_path(task_path: str) -> str | None:
    """Return the image path of a task's XML file, None for an impossible one."""
    relative = _relative_task_path(task_path)
    if relative.drive or ".." in relative.parts:
        return None
    file_path = f"{TASKS_DIRECTORY}\\{relative}"
    return file_path if is_representable_windows_path(file_path) else None


class _TaskCacheCheck(WindowsPlugin):
    """Base for the checks that report a scheduled task by one of its TaskCache keys."""

    def _task_finding(
        self, report_key: str, task_id: str, task_path: str, anomalies: list[str]
    ) -> Finding:
        """Report a TaskCache key of a task, described by the anomalies found on it."""
        return self.make_finding(
            path=report_key,
            value=task_id,
            access=AccessLevel.SYSTEM,
            description=f"Scheduled task \\{task_path} has {'; '.join(anomalies)}.",
            command="",
            time_evidence=task_event_evidence(task_path),
        )


@register_plugin
class GhostTask(_TaskCacheCheck):
    """Reports TaskCache keys that lack another part of their task's registration."""

    definition = CheckDefinition(
        id="ghost_task",
        technique="Ghost Scheduled Task",
        mitre_id="T1053.005",
        description=(
            "The Task Scheduler registers a task in three places: a TaskCache\\Tree "
            "key, a TaskCache\\Tasks key and an XML file under System32\\Tasks. A "
            "task with a Tree key and no XML file keeps running while schtasks.exe "
            "and the Task Scheduler UI lack the definition that says what it does, "
            "and a Tree or Tasks key missing its counterpart is the residue of a "
            "partially planted or partially deleted task."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every TaskCache key whose task lacks its XML file or another key."""
        tree = self.context.machine_key(_SOFTWARE_HIVE, _TREE_KEY)
        if tree is None:
            return []
        tasks = self.context.machine_key(_SOFTWARE_HIVE, _TASKS_KEY)
        files_collected = self._task_files_collected()
        entries = list(_tree_entries(tree))
        findings = [
            finding
            for entry in entries
            if (finding := self._tree_finding(entry, tasks, files_collected))
        ]
        if tasks is not None:
            findings.extend(self._unregistered_task_findings(tasks, entries))
        return findings

    def _task_files_collected(self) -> bool:
        """Report whether the image holds the Tasks directory, a lost one recorded."""
        tasks_directory = self.filesystem.resolve(TASKS_DIRECTORY)
        if tasks_directory is not None and safe_is_dir(tasks_directory):
            return True
        if not self.context.standalone:
            record_artifact_failure(
                self.definition.id,
                TASKS_DIRECTORY,
                "directory is missing from the collection or unreadable, so no task "
                "was compared with its XML file",
            )
        return False

    def _tree_finding(
        self, entry: _TreeEntry, tasks: RegistryNode | None, files_collected: bool
    ) -> Finding | None:
        """Report a task key of TaskCache\\Tree that lacks its XML file or Tasks key."""
        task_key = None if tasks is None else tasks.child(entry.tasks_key_name)
        anomalies: list[str] = []
        if files_collected and self._lacks_task_file(
            _task_path(task_key, entry.task_path)
        ):
            anomalies.append("no task XML file under System32\\Tasks")
        if tasks is not None and task_key is None:
            anomalies.append("no TaskCache\\Tasks key for its Id")
        if not anomalies:
            return None
        return self._task_finding(
            entry.report_key, entry.task_id, entry.task_path, anomalies
        )

    def _lacks_task_file(self, task_path: str) -> bool:
        """Report whether the image lacks a task's XML file, recording when unknown."""
        file_path = _task_file_path(task_path)
        if file_path is None:
            return True
        lookup_keeps_name = image_relative_path(file_path) == file_path
        present = self.filesystem.exists(file_path) if lookup_keeps_name else None
        if present is None:
            record_artifact_failure(
                self.definition.id,
                file_path,
                "could not tell whether the task XML file exists",
            )
        return present is False

    def _unregistered_task_findings(
        self, tasks: RegistryNode, entries: list[_TreeEntry]
    ) -> list[Finding]:
        """Report the TaskCache\\Tasks keys whose Id no TaskCache\\Tree key names."""
        registered = {tasks.child(entry.tasks_key_name) for entry in entries}
        return [
            self._task_finding(
                f"{_TASKS_REPORT_KEY}\\{task_id}",
                task_id,
                _task_path(task_key, task_id),
                ["no TaskCache\\Tree key registering its GUID"],
            )
            for task_id, task_key in tasks.children()
            if task_key not in registered
        ]


@register_plugin
class HiddenScheduledTask(_TaskCacheCheck):
    """Reports TaskCache\\Tree task keys whose security descriptor has been deleted."""

    definition = CheckDefinition(
        id="hidden_scheduled_task",
        technique="Hidden Scheduled Task",
        mitre_id="T1053.005",
        description=(
            "Deleting the SD value from a task's TaskCache\\Tree key, as the Tarrask "
            "malware does, hides a live scheduled task: it keeps its XML file, its "
            "triggers and its execution, but schtasks.exe and the Task Scheduler UI "
            "stop listing it. Every Tree key that registers a task carries an SD, so "
            "an absent or empty one was deleted."
        ),
        references=(
            "https://www.microsoft.com/en-us/security/blog/2022/04/12/"
            "tarrask-malware-uses-scheduled-task-defense-evasion/",
        ),
    )

    def run(self) -> list[Finding]:
        """Report every task key of TaskCache\\Tree whose SD is absent or empty."""
        tree = self.context.machine_key(_SOFTWARE_HIVE, _TREE_KEY)
        if tree is None:
            return []
        return [
            self._task_finding(
                entry.report_key,
                entry.task_id,
                entry.task_path,
                [
                    "no security descriptor on its TaskCache\\Tree key, which hides "
                    "the task from schtasks.exe and the Task Scheduler UI while it "
                    "keeps running"
                ],
            )
            for entry in _tree_entries(tree)
            if not entry.has_security_descriptor
        ]
