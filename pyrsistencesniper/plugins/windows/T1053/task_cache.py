"""Detect scheduled tasks whose TaskCache registrations disagree with each other."""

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

_TASK_CACHE_TREE = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
_TASK_CACHE_TASKS = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks"

_NO_TASK_FILE = "no task XML file under System32\\Tasks"
_NO_SECURITY_DESCRIPTOR = (
    "no SD value on its TaskCache\\Tree key, which hides the task from "
    "schtasks.exe and the Task Scheduler UI while it keeps running"
)
_NO_TASKS_ENTRY = "no TaskCache\\Tasks key for its Id"
_NO_TREE_ENTRY = "no TaskCache\\Tree key registering its GUID"

_TARRASK_REFERENCE = (
    "https://www.microsoft.com/en-us/security/blog/2022/04/12/"
    "tarrask-malware-uses-scheduled-task-defense-evasion/"
)


@dataclass(frozen=True, slots=True)
class _TreeEntry:
    """One TaskCache\\Tree key that registers a task, as read from the hive."""

    registry_path: str
    task_path: str
    task_id: str
    has_security_descriptor: bool


def _tree_entries(
    node: RegistryNode, registry_path: str = _TASK_CACHE_TREE, task_folder: str = ""
) -> Iterator[_TreeEntry]:
    """Yield every key below TaskCache\\Tree that registers a task, folders walked."""
    for subkey_name, child in node.children():
        child_registry_path = f"{registry_path}\\{subkey_name}"
        task_path = f"{task_folder}\\{subkey_name}" if task_folder else subkey_name
        task_id = child.get("Id")
        if task_id is not None:
            yield _TreeEntry(
                registry_path=child_registry_path,
                task_path=task_path,
                task_id=registry_value_to_str(task_id) or "",
                has_security_descriptor=bool(child.get("SD")),
            )
        yield from _tree_entries(child, child_registry_path, task_path)


def _describe(task_path: str, anomalies: list[str]) -> str:
    """Render the inconsistencies found for one task as the report's description."""
    return f"Scheduled task \\{task_path} has {'; '.join(anomalies)}."


# The name comes from the registry and is attacker controlled. One that is
# absolute or climbs out of the Tasks directory names no task file there, so it
# is refused on its text and never looked for on the analyst's own filesystem.
def _task_file_path(task_name: str) -> str | None:
    """Return the image path of a task's XML file, or None if the name leaves Tasks."""
    relative = PureWindowsPath(task_name.replace("/", "\\").lstrip("\\"))
    if relative.drive or relative.is_absolute() or ".." in relative.parts:
        return None
    image_path = f"{TASKS_DIRECTORY}\\{relative}"
    return image_path if is_representable_windows_path(image_path) else None


def _disk_task_name(guid_node: RegistryNode | None, fallback: str) -> str:
    """Return the name a task's file is stored under, from its TaskCache\\Tasks key."""
    path_value = guid_node.get("Path") if guid_node is not None else None
    if path_value and isinstance(path_value, str):
        return path_value.lstrip("\\")
    return fallback


# The ghost_task allow rule in windows/profile.yaml covering the
# Microsoft\Windows and Microsoft\OneCore task folders is load-bearing: removing
# it once produced 32 false positives on a clean, fully patched Windows 11.
@register_plugin
class GhostTask(WindowsPlugin):
    """Flags TaskCache entries that disagree with the task's other registrations."""

    definition = CheckDefinition(
        id="ghost_task",
        technique="Ghost Scheduled Task",
        mitre_id="T1053.005",
        description=(
            "A scheduled task registers itself three times: a TaskCache\\Tree key, a "
            "TaskCache\\Tasks key and an XML file under System32\\Tasks. A Tree key "
            "with no XML file keeps running while schtasks.exe and the Task Scheduler "
            "UI cannot show what it does, and a Tree or Tasks key missing its "
            "counterpart is the residue of a partially planted or partially deleted "
            "task."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every TaskCache entry that disagrees with its own other halves."""
        tree = self.context.machine_key("SOFTWARE", _TASK_CACHE_TREE)
        if tree is None:
            return []

        tasks_tree = self.context.machine_key("SOFTWARE", _TASK_CACHE_TASKS)
        files_collected = self._task_files_collected()
        tree_entries = list(_tree_entries(tree))

        findings = [
            finding
            for entry in tree_entries
            if (finding := self._tree_finding(entry, tasks_tree, files_collected))
        ]
        findings.extend(self._unregistered_task_findings(tasks_tree, tree_entries))
        return findings

    # Without the directory every task would look like a ghost. Only the file
    # comparison is given up, so a collection of hives alone is still compared
    # key against key. A hive scanned on its own never had the directory, so
    # there its absence is not coverage the scan lost.
    def _task_files_collected(self) -> bool:
        """Report whether the image holds the Tasks directory, recording when not."""
        tasks_root = self.filesystem.resolve(TASKS_DIRECTORY)
        if tasks_root is not None and safe_is_dir(tasks_root):
            return True
        if not self.context.standalone:
            record_artifact_failure(
                self.definition.id,
                TASKS_DIRECTORY,
                "directory is not in the collection, so no task was compared with "
                "its XML file",
            )
        return False

    def _tree_finding(
        self, entry: _TreeEntry, tasks_tree: RegistryNode | None, files_collected: bool
    ) -> Finding | None:
        """Build one finding naming every inconsistency this Tree entry carries."""
        guid_node = tasks_tree.child(entry.task_id) if tasks_tree is not None else None

        anomalies: list[str] = []
        if files_collected and self._lacks_task_file(
            _disk_task_name(guid_node, entry.task_path)
        ):
            anomalies.append(_NO_TASK_FILE)
        # A Tasks subtree the scan never loaded says nothing about any single Id.
        if tasks_tree is not None and guid_node is None:
            anomalies.append(_NO_TASKS_ENTRY)
        if not anomalies:
            return None

        return self.make_finding(
            path=f"HKLM\\SOFTWARE\\{entry.registry_path}",
            value=entry.task_id,
            access=AccessLevel.SYSTEM,
            description=_describe(entry.task_path, anomalies),
            time_evidence=task_event_evidence(entry.task_path),
        )

    # A task file the scan could not look at is recorded as lost coverage and
    # the task is left unaccused. That includes a name the image lookup would
    # alter, since it trims spaces and double quotes off the ends of a path
    # and would look for another file.
    def _lacks_task_file(self, task_name: str) -> bool:
        """Report whether a task is known to have no XML file under Tasks."""
        image_path = _task_file_path(task_name)
        if image_path is None:
            return True
        addressable = image_relative_path(image_path) == image_path
        present = self.filesystem.exists(image_path) if addressable else None
        if present is None:
            record_artifact_failure(
                self.definition.id,
                image_path,
                "could not tell whether the task XML file exists",
            )
        return present is False

    def _unregistered_task_findings(
        self, tasks_tree: RegistryNode | None, tree_entries: list[_TreeEntry]
    ) -> list[Finding]:
        """Report TaskCache\\Tasks GUIDs that no TaskCache\\Tree key registers."""
        if tasks_tree is None:
            return []

        registered_ids = {entry.task_id.lower() for entry in tree_entries}
        findings: list[Finding] = []
        for guid_name, guid_node in tasks_tree.children():
            if guid_name.lower() in registered_ids:
                continue
            task_path = _disk_task_name(guid_node, guid_name)
            findings.append(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{_TASK_CACHE_TASKS}\\{guid_name}",
                    value=guid_name,
                    access=AccessLevel.SYSTEM,
                    description=_describe(task_path, [_NO_TREE_ENTRY]),
                    time_evidence=task_event_evidence(task_path),
                )
            )
        return findings


@register_plugin
class HiddenScheduledTask(WindowsPlugin):
    """Flags TaskCache\\Tree keys whose security descriptor has been deleted."""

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
        references=(_TARRASK_REFERENCE,),
    )

    def run(self) -> list[Finding]:
        """Report every TaskCache\\Tree key that registers a task but has no SD."""
        tree = self.context.machine_key("SOFTWARE", _TASK_CACHE_TREE)
        if tree is None:
            return []

        return [
            self.make_finding(
                path=f"HKLM\\SOFTWARE\\{entry.registry_path}",
                value=entry.task_id,
                access=AccessLevel.SYSTEM,
                description=_describe(entry.task_path, [_NO_SECURITY_DESCRIPTOR]),
                time_evidence=task_event_evidence(entry.task_path),
            )
            for entry in _tree_entries(tree)
            if not entry.has_security_descriptor
        ]
