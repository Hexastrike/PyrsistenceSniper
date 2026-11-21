"""Tests for the TaskCache consistency checks: ghost and hidden tasks (T1053.005)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckFailure,
    Finding,
    Severity,
)
from pyrsistencesniper.plugins.windows.T1053.task_cache import (
    GhostTask,
    HiddenScheduledTask,
)
from pyrsistencesniper.windows.registry import RegistryNode

from ...windows.conftest import link_directory
from .conftest import make_node, make_plugin, setup_keys, shipped_profile

# On a clean Windows 11 all 290 TaskCache\Tree keys that register a task carry an
# SD value. A fixture omitting it looks like the Tarrask deletion that
# hidden_scheduled_task reports, so every ghost fixture below supplies one.
_SECURITY_DESCRIPTOR = b"\x01\x00\x04\x80" + b"\x00" * 88

_TREE_SUBKEY = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree"
_TASKS_SUBKEY = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks"
_TREE_KEY = f"HKLM\\SOFTWARE\\{_TREE_SUBKEY}"
_TASKS_KEY = f"HKLM\\SOFTWARE\\{_TASKS_SUBKEY}"
_TASKS_DIRECTORY = r"Windows\System32\Tasks"

_NO_FILE = r"no task XML file under System32\Tasks"
_NO_TASKS_KEY = r"no TaskCache\Tasks key for its Id"
_DIRECTORY_NOT_COLLECTED = CheckFailure(
    check_id="ghost_task",
    artifact=_TASKS_DIRECTORY,
    error=(
        "directory is not in the collection, so no task was compared with its XML file"
    ),
)

# A task Windows itself ships under Microsoft\Windows, the folder the ghost_task
# allow rule covers.
_BUILTIN_TASK_FOLDERS = ("Microsoft", "Windows", ".NET Framework")
_BUILTIN_TASK_NAME = ".NET Framework NGEN v4.0.30319"
_BUILTIN_TASK_ID = "{7EA770C3-6028-45AC-8AB7-A986A54AD5B0}"


def _ghost_task(
    image_root: Path,
    tree_node: RegistryNode | None,
    tasks_node: RegistryNode | None = None,
) -> GhostTask:
    """Build a GhostTask over a hive answering only the TaskCache keys given."""
    plugin = make_plugin(GhostTask, image_root)
    setup_keys(plugin, _task_cache_keys(tree_node, tasks_node))
    return plugin


def _hidden_task(tmp_path: Path, tree_node: RegistryNode | None) -> HiddenScheduledTask:
    """Build a HiddenScheduledTask over a hive answering only TaskCache\\Tree."""
    plugin = make_plugin(HiddenScheduledTask, tmp_path)
    setup_keys(plugin, _task_cache_keys(tree_node, None))
    return plugin


def _task_cache_keys(
    tree_node: RegistryNode | None, tasks_node: RegistryNode | None
) -> dict[str, object]:
    """Map the two TaskCache key paths to the nodes a test wants answered."""
    keys: dict[str, object] = {}
    if tree_node is not None:
        keys[_TREE_SUBKEY] = tree_node
    if tasks_node is not None:
        keys[_TASKS_SUBKEY] = tasks_node
    return keys


def _tasks_directory(image_root: Path) -> Path:
    """Create and return the System32\\Tasks directory the ghost check reads."""
    tasks_directory = image_root / "Windows" / "System32" / "Tasks"
    tasks_directory.mkdir(parents=True)
    return tasks_directory


def _task_tree(task_name: str, **values: object) -> RegistryNode:
    """Build a TaskCache\\Tree holding one task key carrying the given values."""
    return make_node(
        name="Tree", children={task_name: make_node(name=task_name, values=values)}
    )


def _tasks_key(guid: str, **values: object) -> RegistryNode:
    """Build a TaskCache\\Tasks holding one GUID key carrying the given values."""
    return make_node(name="Tasks", children={guid: make_node(name=guid, values=values)})


def _nested(leaf: RegistryNode, *folders: str) -> RegistryNode:
    """Wrap a task key in the Tree folders that name it, outermost returned."""
    node = leaf
    for folder in reversed(folders):
        node = make_node(name=folder, children={node.name: node})
    return make_node(name="Tree", children={node.name: node})


# The resolution stage answers is_lolbin before the profile classifies; a raw
# plugin finding still carries None, which no not_lolbin rule matches.
def _severity(check_id: str, finding: Finding) -> Severity:
    """Classify a finding under one check's shipped rules, as a scan would."""
    resolved = replace(finding, is_lolbin=False)
    return shipped_profile().policy_for(check_id).classify(resolved)


def test_tree_key_without_a_task_file_is_reported(tmp_path: Path) -> None:
    """A TaskCache entry with no task file on disk is what schtasks cannot show."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-123}", SD=_SECURITY_DESCRIPTOR)

    (finding,) = _ghost_task(tmp_path, tree_node).run()

    assert finding.path == f"{_TREE_KEY}\\EvilTask"
    assert finding.value == "{GUID-123}"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == f"Scheduled task \\EvilTask has {_NO_FILE}."
    assert [evidence.match_value for evidence in finding.time_evidence] == [
        "\\EvilTask",
        "\\EvilTask",
    ]
    assert ledger.failures() == ()


def test_ghost_task_reads_the_taskcache_tree_key_and_no_other(tmp_path: Path) -> None:
    """A hive answering some other key path must yield nothing at all."""
    _tasks_directory(tmp_path)
    decoy_tree = _task_tree("EvilTask", Id="{GUID-DECOY}")
    plugin = make_plugin(GhostTask, tmp_path)
    setup_keys(plugin, {"Microsoft\\Windows NT\\CurrentVersion\\Schedule": decoy_tree})

    assert plugin.run() == []


def test_task_with_its_file_and_both_keys_is_not_reported(tmp_path: Path) -> None:
    """A task backed by its XML file is left unreported."""
    (_tasks_directory(tmp_path) / "LegitTask").write_text("<Task/>")
    tree_node = _task_tree("LegitTask", Id="{GUID-OK}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-OK}", Path="\\LegitTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_each_tree_key_without_a_file_is_its_own_finding(tmp_path: Path) -> None:
    """Two registry entries with no corresponding XML files produce two findings."""
    _tasks_directory(tmp_path)
    tree_node = make_node(
        name="Tree",
        children={
            name: make_node(
                name=name, values={"Id": task_id, "SD": _SECURITY_DESCRIPTOR}
            )
            for name, task_id in (("TaskA", "{GUID-A}"), ("TaskB", "{GUID-B}"))
        },
    )

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"{_TREE_KEY}\\TaskA", "{GUID-A}"),
        (f"{_TREE_KEY}\\TaskB", "{GUID-B}"),
    ]


def test_absolute_registry_path_cannot_escape_tasks_directory(tmp_path: Path) -> None:
    """A task whose Path value is an absolute host path is still reported."""
    _tasks_directory(tmp_path)
    decoy = tmp_path / "planted.xml"
    decoy.write_text("<Task/>")
    tree_node = _task_tree("Hidden", Id="{GUID-ESCAPE}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-ESCAPE}", Path=str(decoy))

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-ESCAPE}"]


def test_traversing_registry_path_cannot_escape_tasks_directory(
    tmp_path: Path,
) -> None:
    """A task whose Path value traverses out of Tasks is still reported."""
    _tasks_directory(tmp_path)
    (tmp_path / "Windows" / "System32" / "outside.xml").write_text("<Task/>")
    tree_node = _task_tree("Hidden", Id="{GUID-TRAVERSE}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-TRAVERSE}", Path=r"..\outside.xml")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-TRAVERSE}"]


def test_oversized_registry_path_does_not_kill_the_check(tmp_path: Path) -> None:
    """A task with a hostile oversized Path value is still reported."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Hidden", Id="{GUID-BIG}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-BIG}", Path="\\" + "A" * 40000)

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-BIG}"]


def test_nul_bearing_registry_path_does_not_kill_the_check(tmp_path: Path) -> None:
    """A task whose Path value embeds a NUL is still reported."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Hidden", Id="{GUID-NUL}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-NUL}", Path="evil\x00.job")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-NUL}"]


def test_task_file_the_scan_cannot_look_at_is_recorded_and_not_accused(
    tmp_path: Path,
) -> None:
    """A task whose XML will not open (WinError 1392) is recorded and left alone."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree(
        "TriStateTask", Id="{GUID-TRISTATE}", SD=_SECURITY_DESCRIPTOR
    )
    plugin = _ghost_task(tmp_path, tree_node)

    with patch.object(plugin.filesystem, "exists", return_value=None) as exists:
        findings = plugin.run()

    assert findings == []
    exists.assert_called_once_with(rf"{_TASKS_DIRECTORY}\TriStateTask")
    assert ledger.failures() == (
        CheckFailure(
            check_id="ghost_task",
            artifact=rf"{_TASKS_DIRECTORY}\TriStateTask",
            error="could not tell whether the task XML file exists",
        ),
    )


def test_task_name_ending_in_an_apostrophe_finds_its_file(tmp_path: Path) -> None:
    """An apostrophe is part of a file name, so the lookup keeps it."""
    (_tasks_directory(tmp_path) / "Sync 'Photos'").write_text("<Task/>")
    tree_node = _task_tree("Sync 'Photos'", Id="{GUID-QUOTE}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-QUOTE}", Path="\\Sync 'Photos'")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == ()


def test_task_name_the_image_lookup_would_alter_is_recorded_and_not_accused(
    tmp_path: Path,
) -> None:
    """A name ending in a space is trimmed by the lookup, so its file is not judged."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Sync ", Id="{GUID-SPACE}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-SPACE}", Path="\\Sync ")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="ghost_task",
            artifact=rf"{_TASKS_DIRECTORY}\Sync ",
            error="could not tell whether the task XML file exists",
        ),
    )


def test_task_below_a_link_out_of_the_image_is_recorded_and_not_accused(
    tmp_path: Path,
) -> None:
    """A task file behind a link out of the image is recorded and yields no finding."""
    image = tmp_path / "image"
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    link_directory(_tasks_directory(image) / "Linked", host_folder)
    leaf = make_node(
        name="Task", values={"Id": "{GUID-LINKED}", "SD": _SECURITY_DESCRIPTOR}
    )

    findings = _ghost_task(image, _nested(leaf, "Linked")).run()

    assert findings == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="ghost_task",
            artifact=rf"{_TASKS_DIRECTORY}\Linked\Task",
            error="could not tell whether the task XML file exists",
        ),
    )


def test_tasks_directory_linking_out_of_the_image_accuses_no_task(
    tmp_path: Path,
) -> None:
    """A Tasks directory that links out of the image is recorded as not collected."""
    image = tmp_path / "image"
    (image / "Windows" / "System32").mkdir(parents=True)
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    link_directory(image / "Windows" / "System32" / "Tasks", host_folder)
    tree_node = _task_tree("AnyTask", Id="{GUID-ANY}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-ANY}", Path="\\AnyTask")

    assert _ghost_task(image, tree_node, tasks_node).run() == []
    assert ledger.failures() == (_DIRECTORY_NOT_COLLECTED,)


def test_unreadable_tasks_directory_skips_only_the_file_comparison(
    tmp_path: Path,
) -> None:
    """A directory that cannot be read is recorded and the keys are still compared."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("HalfTask", Id="{GUID-HALF}", SD=_SECURITY_DESCRIPTOR)
    plugin = _ghost_task(tmp_path, tree_node, make_node(name="Tasks"))

    with patch(
        "pyrsistencesniper.plugins.windows.T1053.task_cache.safe_is_dir",
        return_value=None,
    ):
        (finding,) = plugin.run()

    assert finding.description == f"Scheduled task \\HalfTask has {_NO_TASKS_KEY}."
    assert ledger.failures() == (_DIRECTORY_NOT_COLLECTED,)


def test_hive_only_collection_reports_a_tasks_key_no_tree_key_registers(
    tmp_path: Path,
) -> None:
    """Without a Tasks directory the two registry halves are still compared."""
    tasks_node = _tasks_key("{GUID-ORPHAN}", Path="\\EvilTask")

    findings = _ghost_task(tmp_path, make_node(name="Tree"), tasks_node).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"{_TASKS_KEY}\\{{GUID-ORPHAN}}", "{GUID-ORPHAN}")
    ]
    assert ledger.failures() == (_DIRECTORY_NOT_COLLECTED,)


def test_hive_only_collection_reports_a_tree_key_without_its_tasks_key(
    tmp_path: Path,
) -> None:
    """A missing directory removes the file anomaly and keeps the registry one."""
    tree_node = _task_tree("EvilTask", Id="{GUID-HALF}", SD=_SECURITY_DESCRIPTOR)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert finding.value == "{GUID-HALF}"
    assert finding.description == f"Scheduled task \\EvilTask has {_NO_TASKS_KEY}."


def test_hive_only_collection_does_not_accuse_a_consistent_task(tmp_path: Path) -> None:
    """A task whose keys agree is left alone when no task file was collected."""
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-SYNC}", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == (_DIRECTORY_NOT_COLLECTED,)


def test_hive_scanned_on_its_own_loses_no_coverage_to_the_missing_directory(
    tmp_path: Path,
) -> None:
    """A standalone hive is compared by its keys and records no failure."""
    tree_node = _task_tree("EvilTask", Id="{GUID-HALF}", SD=_SECURITY_DESCRIPTOR)
    plugin = make_plugin(GhostTask, tmp_path, standalone=True)
    setup_keys(plugin, _task_cache_keys(tree_node, make_node(name="Tasks")))

    (finding,) = plugin.run()

    assert finding.description == f"Scheduled task \\EvilTask has {_NO_TASKS_KEY}."
    assert ledger.failures() == ()


def _fully_registered_task(
    tmp_path: Path,
    *,
    tree_values: dict[str, object],
    with_tasks_key: bool = True,
) -> tuple[RegistryNode, RegistryNode]:
    """Build one task registered in all three places, varying only its Tree values."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")

    tree_node = make_node(
        name="Tree",
        children={"SyncTask": make_node(name="SyncTask", values=tree_values)},
    )
    guid_node = make_node(name="{GUID-SYNC}", values={"Path": "\\SyncTask"})
    tasks_node = make_node(
        name="Tasks",
        children={"{GUID-SYNC}": guid_node} if with_tasks_key else {},
    )
    return tree_node, tasks_node


def test_tree_entry_without_a_tasks_key_is_reported(tmp_path: Path) -> None:
    """A Tree Id no Tasks key answers for is a half-deleted or half-planted task."""
    tree_node, tasks_node = _fully_registered_task(
        tmp_path,
        tree_values={"Id": "{GUID-SYNC}", "Index": 3, "SD": _SECURITY_DESCRIPTOR},
        with_tasks_key=False,
    )

    (finding,) = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert finding.value == "{GUID-SYNC}"
    assert finding.description == f"Scheduled task \\SyncTask has {_NO_TASKS_KEY}."


def test_missing_tasks_subtree_does_not_accuse_every_tree_entry(
    tmp_path: Path,
) -> None:
    """With no Tasks subtree loaded, a task backed by its XML file stays quiet."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", SD=_SECURITY_DESCRIPTOR)

    # With no TaskCache\Tasks tree the on-disk path falls back to the task name,
    # which is how a task backed by its XML file stays quiet here.
    assert _ghost_task(tmp_path, tree_node).run() == []


def test_one_finding_per_tree_entry_however_many_anomalies(tmp_path: Path) -> None:
    """All 32 built-in ghost tasks have both anomalies; a row each would double them."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-ALL}", SD=_SECURITY_DESCRIPTOR)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert finding.description == (
        f"Scheduled task \\EvilTask has {_NO_FILE}; {_NO_TASKS_KEY}."
    )


def test_tasks_key_with_no_tree_entry_is_reported(tmp_path: Path) -> None:
    """A Tasks GUID that no Tree key registers is reported from the Tasks key."""
    _tasks_directory(tmp_path)
    tasks_node = _tasks_key(
        "{GUID-ORPHAN}",
        Path="\\EvilTask",
        Actions=b"\x03\x00",
        Triggers=b"\x15\x00",
    )

    (finding,) = _ghost_task(tmp_path, make_node(name="Tree"), tasks_node).run()

    assert finding.path == f"{_TASKS_KEY}\\{{GUID-ORPHAN}}"
    assert finding.value == "{GUID-ORPHAN}"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        "Scheduled task \\EvilTask has no TaskCache\\Tree key registering its GUID."
    )


def test_tasks_key_registered_by_a_tree_entry_is_not_reported(tmp_path: Path) -> None:
    """All 258 Tasks GUIDs on a clean host have a Tree key, matched case-blind."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{guid-sync}", SD=_SECURITY_DESCRIPTOR)
    tasks_node = _tasks_key("{GUID-SYNC}", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_nested_task_folders_are_walked(tmp_path: Path) -> None:
    """Built-in tasks sit two folders deep, so the Tree walk must recurse."""
    _tasks_directory(tmp_path)
    leaf = make_node(
        name="AitAgent", values={"Id": "{GUID-NESTED}", "SD": _SECURITY_DESCRIPTOR}
    )
    tree_node = _nested(leaf, "Microsoft", "Windows", "Application Experience")

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [finding.path for finding in findings] == [
        f"{_TREE_KEY}\\Microsoft\\Windows\\Application Experience\\AitAgent"
    ]


def test_task_id_stored_as_binary_is_reported_as_hex_text(tmp_path: Path) -> None:
    """An Id stored as binary reaches the report as hex text."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("OddTask", Id=b"\x7b\x41\x7d", SD=_SECURITY_DESCRIPTOR)

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [finding.value for finding in findings] == ["7b 41 7d"]


def test_deleted_security_descriptor_is_not_a_ghost_task_finding(
    tmp_path: Path,
) -> None:
    """Under ghost_task's folder allowlist a Tarrask SD deletion classified INFO."""
    tree_node, tasks_node = _fully_registered_task(
        tmp_path, tree_values={"Id": "{GUID-SYNC}", "Index": 3}
    )

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_builtin_windows_ghost_tasks_are_allowed_by_the_shipped_profile(
    tmp_path: Path,
) -> None:
    """Removing this allow rule once produced 32 false positives on a clean Win 11."""
    _tasks_directory(tmp_path)
    leaf = make_node(
        name="AitAgent", values={"Id": "{GUID-BUILTIN}", "SD": _SECURITY_DESCRIPTOR}
    )
    tree_node = _nested(leaf, "Microsoft", "Windows", "Application Experience")

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert _severity("ghost_task", finding) is Severity.INFO


def test_ghost_task_outside_the_builtin_folders_is_reported_at_medium(
    tmp_path: Path,
) -> None:
    """The control for the rule above: an attacker's own folder is not suppressed."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-EVIL}", SD=_SECURITY_DESCRIPTOR)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert _severity("ghost_task", finding) is Severity.MEDIUM


def test_absent_taskcache_tree_reports_nothing(tmp_path: Path) -> None:
    """An image whose SOFTWARE hive has no TaskCache at all yields no findings."""
    assert _ghost_task(tmp_path, None).run() == []
    assert ledger.failures() == ()


def _hidden_builtin_task(**tree_values: object) -> RegistryNode:
    """Build the live Microsoft\\Windows task the measurement was taken against."""
    leaf = make_node(
        name=_BUILTIN_TASK_NAME, values={"Id": _BUILTIN_TASK_ID, **tree_values}
    )
    return _nested(leaf, *_BUILTIN_TASK_FOLDERS)


def test_deleted_security_descriptor_is_reported(tmp_path: Path) -> None:
    """Tarrask hides a live task by deleting the SD value off its Tree key."""
    (finding,) = _hidden_task(tmp_path, _hidden_builtin_task(Index=3)).run()

    assert finding.path == (
        f"{_TREE_KEY}\\Microsoft\\Windows\\.NET Framework"
        "\\.NET Framework NGEN v4.0.30319"
    )
    assert finding.value == _BUILTIN_TASK_ID
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        "Scheduled task \\Microsoft\\Windows\\.NET Framework"
        "\\.NET Framework NGEN v4.0.30319 has no SD value on its TaskCache\\Tree "
        "key, which hides the task from schtasks.exe and the Task Scheduler UI "
        "while it keeps running."
    )


def test_empty_security_descriptor_is_reported(tmp_path: Path) -> None:
    """Emptying the SD value hides the task just as deleting it does."""
    findings = _hidden_task(tmp_path, _hidden_builtin_task(Index=3, SD=b"")).run()

    assert [finding.value for finding in findings] == [_BUILTIN_TASK_ID]


def test_task_with_its_security_descriptor_is_not_reported(tmp_path: Path) -> None:
    """The control: every one of the 290 Tree keys on a clean host keeps its SD."""
    tree_node = _hidden_builtin_task(Index=3, SD=_SECURITY_DESCRIPTOR)

    assert _hidden_task(tmp_path, tree_node).run() == []


def test_unreadable_security_descriptor_type_is_not_called_a_deletion(
    tmp_path: Path,
) -> None:
    """An SD the hive parser hands back as an int still counts as present."""
    assert _hidden_task(tmp_path, _hidden_builtin_task(Index=3, SD=1)).run() == []


def test_hidden_task_under_microsoft_windows_is_reported_at_medium(
    tmp_path: Path,
) -> None:
    """Measured live: INFO as a ghost_task finding, MEDIUM under its own check id."""
    (finding,) = _hidden_task(tmp_path, _hidden_builtin_task(Index=3)).run()

    assert _severity("hidden_scheduled_task", finding) is Severity.MEDIUM
    assert _severity("ghost_task", finding) is Severity.INFO


def test_hidden_task_needs_no_tasks_directory_on_the_image(tmp_path: Path) -> None:
    """The check reads the hive alone, so a standalone hive is still examined."""
    assert not (tmp_path / "Windows" / "System32" / "Tasks").exists()

    findings = _hidden_task(tmp_path, _hidden_builtin_task(Index=3)).run()

    assert [finding.value for finding in findings] == [_BUILTIN_TASK_ID]
    assert ledger.failures() == ()


def test_hidden_task_check_reads_the_taskcache_tree_key_and_no_other(
    tmp_path: Path,
) -> None:
    """A hive answering only some other key path must yield nothing at all."""
    decoy_tree = _task_tree("EvilTask", Id="{GUID-DECOY}")
    plugin = make_plugin(HiddenScheduledTask, tmp_path)
    setup_keys(plugin, {_TASKS_SUBKEY: decoy_tree})

    assert plugin.run() == []


def test_hidden_task_check_walks_nested_folders(tmp_path: Path) -> None:
    """A task hidden three folders deep is found by the same recursive walk."""
    leaf = make_node(name="AitAgent", values={"Id": "{GUID-NESTED}"})
    tree_node = _nested(leaf, "Microsoft", "Windows", "Application Experience")

    findings = _hidden_task(tmp_path, tree_node).run()

    assert [finding.path for finding in findings] == [
        f"{_TREE_KEY}\\Microsoft\\Windows\\Application Experience\\AitAgent"
    ]


def test_hidden_task_check_ignores_folder_keys_that_register_no_task(
    tmp_path: Path,
) -> None:
    """Tree folder keys carry no Id and no SD, and yield no finding."""
    leaf = make_node(
        name="AitAgent", values={"Id": "{GUID-FOLDER}", "SD": _SECURITY_DESCRIPTOR}
    )
    tree_node = _nested(leaf, "Microsoft", "Windows", "Application Experience")

    assert _hidden_task(tmp_path, tree_node).run() == []


def test_hidden_task_check_reports_nothing_without_a_taskcache_tree(
    tmp_path: Path,
) -> None:
    """An image whose SOFTWARE hive has no TaskCache at all yields no findings."""
    assert _hidden_task(tmp_path, None).run() == []
