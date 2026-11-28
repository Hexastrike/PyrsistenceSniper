"""Tests for the ghost and hidden scheduled task checks of TaskCache (T1053.005)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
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
from pyrsistencesniper.windows.resolver import WindowsResolver

from ...conftest import link_directory
from .conftest import make_node, make_plugin, setup_keys, shipped_profile

_VISIBLE_TASK_SD = b"\x01\x00\x04\x80" + b"\x00" * 88

_TASK_CACHE_KEY = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
_TREE_KEY = f"{_TASK_CACHE_KEY}\\Tree"
_TASKS_KEY = f"{_TASK_CACHE_KEY}\\Tasks"
_TREE_REPORT_KEY = f"HKLM\\SOFTWARE\\{_TREE_KEY}"
_TASKS_REPORT_KEY = f"HKLM\\SOFTWARE\\{_TASKS_KEY}"
_TASKS_DIRECTORY_PARTS = ("Windows", "System32", "Tasks")
_TASKS_DIRECTORY = "\\".join(_TASKS_DIRECTORY_PARTS)

_NO_TASKS_ENTRY = r"no TaskCache\Tasks key for its Id"
_NO_TREE_ENTRY = r"no TaskCache\Tree key registering its GUID"
_TASKS_DIRECTORY_LOST = CheckFailure(
    check_id="ghost_task",
    artifact=_TASKS_DIRECTORY,
    error=(
        "directory is missing from the collection or unreadable, so no task was "
        "compared with its XML file"
    ),
)

_BUILTIN_TASK_FOLDERS = ("Microsoft", "Windows", ".NET Framework")
_BUILTIN_TASK_NAME = ".NET Framework NGEN v4.0.30319"
_BUILTIN_TASK_PATH = "\\".join((*_BUILTIN_TASK_FOLDERS, _BUILTIN_TASK_NAME))
_BUILTIN_TASK_ID = "{7EA770C3-6028-45AC-8AB7-A986A54AD5B0}"

_AIT_AGENT_FOLDERS = ("Microsoft", "Windows", "Application Experience")
_AIT_AGENT_NAME = "AitAgent"
_AIT_AGENT_REPORT_KEY = "\\".join(
    (_TREE_REPORT_KEY, *_AIT_AGENT_FOLDERS, _AIT_AGENT_NAME)
)

_TASKS_VALUES_NAMING_NO_TASK = (
    pytest.param({"Path": "\\"}, id="backslash"),
    pytest.param({"Path": "/"}, id="slash"),
    pytest.param({"Path": "."}, id="dot"),
    pytest.param({"Path": "\\.\\"}, id="dot between backslashes"),
    pytest.param({"Path": "/\\"}, id="slash and backslash"),
    pytest.param({"Path": b"\\\x00"}, id="binary"),
    pytest.param({}, id="absent"),
)


def _ghost_task(
    image_root: Path,
    tree_node: RegistryNode | None,
    tasks_node: RegistryNode | None = None,
) -> GhostTask:
    """Build a GhostTask over a hive answering only the TaskCache keys given."""
    plugin = make_plugin(GhostTask, image_root)
    setup_keys(plugin, _task_cache_keys(tree_node, tasks_node))
    return plugin


def _hidden_task(
    image_root: Path, tree_node: RegistryNode | None
) -> HiddenScheduledTask:
    """Build a HiddenScheduledTask over a hive answering only TaskCache\\Tree."""
    plugin = make_plugin(HiddenScheduledTask, image_root)
    setup_keys(plugin, _task_cache_keys(tree_node, None))
    return plugin


def _task_cache_keys(
    tree_node: RegistryNode | None, tasks_node: RegistryNode | None
) -> dict[str, object]:
    """Map the two TaskCache key paths to the nodes a test wants answered."""
    keys: dict[str, object] = {}
    if tree_node is not None:
        keys[_TREE_KEY] = tree_node
    if tasks_node is not None:
        keys[_TASKS_KEY] = tasks_node
    return keys


def _tasks_directory(image_root: Path) -> Path:
    """Create and return the System32\\Tasks directory the ghost check reads."""
    tasks_directory = image_root.joinpath(*_TASKS_DIRECTORY_PARTS)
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
    """Wrap a task key in the Tree folders that name it, returning the Tree key."""
    node = leaf
    for folder in reversed(folders):
        node = make_node(name=folder, children={node.name: node})
    return make_node(name="Tree", children={node.name: node})


def _builtin_task_tree(**tree_values: object) -> RegistryNode:
    """Build a TaskCache\\Tree holding the built-in NGEN task key with these values."""
    leaf = make_node(
        name=_BUILTIN_TASK_NAME,
        values={"Id": _BUILTIN_TASK_ID, "Index": 3, **tree_values},
    )
    return _nested(leaf, *_BUILTIN_TASK_FOLDERS)


def _file_unknown(artifact: str) -> CheckFailure:
    """Return the failure recorded for a task file of unknown presence."""
    return CheckFailure(
        check_id="ghost_task",
        artifact=artifact,
        error="could not tell whether the task XML file exists",
    )


def _severity(check_id: str, finding: Finding) -> Severity:
    """Classify a finding under one check's shipped rules."""
    return shipped_profile().policy_for(check_id).classify(finding)


def test_tree_key_without_a_task_file_is_reported(tmp_path: Path) -> None:
    """A Tree key whose task has no XML file yields a SYSTEM row dated by its events."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-123}", SD=_VISIBLE_TASK_SD)

    (finding,) = _ghost_task(tmp_path, tree_node).run()

    assert finding.path == f"{_TREE_REPORT_KEY}\\EvilTask"
    assert finding.value == "{GUID-123}"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        "Scheduled task \\EvilTask has no task XML file under System32\\Tasks."
    )
    assert [evidence.match_value for evidence in finding.time_evidence] == [
        "\\EvilTask",
        "\\EvilTask",
    ]
    assert ledger.failures() == ()


def test_ghost_task_reads_the_taskcache_tree_key_and_no_other(tmp_path: Path) -> None:
    """A Tree planted at another key path yields no row."""
    _tasks_directory(tmp_path)
    decoy_tree = _task_tree("EvilTask", Id="{GUID-DECOY}")
    plugin = make_plugin(GhostTask, tmp_path)
    setup_keys(plugin, {"Microsoft\\Windows NT\\CurrentVersion\\Schedule": decoy_tree})

    assert plugin.run() == []


def test_task_with_its_file_and_both_keys_yields_no_row(tmp_path: Path) -> None:
    """A task with its XML file, its Tree key and its Tasks key yields no row."""
    (_tasks_directory(tmp_path) / "LegitTask").write_text("<Task/>")
    tree_node = _task_tree("LegitTask", Id="{GUID-OK}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-OK}", Path="\\LegitTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_each_tree_key_without_a_file_is_its_own_finding(tmp_path: Path) -> None:
    """Two Tree keys without XML files yield one row each."""
    _tasks_directory(tmp_path)
    tree_node = make_node(
        name="Tree",
        children={
            name: make_node(name=name, values={"Id": task_id, "SD": _VISIBLE_TASK_SD})
            for name, task_id in (("TaskA", "{GUID-A}"), ("TaskB", "{GUID-B}"))
        },
    )

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"{_TREE_REPORT_KEY}\\TaskA", "{GUID-A}"),
        (f"{_TREE_REPORT_KEY}\\TaskB", "{GUID-B}"),
    ]


def test_path_value_naming_a_host_file_counts_as_a_missing_task_file(
    tmp_path: Path,
) -> None:
    """A Path value naming a file on the analyst's host counts as a missing XML file."""
    _tasks_directory(tmp_path)
    decoy = tmp_path / "planted.xml"
    decoy.write_text("<Task/>")
    tree_node = _task_tree("Hidden", Id="{GUID-ESCAPE}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-ESCAPE}", Path=str(decoy))

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-ESCAPE}"]


def test_path_value_climbing_out_of_tasks_counts_as_a_missing_task_file(
    tmp_path: Path,
) -> None:
    """A Path value climbing out of Tasks to a file beside it counts as missing."""
    tasks_directory = _tasks_directory(tmp_path)
    (tasks_directory.parent / "outside.xml").write_text("<Task/>")
    tree_node = _task_tree("Hidden", Id="{GUID-TRAVERSE}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-TRAVERSE}", Path=r"..\outside.xml")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-TRAVERSE}"]


def test_oversized_path_value_counts_as_a_missing_task_file(tmp_path: Path) -> None:
    """A Path value longer than any Windows path counts as a missing XML file."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Hidden", Id="{GUID-BIG}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-BIG}", Path="\\" + "A" * 40000)

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-BIG}"]


def test_path_value_holding_a_nul_counts_as_a_missing_task_file(
    tmp_path: Path,
) -> None:
    """A Path value holding a NUL counts as a missing XML file."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Hidden", Id="{GUID-NUL}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-NUL}", Path="evil\x00.job")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [finding.value for finding in findings] == ["{GUID-NUL}"]


def test_task_file_of_unknown_presence_is_recorded_and_left_unaccused(
    tmp_path: Path,
) -> None:
    """WinError 1392 on a task file is recorded, and the task yields no row."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("TriStateTask", Id="{GUID-TRISTATE}", SD=_VISIBLE_TASK_SD)
    plugin = _ghost_task(tmp_path, tree_node)

    with patch.object(plugin.filesystem, "exists", return_value=None) as exists:
        findings = plugin.run()

    assert findings == []
    exists.assert_called_once_with(rf"{_TASKS_DIRECTORY}\TriStateTask")
    assert ledger.failures() == (_file_unknown(rf"{_TASKS_DIRECTORY}\TriStateTask"),)


def test_task_name_ending_in_an_apostrophe_finds_its_file(tmp_path: Path) -> None:
    """An apostrophe is part of a file name, so the lookup keeps it."""
    (_tasks_directory(tmp_path) / "Sync 'Photos'").write_text("<Task/>")
    tree_node = _task_tree("Sync 'Photos'", Id="{GUID-QUOTE}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-QUOTE}", Path="\\Sync 'Photos'")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == ()


def test_task_name_the_image_lookup_would_alter_is_recorded_and_left_unaccused(
    tmp_path: Path,
) -> None:
    """A task name ending in a space the lookup trims is recorded and yields no row."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("Sync ", Id="{GUID-SPACE}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SPACE}", Path="\\Sync ")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == (_file_unknown(rf"{_TASKS_DIRECTORY}\Sync "),)


def test_task_below_a_link_out_of_the_image_is_recorded_and_left_unaccused(
    tmp_path: Path,
) -> None:
    """A task file behind a link out of the image is recorded and yields no row."""
    image = tmp_path / "image"
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    link_directory(_tasks_directory(image) / "Linked", host_folder)
    leaf = make_node(
        name="Task", values={"Id": "{GUID-LINKED}", "SD": _VISIBLE_TASK_SD}
    )

    findings = _ghost_task(image, _nested(leaf, "Linked")).run()

    assert findings == []
    assert ledger.failures() == (_file_unknown(rf"{_TASKS_DIRECTORY}\Linked\Task"),)


def test_tasks_directory_linking_out_of_the_image_accuses_no_task(
    tmp_path: Path,
) -> None:
    """A Tasks directory linking out of the image is recorded as lost."""
    image = tmp_path / "image"
    tasks_directory = image.joinpath(*_TASKS_DIRECTORY_PARTS)
    tasks_directory.parent.mkdir(parents=True)
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    link_directory(tasks_directory, host_folder)
    tree_node = _task_tree("AnyTask", Id="{GUID-ANY}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-ANY}", Path="\\AnyTask")

    assert _ghost_task(image, tree_node, tasks_node).run() == []
    assert ledger.failures() == (_TASKS_DIRECTORY_LOST,)


def test_unreadable_tasks_directory_skips_only_the_file_comparison(
    tmp_path: Path,
) -> None:
    """An unreadable Tasks directory is recorded and the keys are still compared."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("HalfTask", Id="{GUID-HALF}", SD=_VISIBLE_TASK_SD)
    plugin = _ghost_task(tmp_path, tree_node, make_node(name="Tasks"))

    with patch(
        "pyrsistencesniper.plugins.windows.T1053.task_cache.safe_is_dir",
        return_value=None,
    ):
        (finding,) = plugin.run()

    assert finding.description == f"Scheduled task \\HalfTask has {_NO_TASKS_ENTRY}."
    assert ledger.failures() == (_TASKS_DIRECTORY_LOST,)


def test_hive_only_collection_reports_a_tasks_key_no_tree_key_registers(
    tmp_path: Path,
) -> None:
    """Without a Tasks directory the two registry halves are still compared."""
    tasks_node = _tasks_key("{GUID-ORPHAN}", Path="\\EvilTask")

    findings = _ghost_task(tmp_path, make_node(name="Tree"), tasks_node).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"{_TASKS_REPORT_KEY}\\{{GUID-ORPHAN}}", "{GUID-ORPHAN}")
    ]
    assert ledger.failures() == (_TASKS_DIRECTORY_LOST,)


def test_hive_only_collection_reports_a_tree_key_without_its_tasks_key(
    tmp_path: Path,
) -> None:
    """A missing directory removes the file anomaly and keeps the registry one."""
    tree_node = _task_tree("EvilTask", Id="{GUID-HALF}", SD=_VISIBLE_TASK_SD)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert finding.value == "{GUID-HALF}"
    assert finding.description == f"Scheduled task \\EvilTask has {_NO_TASKS_ENTRY}."


def test_hive_only_collection_leaves_a_consistent_task_unaccused(
    tmp_path: Path,
) -> None:
    """A task whose keys agree yields no row when no task file was collected."""
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SYNC}", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []
    assert ledger.failures() == (_TASKS_DIRECTORY_LOST,)


def test_hive_scanned_on_its_own_loses_no_coverage_to_the_missing_directory(
    tmp_path: Path,
) -> None:
    """A standalone hive is compared by its keys and records no failure."""
    tree_node = _task_tree("EvilTask", Id="{GUID-HALF}", SD=_VISIBLE_TASK_SD)
    plugin = make_plugin(GhostTask, tmp_path, standalone=True)
    setup_keys(plugin, _task_cache_keys(tree_node, make_node(name="Tasks")))

    (finding,) = plugin.run()

    assert finding.description == f"Scheduled task \\EvilTask has {_NO_TASKS_ENTRY}."
    assert ledger.failures() == ()


def test_tree_key_without_its_tasks_key_is_reported(tmp_path: Path) -> None:
    """A Tree Id no Tasks key answers for is a half-deleted or half-planted task."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", Index=3, SD=_VISIBLE_TASK_SD)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert finding.value == "{GUID-SYNC}"
    assert finding.description == f"Scheduled task \\SyncTask has {_NO_TASKS_ENTRY}."


def test_absent_taskcache_tasks_leaves_a_task_with_its_file_unaccused(
    tmp_path: Path,
) -> None:
    """Without TaskCache\\Tasks, a task's XML file is sought at its Tree path."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", SD=_VISIBLE_TASK_SD)

    assert _ghost_task(tmp_path, tree_node).run() == []


def test_one_finding_per_tree_entry_however_many_anomalies(tmp_path: Path) -> None:
    """All 32 built-in ghost tasks have both anomalies; a row each would double them."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-ALL}", SD=_VISIBLE_TASK_SD)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert finding.description == (
        "Scheduled task \\EvilTask has no task XML file under System32\\Tasks; "
        f"{_NO_TASKS_ENTRY}."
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

    assert finding.path == f"{_TASKS_REPORT_KEY}\\{{GUID-ORPHAN}}"
    assert finding.value == "{GUID-ORPHAN}"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == f"Scheduled task \\EvilTask has {_NO_TREE_ENTRY}."


def test_tasks_key_registered_by_a_tree_entry_yields_no_row(tmp_path: Path) -> None:
    """All 258 Tasks GUIDs on a clean host have a Tree key, matched case-blind."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{guid-sync}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SYNC}", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_tasks_key_matching_an_id_only_under_unicode_lowering_is_unregistered(
    tmp_path: Path,
) -> None:
    """The registry keeps a Kelvin sign apart from k, so both keys are reported."""
    (_tasks_directory(tmp_path) / "EvilTask").write_text("<Task/>")
    tree_node = _task_tree("EvilTask", Id="{\N{KELVIN SIGN}}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{k}", Path="\\EvilTask")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [(finding.path, finding.description) for finding in findings] == [
        (
            f"{_TREE_REPORT_KEY}\\EvilTask",
            f"Scheduled task \\EvilTask has {_NO_TASKS_ENTRY}.",
        ),
        (
            f"{_TASKS_REPORT_KEY}\\{{k}}",
            f"Scheduled task \\EvilTask has {_NO_TREE_ENTRY}.",
        ),
    ]


@pytest.mark.parametrize(
    "task_id",
    ["{GUID-SPACE} ", " {GUID-SPACE}", "{GUID-SPACE}\N{IDEOGRAPHIC SPACE}"],
    ids=["trailing space", "leading space", "ideographic space"],
)
def test_task_id_with_whitespace_matches_no_tasks_key_without_it(
    tmp_path: Path, task_id: str
) -> None:
    """Registry key names keep their whitespace, so both keys are reported."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id=task_id, SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SPACE}", Path="\\SyncTask")

    findings = _ghost_task(tmp_path, tree_node, tasks_node).run()

    assert [(finding.path, finding.description) for finding in findings] == [
        (
            f"{_TREE_REPORT_KEY}\\SyncTask",
            f"Scheduled task \\SyncTask has {_NO_TASKS_ENTRY}.",
        ),
        (
            f"{_TASKS_REPORT_KEY}\\{{GUID-SPACE}}",
            f"Scheduled task \\SyncTask has {_NO_TREE_ENTRY}.",
        ),
    ]


def test_task_id_with_whitespace_finds_the_tasks_key_spelled_alike(
    tmp_path: Path,
) -> None:
    """An Id ending in a space finds the Tasks key whose name ends in that space."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SPACE} ", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SPACE} ", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


@pytest.mark.parametrize("tasks_values", _TASKS_VALUES_NAMING_NO_TASK)
def test_tasks_key_naming_no_task_path_is_described_by_its_guid(
    tmp_path: Path, tasks_values: dict[str, object]
) -> None:
    """A Tasks key whose Path value names no task is named by its GUID."""
    _tasks_directory(tmp_path)
    tasks_node = _tasks_key("{GUID-ORPHAN}", **tasks_values)

    (finding,) = _ghost_task(tmp_path, make_node(name="Tree"), tasks_node).run()

    assert finding.description == (
        f"Scheduled task \\{{GUID-ORPHAN}} has {_NO_TREE_ENTRY}."
    )


@pytest.mark.parametrize("tasks_values", _TASKS_VALUES_NAMING_NO_TASK)
def test_tasks_key_naming_no_task_path_seeks_the_file_at_the_tree_path(
    tmp_path: Path, tasks_values: dict[str, object]
) -> None:
    """A Path value that names no task sends the file lookup to the Tree path."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", SD=_VISIBLE_TASK_SD)
    tasks_node = _tasks_key("{GUID-SYNC}", **tasks_values)

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_nested_task_folders_are_walked(tmp_path: Path) -> None:
    """Built-in tasks sit three folders deep, and the Tree walk reaches them."""
    _tasks_directory(tmp_path)
    leaf = make_node(
        name=_AIT_AGENT_NAME, values={"Id": "{GUID-NESTED}", "SD": _VISIBLE_TASK_SD}
    )
    tree_node = _nested(leaf, *_AIT_AGENT_FOLDERS)

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [finding.path for finding in findings] == [_AIT_AGENT_REPORT_KEY]


def test_task_id_stored_as_binary_is_reported_as_hex_text(tmp_path: Path) -> None:
    """An Id stored as binary reaches the report as hex text."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("OddTask", Id=b"\x7b\x41\x7d", SD=_VISIBLE_TASK_SD)

    findings = _ghost_task(tmp_path, tree_node).run()

    assert [finding.value for finding in findings] == ["7b 41 7d"]


def test_ghost_task_leaves_a_deleted_security_descriptor_to_its_own_check(
    tmp_path: Path,
) -> None:
    """A fully registered task without an SD yields no ghost_task row."""
    (_tasks_directory(tmp_path) / "SyncTask").write_text("<Task/>")
    tree_node = _task_tree("SyncTask", Id="{GUID-SYNC}", Index=3)
    tasks_node = _tasks_key("{GUID-SYNC}", Path="\\SyncTask")

    assert _ghost_task(tmp_path, tree_node, tasks_node).run() == []


def test_builtin_windows_ghost_tasks_are_allowed_by_the_shipped_profile(
    tmp_path: Path,
) -> None:
    """Removing this allow rule once produced 32 false positives on a clean Win 11."""
    _tasks_directory(tmp_path)
    leaf = make_node(
        name=_AIT_AGENT_NAME, values={"Id": "{GUID-BUILTIN}", "SD": _VISIBLE_TASK_SD}
    )
    tree_node = _nested(leaf, *_AIT_AGENT_FOLDERS)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert _severity("ghost_task", finding) is Severity.INFO


def test_ghost_task_outside_the_builtin_folders_is_reported_at_medium(
    tmp_path: Path,
) -> None:
    """The control: a ghost task outside Microsoft\\Windows rates MEDIUM."""
    _tasks_directory(tmp_path)
    tree_node = _task_tree("EvilTask", Id="{GUID-EVIL}", SD=_VISIBLE_TASK_SD)

    (finding,) = _ghost_task(tmp_path, tree_node, make_node(name="Tasks")).run()

    assert _severity("ghost_task", finding) is Severity.MEDIUM


def test_absent_taskcache_tree_reports_nothing(tmp_path: Path) -> None:
    """An image whose SOFTWARE hive has no TaskCache at all yields no findings."""
    assert _ghost_task(tmp_path, None).run() == []
    assert ledger.failures() == ()


def test_deleted_security_descriptor_is_reported(tmp_path: Path) -> None:
    """Tarrask hides a live task by deleting the SD value off its Tree key."""
    (finding,) = _hidden_task(tmp_path, _builtin_task_tree()).run()

    assert finding.path == f"{_TREE_REPORT_KEY}\\{_BUILTIN_TASK_PATH}"
    assert finding.value == _BUILTIN_TASK_ID
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        f"Scheduled task \\{_BUILTIN_TASK_PATH} has no security descriptor on its "
        "TaskCache\\Tree key, which hides the task from schtasks.exe and the Task "
        "Scheduler UI while it keeps running."
    )


@pytest.mark.parametrize(
    "descriptor", [b"", "", []], ids=["binary", "string", "multi-string"]
)
def test_empty_security_descriptor_is_reported(
    tmp_path: Path, descriptor: object
) -> None:
    """Emptying the SD value hides the task as deleting it does."""
    findings = _hidden_task(tmp_path, _builtin_task_tree(SD=descriptor)).run()

    assert [finding.value for finding in findings] == [_BUILTIN_TASK_ID]


def test_task_with_its_security_descriptor_yields_no_row(tmp_path: Path) -> None:
    """The control: every one of the 290 Tree keys on a clean host keeps its SD."""
    tree_node = _builtin_task_tree(SD=_VISIBLE_TASK_SD)

    assert _hidden_task(tmp_path, tree_node).run() == []


@pytest.mark.parametrize("descriptor", [0, 1], ids=["zero", "one"])
def test_security_descriptor_of_another_type_counts_as_present(
    tmp_path: Path, descriptor: int
) -> None:
    """An SD stored as a REG_DWORD counts as present whatever its number."""
    assert _hidden_task(tmp_path, _builtin_task_tree(SD=descriptor)).run() == []


def test_hidden_task_under_microsoft_windows_is_reported_at_medium(
    tmp_path: Path,
) -> None:
    """Measured live: INFO as a ghost_task finding, MEDIUM under its own check id."""
    (finding,) = _hidden_task(tmp_path, _builtin_task_tree()).run()

    assert _severity("hidden_scheduled_task", finding) is Severity.MEDIUM
    assert _severity("ghost_task", finding) is Severity.INFO


def test_hidden_task_needs_no_tasks_directory_on_the_image(tmp_path: Path) -> None:
    """Reading the hive alone, the check records no loss for an absent Tasks folder."""
    assert not tmp_path.joinpath(*_TASKS_DIRECTORY_PARTS).exists()

    findings = _hidden_task(tmp_path, _builtin_task_tree()).run()

    assert [finding.value for finding in findings] == [_BUILTIN_TASK_ID]
    assert ledger.failures() == ()


def test_hidden_task_check_reads_the_taskcache_tree_key_and_no_other(
    tmp_path: Path,
) -> None:
    """A Tree planted at the Tasks key path yields no row."""
    decoy_tree = _task_tree("EvilTask", Id="{GUID-DECOY}")
    plugin = make_plugin(HiddenScheduledTask, tmp_path)
    setup_keys(plugin, {_TASKS_KEY: decoy_tree})

    assert plugin.run() == []


def test_hidden_task_check_walks_nested_folders(tmp_path: Path) -> None:
    """A task hidden three folders deep is found by the same recursive walk."""
    leaf = make_node(name=_AIT_AGENT_NAME, values={"Id": "{GUID-NESTED}"})
    tree_node = _nested(leaf, *_AIT_AGENT_FOLDERS)

    findings = _hidden_task(tmp_path, tree_node).run()

    assert [finding.path for finding in findings] == [_AIT_AGENT_REPORT_KEY]


def test_hidden_task_check_ignores_folder_keys_that_register_no_task(
    tmp_path: Path,
) -> None:
    """A folder key registers no task, so a folder without an SD yields no row."""
    leaf = make_node(
        name=_AIT_AGENT_NAME, values={"Id": "{GUID-FOLDER}", "SD": _VISIBLE_TASK_SD}
    )
    tree_node = _nested(leaf, *_AIT_AGENT_FOLDERS)

    assert _hidden_task(tmp_path, tree_node).run() == []


def test_hidden_task_check_reports_nothing_without_a_taskcache_tree(
    tmp_path: Path,
) -> None:
    """An image whose SOFTWARE hive has no TaskCache at all yields no findings."""
    assert _hidden_task(tmp_path, None).run() == []


@pytest.mark.parametrize(
    ("check", "tree_node", "tasks_node"),
    [
        (GhostTask, _task_tree("Evil", Id="evil.exe", SD=_VISIBLE_TASK_SD), None),
        (GhostTask, make_node(name="Tree"), _tasks_key("evil.exe", Path="\\Evil")),
        (HiddenScheduledTask, _task_tree("Evil", Id="evil.exe"), None),
    ],
    ids=["tree key of a ghost task", "tasks key of a ghost task", "hidden task"],
)
def test_task_id_is_left_unresolved_as_a_file(
    tmp_path: Path,
    check: type[GhostTask] | type[HiddenScheduledTask],
    tree_node: RegistryNode,
    tasks_node: RegistryNode | None,
) -> None:
    """A task Id names a registration, so resolution seeks no program file for it."""
    _tasks_directory(tmp_path)
    plugin = make_plugin(check, tmp_path)
    setup_keys(plugin, _task_cache_keys(tree_node, tasks_node))

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert finding.command == ""
    assert resolved.exists is None
    assert resolved.triage_notes == ""
