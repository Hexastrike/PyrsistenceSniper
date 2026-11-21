"""Tests for the scheduled_task_files check: task XML files (T1053.005)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckFailure,
    FileWriteTime,
    FilterRule,
    Finding,
    MatchResult,
    Severity,
)
from pyrsistencesniper.core.profile import CheckPolicy
from pyrsistencesniper.plugins.windows.T1053 import scheduled_task_files
from pyrsistencesniper.plugins.windows.T1053.scheduled_task_files import (
    ScheduledTaskFiles,
)
from pyrsistencesniper.windows.timeline import EventLogTime

from ...conftest import remove_over_length_tree
from ...windows.conftest import link_directory
from .conftest import make_node, make_plugin, setup_keys, shipped_profile

_TASKS = r"Windows\System32\Tasks"
_TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_EVIL_CLSID = "{9F1C11AA-4A2E-4D0B-9F5C-1D2E3F4A5B6C}"
_EDP_CLSID = "{61BCD1B9-340C-40EC-9D41-D7F1C0632F05}"
_EVIL_DLL = r"C:\ProgramData\evil.dll"
_LONG_SEGMENT = "TaskFolderWithAVeryLongNameThatPushesThePathPastTheWin32Limit"


def _task_xml(actions: str, encoding: str = "") -> str:
    """Wrap action elements in the Task Scheduler document the parser expects."""
    declared_encoding = f' encoding="{encoding}"' if encoding else ""
    return (
        f'<?xml version="1.0"{declared_encoding}?>'
        f'<Task xmlns="{_TASK_NAMESPACE}">'
        f"<Actions>{actions}</Actions>"
        "</Task>"
    )


def _exec(command: str, arguments: str = "") -> str:
    """Render an Exec action running a command, with arguments when given."""
    tail = f"<Arguments>{arguments}</Arguments>" if arguments else ""
    return f"<Exec><Command>{command}</Command>{tail}</Exec>"


def _com_handler(clsid: str) -> str:
    """Render a ComHandler action naming the CLSID the scheduler would activate."""
    return f"<ComHandler><ClassId>{clsid}</ClassId><Data>AA==</Data></ComHandler>"


def _write_task(image_root: Path, task_name: str, document: str | bytes) -> Path:
    """Create one task file under the image's Tasks directory."""
    tasks_directory = image_root / "Windows" / "System32" / "Tasks"
    task_file = tasks_directory.joinpath(*task_name.split("\\"))
    io_path(task_file.parent).mkdir(parents=True, exist_ok=True)
    content = document if isinstance(document, bytes) else document.encode("utf-8")
    io_path(task_file).write_bytes(content)
    return task_file


def _server_key(clsid: str, server: str = "InprocServer32") -> str:
    """Return the SOFTWARE key path of a class's native server registration."""
    return rf"Classes\CLSID\{clsid}\{server}"


def _scan(image_root: Path, keys: dict[str, object] | None = None) -> list[Finding]:
    """Run the check over an image whose SOFTWARE hive answers the given keys."""
    plugin = make_plugin(ScheduledTaskFiles, image_root)
    setup_keys(plugin, keys or {})
    return plugin.run()


def test_exec_action_is_reported_with_its_arguments(tmp_path: Path) -> None:
    """Command and Arguments are joined, since the arguments often carry the tell."""
    _write_task(tmp_path, "EvilTask", _task_xml(_exec("C:\\malware.exe", "--stealth")))

    (finding,) = _scan(tmp_path)

    assert finding.path == rf"{_TASKS}\EvilTask"
    assert finding.value == r"C:\malware.exe --stealth"
    assert finding.access_gained is AccessLevel.SYSTEM


def test_task_folders_become_the_task_name_the_evidence_is_keyed_on(
    tmp_path: Path,
) -> None:
    """The folder hierarchy names the task as the event log records it."""
    _write_task(tmp_path, "Microsoft\\Windows\\Defrag", _task_xml(_exec("defrag.exe")))

    (finding,) = _scan(tmp_path)

    assert finding.path == rf"{_TASKS}\Microsoft\Windows\Defrag"
    assert finding.value == "defrag.exe"
    assert finding.time_evidence == (
        FileWriteTime(path=rf"{_TASKS}\Microsoft\Windows\Defrag"),
        EventLogTime(
            channel="Security",
            event_ids=(4698, 4699),
            match_field="TaskName",
            match_value=r"\Microsoft\Windows\Defrag",
        ),
        EventLogTime(
            channel="Microsoft-Windows-TaskScheduler/Operational",
            event_ids=(106, 140, 141),
            match_field="TaskName",
            match_value=r"\Microsoft\Windows\Defrag",
        ),
    )


def test_utf16_task_file_is_parsed(tmp_path: Path) -> None:
    """Task Scheduler writes its files as UTF-16, and they parse from their bytes."""
    document = _task_xml(_exec("C:\\a.exe"), encoding="UTF-16")
    _write_task(tmp_path, "Wide", document.encode("utf-16"))

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\a.exe"]


def test_task_without_a_namespace_is_parsed(tmp_path: Path) -> None:
    """An action is found by its element name, whatever namespace the file declares."""
    actions = _exec("C:\\b.exe")
    _write_task(tmp_path, "Bare", f"<Task><Actions>{actions}</Actions></Task>")

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\b.exe"]


def test_unparsable_task_costs_only_itself_and_is_recorded(tmp_path: Path) -> None:
    """A task file that will not parse is named in the ledger, the others reported."""
    _write_task(tmp_path, "BadXml", "not xml at all <<<")
    _write_task(tmp_path, "Good", _task_xml(_exec("C:\\good.exe")))

    assert [finding.path for finding in _scan(tmp_path)] == [rf"{_TASKS}\Good"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_task_files",
            artifact=rf"{_TASKS}\BadXml",
            error="ParseError: syntax error: line 1, column 0",
        ),
    )


@pytest.mark.parametrize(
    ("document", "error_prefix"),
    [
        (b'<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>', "EntitiesForbidden:"),
        (b'<?xml version="1.0" encoding="bogus"?><a/>', "LookupError:"),
    ],
    ids=["entity declaration", "unknown encoding"],
)
def test_hostile_document_is_refused_and_recorded(
    tmp_path: Path, document: bytes, error_prefix: str
) -> None:
    """A document the parser refuses costs that file and never raises out of run."""
    _write_task(tmp_path, "Hostile", document)

    assert _scan(tmp_path) == []
    (failure,) = ledger.failures()
    assert failure.artifact == rf"{_TASKS}\Hostile"
    assert failure.error.startswith(error_prefix)


def test_task_file_over_the_size_bound_is_recorded_and_not_parsed(
    tmp_path: Path,
) -> None:
    """A task file past one mebibyte is never handed to the XML parser."""
    padding = "<!--" + "x" * (1 << 20) + "-->"
    _write_task(tmp_path, "Huge", _task_xml(_exec("C:\\huge.exe") + padding))
    _write_task(tmp_path, "Small", _task_xml(_exec("C:\\small.exe")))

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\small.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_task_files",
            artifact=rf"{_TASKS}\Huge",
            error="ValueError: file exceeds 1048576 bytes",
        ),
    )


def test_task_beyond_the_win32_path_limit_is_parsed(tmp_path: Path) -> None:
    """A task past the Win32 path limit is read and reported."""
    tasks_dir = tmp_path / "Windows" / "System32" / "Tasks"
    deep_folder = tasks_dir
    while len(str(deep_folder / "EvilTask")) < 270:
        deep_folder = deep_folder / _LONG_SEGMENT
    task_file = deep_folder / "EvilTask"

    try:
        _write_task(
            tmp_path,
            str(task_file.relative_to(tasks_dir)),
            _task_xml(_exec("C:\\malware.exe")),
        )

        assert [finding.value for finding in _scan(tmp_path)] == [r"C:\malware.exe"]
        assert ledger.failures() == ()
    finally:
        remove_over_length_tree(task_file, tasks_dir)


def test_links_below_tasks_are_not_followed(tmp_path: Path) -> None:
    """A link out of the image is skipped, and one back to Tasks cannot loop."""
    image = tmp_path / "image"
    _write_task(image, "Real", _task_xml(_exec("C:\\real.exe")))
    host_tasks = tmp_path / "host"
    host_tasks.mkdir()
    (host_tasks / "HostTask").write_text(_task_xml(_exec("C:\\host.exe")))
    tasks_dir = image / "Windows" / "System32" / "Tasks"
    link_directory(tasks_dir / "escape", host_tasks)
    link_directory(tasks_dir / "loop", tasks_dir)

    findings = _scan(image)

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_TASKS}\Real", r"C:\real.exe")
    ]


def test_tasks_directory_linking_out_of_the_image_is_not_read(tmp_path: Path) -> None:
    """A Tasks directory that leaves the image resolves to nothing."""
    image = tmp_path / "image"
    (image / "Windows" / "System32").mkdir(parents=True)
    host_tasks = tmp_path / "host"
    host_tasks.mkdir()
    (host_tasks / "HostTask").write_text(_task_xml(_exec("C:\\host.exe")))
    link_directory(image / "Windows" / "System32" / "Tasks", host_tasks)

    assert _scan(image) == []


def test_folders_past_the_depth_bound_are_not_read_and_the_cut_is_recorded(
    tmp_path: Path,
) -> None:
    """Sixteen folder levels are walked; a deeper one is recorded as not read."""
    deepest_read = "\\".join(["d"] * 16)
    _write_task(tmp_path, f"{deepest_read}\\Kept", _task_xml(_exec("C:\\kept.exe")))
    _write_task(tmp_path, f"{deepest_read}\\d\\Lost", _task_xml(_exec("C:\\lost.exe")))

    findings = _scan(tmp_path)

    assert [finding.path for finding in findings] == [rf"{_TASKS}\{deepest_read}\Kept"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_task_files",
            artifact=rf"{_TASKS}\{deepest_read}",
            error="task folders nested more than 16 deep were not read",
        ),
    )


def test_task_files_past_the_file_bound_are_not_read_and_the_cut_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The walk stops at the file bound and says how many files it read."""
    monkeypatch.setattr(scheduled_task_files, "_MAX_TASK_FILES", 2)
    for name in ("A", "B", "C"):
        _write_task(tmp_path, name, _task_xml(_exec(f"C:\\{name}.exe")))

    findings = _scan(tmp_path)

    assert [finding.value for finding in findings] == [r"C:\A.exe", r"C:\B.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_task_files",
            artifact=_TASKS,
            error=(
                "more than 2 task files, only the first 2 were read; "
                "a tree this large is itself an anomaly"
            ),
        ),
    )


def test_comhandler_action_reports_the_registered_inproc_server(tmp_path: Path) -> None:
    """A ComHandler task is reported by its CLSID's DLL, so the DLL gets hashed."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    (finding,) = _scan(
        tmp_path,
        {_server_key(_EVIL_CLSID): make_node(values={"(Default)": _EVIL_DLL})},
    )

    assert finding.path == rf"{_TASKS}\Updater"
    assert finding.value == _EVIL_DLL
    assert finding.description == (
        f"ComHandler action activating COM class {_EVIL_CLSID} in the "
        "Task Scheduler host process."
    )


def test_comhandler_class_registered_in_the_32_bit_view_is_resolved(
    tmp_path: Path,
) -> None:
    """A class registered only under Wow6432Node still names the DLL it loads."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    findings = _scan(
        tmp_path,
        {
            rf"Classes\Wow6432Node\CLSID\{_EVIL_CLSID}\InprocServer32": make_node(
                values={"(Default)": _EVIL_DLL}
            )
        },
    )

    assert [finding.value for finding in findings] == [_EVIL_DLL]


def test_comhandler_action_falls_back_to_the_local_server(tmp_path: Path) -> None:
    """An out-of-process ComHandler names its LocalServer32 executable."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    findings = _scan(
        tmp_path,
        {
            _server_key(_EVIL_CLSID, "LocalServer32"): make_node(
                values={"(Default)": r"C:\ProgramData\evil.exe"}
            )
        },
    )

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.exe"]


def test_comhandler_without_a_registered_server_is_not_reported(
    tmp_path: Path,
) -> None:
    """A CLSID registering no server has no image to hash, sign, or classify."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    assert _scan(tmp_path) == []


def test_exec_and_comhandler_actions_are_both_reported(tmp_path: Path) -> None:
    """A task mixing action types yields one finding per executable action."""
    _write_task(
        tmp_path,
        "Updater",
        _task_xml(_exec("C:\\malware.exe") + _com_handler(_EVIL_CLSID)),
    )

    findings = _scan(
        tmp_path,
        {_server_key(_EVIL_CLSID): make_node(values={"(Default)": _EVIL_DLL})},
    )

    assert [finding.value for finding in findings] == [r"C:\malware.exe", _EVIL_DLL]


def test_software_hive_is_opened_once_however_many_comhandlers(tmp_path: Path) -> None:
    """Every ComHandler lookup reuses the one opened SOFTWARE hive."""
    for name in ("A", "B", "C"):
        _write_task(tmp_path, name, _task_xml(_com_handler(_EVIL_CLSID)))
    plugin = make_plugin(ScheduledTaskFiles, tmp_path)
    setup_keys(
        plugin, {_server_key(_EVIL_CLSID): make_node(values={"(Default)": _EVIL_DLL})}
    )

    findings = plugin.run()

    assert len(findings) == 3
    assert plugin.registry.open_hive.call_count == 1


def _policy() -> CheckPolicy:
    """Return the rules the shipped profile holds for the check."""
    return shipped_profile().policy_for("scheduled_task_files")


def _resolved_comhandler_finding(
    tmp_path: Path, task_name: str, clsid: str, server: str, signer: str
) -> Finding:
    """Report one ComHandler task and fill in what resolution would add."""
    _write_task(tmp_path, task_name, _task_xml(_com_handler(clsid)))
    (finding,) = _scan(
        tmp_path, {_server_key(clsid): make_node(values={"(Default)": server})}
    )
    return dataclasses.replace(
        finding, exists=True, signer=signer, is_lolbin=False, is_builtin=False
    )


def test_signed_os_comhandler_is_allowed_by_the_shipped_profile(tmp_path: Path) -> None:
    """A signed OS ComHandler DLL is classified INFO by the shipped profile."""
    finding = _resolved_comhandler_finding(
        tmp_path,
        "Microsoft\\Windows\\EDP\\EDP Auth Task",
        _EDP_CLSID,
        "%SystemRoot%\\System32\\edptask.dll",
        "Microsoft Windows",
    )

    assert _policy().classify(finding) is Severity.INFO


def test_unsigned_comhandler_dll_is_reported_at_medium(tmp_path: Path) -> None:
    """An unsigned DLL behind a ComHandler CLSID must reach the default floor."""
    finding = _resolved_comhandler_finding(
        tmp_path, "Updater", _EVIL_CLSID, _EVIL_DLL, ""
    )

    assert _policy().classify(finding) is Severity.MEDIUM


def _sc_exe_rule() -> FilterRule:
    """Locate the sc.exe allow rule of the check by its pattern."""
    (rule,) = (
        rule
        for rule in _policy().allow
        if rule.value_matches is not None and r"sc\.exe" in rule.value_matches.pattern
    )
    return rule


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("sc.exe start wuauserv", "Microsoft Windows", MatchResult.FULL),
        ("sc.exe start wuauserv", "", MatchResult.PARTIAL),
        ("sc.exe config trustedinstaller", "Microsoft Windows", MatchResult.FULL),
        ("sc.exe delete svc", "Microsoft Windows", MatchResult.NONE),
    ],
    ids=[
        "start-signed-full",
        "start-unsigned-partial",
        "config-signed-full",
        "delete-none",
    ],
)
def test_sc_exe_rule_allows_start_and_config_and_never_delete(
    value: str, signer: str, expected: MatchResult
) -> None:
    """Signer decides full versus partial; delete is refused either way."""
    finding = Finding(value=value, signer=signer)

    assert _sc_exe_rule().match_result(finding) is expected
