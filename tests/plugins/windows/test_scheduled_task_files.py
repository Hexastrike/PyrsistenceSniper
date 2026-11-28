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
    task_event_evidence,
)
from pyrsistencesniper.windows.timeline import EventLogTime

from ...conftest import link_directory, remove_over_length_tree
from .conftest import make_node, make_plugin, setup_keys, shipped_profile

_CHECK_ID = "scheduled_task_files"
_TASKS_DIRECTORY = r"Windows\System32\Tasks"
_TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_MAX_FOLDER_DEPTH = 16
_DEEPEST_READ_FOLDER = "\\".join(["d"] * _MAX_FOLDER_DEPTH)
_KEPT_TASK = rf"{_DEEPEST_READ_FOLDER}\Kept"
_ONE_MEBIBYTE = 1 << 20
_PAST_MAX_PATH_CHARS = 270
_EVIL_CLSID = "{9F1C11AA-4A2E-4D0B-9F5C-1D2E3F4A5B6C}"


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


def _tasks_directory(image_root: Path) -> Path:
    """Return the host path of the image's Tasks directory."""
    return image_root.joinpath(*_TASKS_DIRECTORY.split("\\"))


def _write_task(image_root: Path, task_name: str, document: str | bytes) -> None:
    """Create one task file under the image's Tasks directory."""
    task_file = _tasks_directory(image_root).joinpath(*task_name.split("\\"))
    io_path(task_file.parent).mkdir(parents=True, exist_ok=True)
    content = document if isinstance(document, bytes) else document.encode("utf-8")
    io_path(task_file).write_bytes(content)


def _registration(
    clsid: str,
    server_image: str,
    server_key: str = "InprocServer32",
    class_root: str = "Classes",
) -> dict[str, object]:
    """Return the keys setup_keys wires for one server registration of a class."""
    key_path = rf"{class_root}\CLSID\{clsid}\{server_key}"
    return {key_path: make_node(values={"(Default)": server_image})}


def _scan(image_root: Path, keys: dict[str, object] | None = None) -> list[Finding]:
    """Run the check over an image whose SOFTWARE hive answers the given keys."""
    plugin = make_plugin(ScheduledTaskFiles, image_root)
    setup_keys(plugin, keys or {})
    return plugin.run()


def test_exec_action_is_reported_with_its_arguments(tmp_path: Path) -> None:
    """Command and Arguments are joined, since the arguments often carry the tell."""
    _write_task(tmp_path, "EvilTask", _task_xml(_exec(r"C:\malware.exe", "--stealth")))

    (finding,) = _scan(tmp_path)

    assert finding.path == rf"{_TASKS_DIRECTORY}\EvilTask"
    assert finding.value == r"C:\malware.exe --stealth"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        "Scheduled task XML files under System32\\Tasks define the actions a task "
        "runs on its triggers: an Exec action starts a command line and a "
        "ComHandler action activates a COM class by its CLSID."
    )


def test_task_folders_become_the_task_name_the_evidence_is_keyed_on(
    tmp_path: Path,
) -> None:
    """The folder hierarchy names the task as the event log records it."""
    task_name = r"Microsoft\Windows\Defrag"
    task_path = rf"{_TASKS_DIRECTORY}\{task_name}"
    _write_task(tmp_path, task_name, _task_xml(_exec("defrag.exe")))

    (finding,) = _scan(tmp_path)

    assert finding.path == task_path
    assert finding.value == "defrag.exe"
    assert finding.time_evidence == (
        FileWriteTime(path=task_path),
        *task_event_evidence(task_name),
    )


def test_task_is_dated_by_its_registration_update_and_deletion_events() -> None:
    """The task's registration, update and deletion events in both logs date it."""
    logged_name = r"\Microsoft\Windows\Defrag"

    assert task_event_evidence(r"Microsoft\Windows\Defrag") == (
        EventLogTime(
            channel="Security",
            event_ids=(4698, 4702, 4699),
            match_field="TaskName",
            match_value=logged_name,
        ),
        EventLogTime(
            channel="Microsoft-Windows-TaskScheduler/Operational",
            event_ids=(106, 140, 141),
            match_field="TaskName",
            match_value=logged_name,
        ),
    )


def test_exec_action_without_a_command_yields_no_row(tmp_path: Path) -> None:
    """An Exec action naming no program is left out, the other actions reported."""
    actions = "<Exec><Arguments>--orphan</Arguments></Exec>" + _exec(r"C:\kept.exe")
    _write_task(tmp_path, "Partial", _task_xml(actions))

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\kept.exe"]


def test_utf16_task_file_is_parsed(tmp_path: Path) -> None:
    """Task Scheduler writes its files as UTF-16, and they parse from their bytes."""
    document = _task_xml(_exec(r"C:\a.exe"), encoding="UTF-16")
    _write_task(tmp_path, "Wide", document.encode("utf-16"))

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\a.exe"]


def test_task_without_a_namespace_is_parsed(tmp_path: Path) -> None:
    """An action is found by its element name, whatever namespace the file declares."""
    actions = _exec(r"C:\b.exe")
    _write_task(tmp_path, "Bare", f"<Task><Actions>{actions}</Actions></Task>")

    assert [finding.value for finding in _scan(tmp_path)] == [r"C:\b.exe"]


def test_actions_outside_the_actions_element_yield_no_row(tmp_path: Path) -> None:
    """Only the direct children of the task's Actions element are actions it runs."""
    real = _exec(r"C:\real.exe")
    decoys = _exec(r"C:\decoy.exe") + _com_handler(_EVIL_CLSID)
    _write_task(
        tmp_path,
        "Decoyed",
        f'<Task xmlns="{_TASK_NAMESPACE}">'
        f"<RegistrationInfo>{decoys}</RegistrationInfo>"
        f"<Actions>{real}<Unknown>{decoys}</Unknown></Actions>"
        "</Task>",
    )

    findings = _scan(tmp_path, _registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"))

    assert [finding.value for finding in findings] == [r"C:\real.exe"]


def test_unparsable_task_costs_only_itself_and_is_recorded(tmp_path: Path) -> None:
    """A task file that fails to parse is named in the ledger, the others reported."""
    _write_task(tmp_path, "BadXml", "not xml at all <<<")
    _write_task(tmp_path, "Good", _task_xml(_exec(r"C:\good.exe")))

    findings = _scan(tmp_path)

    assert [finding.path for finding in findings] == [rf"{_TASKS_DIRECTORY}\Good"]
    assert ledger.failures() == (
        CheckFailure(
            check_id=_CHECK_ID,
            artifact=rf"{_TASKS_DIRECTORY}\BadXml",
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
    """A document the parser refuses is recorded, and the scan carries on."""
    _write_task(tmp_path, "Hostile", document)

    assert _scan(tmp_path) == []
    (failure,) = ledger.failures()
    assert failure.artifact == rf"{_TASKS_DIRECTORY}\Hostile"
    assert failure.error.startswith(error_prefix)


def test_task_file_over_the_size_bound_is_recorded_and_left_out(tmp_path: Path) -> None:
    """A task file past one mebibyte is refused by the bounded read and recorded."""
    padding = "<!--" + "x" * _ONE_MEBIBYTE + "-->"
    _write_task(tmp_path, "Huge", _task_xml(_exec(r"C:\huge.exe") + padding))
    _write_task(tmp_path, "Small", _task_xml(_exec(r"C:\small.exe")))

    findings = _scan(tmp_path)

    assert [finding.value for finding in findings] == [r"C:\small.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id=_CHECK_ID,
            artifact=rf"{_TASKS_DIRECTORY}\Huge",
            error=f"ValueError: file exceeds {_ONE_MEBIBYTE} bytes",
        ),
    )


def test_task_beyond_the_win32_path_limit_is_parsed(tmp_path: Path) -> None:
    """A task past the Win32 path limit is read and reported."""
    tasks_directory = _tasks_directory(tmp_path)
    deep_folder = tasks_directory
    while len(str(deep_folder / "EvilTask")) < _PAST_MAX_PATH_CHARS:
        deep_folder = (
            deep_folder
            / "TaskFolderWithAVeryLongNameThatPushesThePathPastTheWin32Limit"
        )
    task_file = deep_folder / "EvilTask"

    try:
        _write_task(
            tmp_path,
            str(task_file.relative_to(tasks_directory)),
            _task_xml(_exec(r"C:\malware.exe")),
        )

        assert [finding.value for finding in _scan(tmp_path)] == [r"C:\malware.exe"]
        assert ledger.failures() == ()
    finally:
        remove_over_length_tree(task_file, tasks_directory)


def _host_tasks(tmp_path: Path) -> Path:
    """Create a folder outside the image that holds one task file."""
    host_tasks = tmp_path / "host"
    host_tasks.mkdir()
    (host_tasks / "HostTask").write_text(_task_xml(_exec(r"C:\host.exe")))
    return host_tasks


def test_links_below_tasks_are_skipped(tmp_path: Path) -> None:
    """A link out of the image and a link back to Tasks are both skipped."""
    image = tmp_path / "image"
    _write_task(image, "Real", _task_xml(_exec(r"C:\real.exe")))
    tasks_directory = _tasks_directory(image)
    link_directory(tasks_directory / "escape", _host_tasks(tmp_path))
    link_directory(tasks_directory / "loop", tasks_directory)

    findings = _scan(image)

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_TASKS_DIRECTORY}\Real", r"C:\real.exe")
    ]


def test_tasks_directory_linking_out_of_the_image_yields_no_row(tmp_path: Path) -> None:
    """A Tasks directory that leaves the image resolves to nothing."""
    image = tmp_path / "image"
    tasks_directory = _tasks_directory(image)
    tasks_directory.parent.mkdir(parents=True)
    link_directory(tasks_directory, _host_tasks(tmp_path))

    assert _scan(image) == []


def test_folders_past_the_depth_bound_are_left_unread_and_recorded(
    tmp_path: Path,
) -> None:
    """Sixteen folder levels are walked; a deeper one is left unread and recorded."""
    _write_task(tmp_path, _KEPT_TASK, _task_xml(_exec(r"C:\kept.exe")))
    _write_task(
        tmp_path, rf"{_DEEPEST_READ_FOLDER}\d\Lost", _task_xml(_exec(r"C:\lost.exe"))
    )

    findings = _scan(tmp_path)

    assert [finding.path for finding in findings] == [
        rf"{_TASKS_DIRECTORY}\{_KEPT_TASK}"
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id=_CHECK_ID,
            artifact=rf"{_TASKS_DIRECTORY}\{_DEEPEST_READ_FOLDER}",
            error=(
                f"task folders nested more than {_MAX_FOLDER_DEPTH} deep were "
                "left unread"
            ),
        ),
    )


def test_tree_as_deep_as_the_bound_is_walked_whole(tmp_path: Path) -> None:
    """A task in the deepest folder the bound allows is reported, nothing recorded."""
    _write_task(tmp_path, _KEPT_TASK, _task_xml(_exec(r"C:\kept.exe")))

    findings = _scan(tmp_path)

    assert [finding.path for finding in findings] == [
        rf"{_TASKS_DIRECTORY}\{_KEPT_TASK}"
    ]
    assert ledger.failures() == ()


def test_task_files_past_the_file_bound_are_left_unread_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The walk stops at the file bound and says how many files it read."""
    monkeypatch.setattr(scheduled_task_files, "_MAX_TASK_FILES", 2)
    for name in ("A", "B", "C"):
        _write_task(tmp_path, name, _task_xml(_exec(rf"C:\{name}.exe")))

    findings = _scan(tmp_path)

    assert [finding.value for finding in findings] == [r"C:\A.exe", r"C:\B.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id=_CHECK_ID,
            artifact=_TASKS_DIRECTORY,
            error=(
                "more than 2 task files, only the first 2 were read; "
                "a tree this large is itself an anomaly"
            ),
        ),
    )


def test_comhandler_action_reports_the_registered_inproc_server(tmp_path: Path) -> None:
    """A ComHandler task is reported by its CLSID's DLL, so the DLL gets hashed."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    (finding,) = _scan(tmp_path, _registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"))

    assert finding.path == rf"{_TASKS_DIRECTORY}\Updater"
    assert finding.value == r"C:\ProgramData\evil.dll"
    assert finding.description == (
        f"ComHandler action activating COM class {_EVIL_CLSID} through its registered "
        "COM server."
    )


def test_comhandler_class_registered_in_the_32_bit_view_is_resolved(
    tmp_path: Path,
) -> None:
    """A class registered only under Wow6432Node is reported by its 32-bit DLL."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    findings = _scan(
        tmp_path,
        _registration(
            _EVIL_CLSID, r"C:\ProgramData\evil.dll", class_root=r"Classes\Wow6432Node"
        ),
    )

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.dll"]


def test_comhandler_action_falls_back_to_the_local_server(tmp_path: Path) -> None:
    """An out-of-process ComHandler names its LocalServer32 executable."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    (finding,) = _scan(
        tmp_path,
        _registration(_EVIL_CLSID, r"C:\ProgramData\evil.exe", "LocalServer32"),
    )

    assert finding.value == r"C:\ProgramData\evil.exe"
    assert finding.description == (
        f"ComHandler action activating COM class {_EVIL_CLSID} through its registered "
        "COM server."
    )


def test_comhandler_local_server_of_the_32_bit_view_is_resolved(tmp_path: Path) -> None:
    """COM starts a 32-bit local server for the 64-bit task host, so it is reported."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    findings = _scan(
        tmp_path,
        _registration(
            _EVIL_CLSID,
            r"C:\ProgramData\evil.exe",
            "LocalServer32",
            r"Classes\Wow6432Node",
        ),
    )

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.exe"]


@pytest.mark.parametrize(
    "local_server_root",
    ["Classes", r"Classes\Wow6432Node"],
    ids=["native local server", "32-bit local server"],
)
def test_comhandler_local_server_outranks_a_32_bit_dll(
    tmp_path: Path, local_server_root: str
) -> None:
    """COM starts the local server for the 64-bit task host when the DLL is 32-bit."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))
    keys = {
        **_registration(
            _EVIL_CLSID, r"C:\ProgramData\evil.dll", class_root=r"Classes\Wow6432Node"
        ),
        **_registration(
            _EVIL_CLSID, r"C:\ProgramData\evil.exe", "LocalServer32", local_server_root
        ),
    }

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.exe"]


def test_comhandler_native_dll_outranks_a_local_server(tmp_path: Path) -> None:
    """COM loads a native DLL into the 64-bit task host ahead of a local server."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))
    keys = {
        **_registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"),
        **_registration(_EVIL_CLSID, r"C:\ProgramData\evil.exe", "LocalServer32"),
    }

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.dll"]


def test_comhandler_without_a_registered_server_yields_no_row(tmp_path: Path) -> None:
    """A CLSID registering no server has no image to hash, sign, or classify."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))

    assert _scan(tmp_path) == []


def test_comhandler_on_an_image_without_a_software_hive_yields_no_row(
    tmp_path: Path,
) -> None:
    """An image lacking the SOFTWARE hive resolves no ComHandler class to a server."""
    _write_task(tmp_path, "Updater", _task_xml(_com_handler(_EVIL_CLSID)))
    plugin = make_plugin(ScheduledTaskFiles, tmp_path)
    setup_keys(plugin, _registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"))
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


def test_exec_and_comhandler_actions_are_both_reported(tmp_path: Path) -> None:
    """A task mixing action types yields one finding per executable action."""
    _write_task(
        tmp_path,
        "Updater",
        _task_xml(_exec(r"C:\malware.exe") + _com_handler(_EVIL_CLSID)),
    )

    findings = _scan(tmp_path, _registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"))

    assert [finding.value for finding in findings] == [
        r"C:\malware.exe",
        r"C:\ProgramData\evil.dll",
    ]


def test_software_hive_is_opened_once_however_many_comhandlers(tmp_path: Path) -> None:
    """Every ComHandler lookup reuses the one opened SOFTWARE hive."""
    for name in ("A", "B", "C"):
        _write_task(tmp_path, name, _task_xml(_com_handler(_EVIL_CLSID)))
    plugin = make_plugin(ScheduledTaskFiles, tmp_path)
    setup_keys(plugin, _registration(_EVIL_CLSID, r"C:\ProgramData\evil.dll"))

    findings = plugin.run()

    assert len(findings) == 3
    assert plugin.registry.open_hive.call_count == 1


def _policy() -> CheckPolicy:
    """Return the rules the shipped profile holds for the check."""
    return shipped_profile().policy_for(_CHECK_ID)


def _resolved_comhandler_finding(
    tmp_path: Path, task_name: str, clsid: str, server: str, signer: str
) -> Finding:
    """Report one ComHandler task and fill in what resolution would add."""
    _write_task(tmp_path, task_name, _task_xml(_com_handler(clsid)))
    (finding,) = _scan(tmp_path, _registration(clsid, server))
    return dataclasses.replace(
        finding, exists=True, signer=signer, is_lolbin=False, is_builtin=False
    )


def test_signed_os_comhandler_is_allowed_by_the_shipped_profile(tmp_path: Path) -> None:
    """A signed OS ComHandler DLL is classified INFO by the shipped profile."""
    finding = _resolved_comhandler_finding(
        tmp_path,
        r"Microsoft\Windows\EDP\EDP Auth Task",
        "{61BCD1B9-340C-40EC-9D41-D7F1C0632F05}",
        r"%SystemRoot%\System32\edptask.dll",
        "Microsoft Windows",
    )

    assert _policy().classify(finding) is Severity.INFO


def test_unsigned_comhandler_dll_is_reported_at_medium(tmp_path: Path) -> None:
    """An unsigned DLL behind a ComHandler CLSID is classified MEDIUM."""
    finding = _resolved_comhandler_finding(
        tmp_path, "Updater", _EVIL_CLSID, r"C:\ProgramData\evil.dll", ""
    )

    assert _policy().classify(finding) is Severity.MEDIUM


@pytest.mark.parametrize(
    ("signer", "expected"),
    [("Microsoft Windows", Severity.INFO), ("", Severity.LOW)],
    ids=["signed", "file-absent"],
)
def test_server_2019_shell32_comhandler_is_info_signed_and_low_without_its_file(
    signer: str, expected: Severity
) -> None:
    """The Server 2019 shell32 ComHandler is INFO when signed and LOW when absent."""
    finding = Finding(
        value=r"%SystemRoot%\system32\shell32.dll", signer=signer, check_id=_CHECK_ID
    )

    assert _policy().classify(finding) is expected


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
def test_sc_exe_rule_allows_only_start_and_config(
    value: str, signer: str, expected: MatchResult
) -> None:
    """Signer decides full versus partial; delete is refused either way."""
    finding = Finding(value=value, signer=signer)

    assert _sc_exe_rule().match_result(finding) is expected
