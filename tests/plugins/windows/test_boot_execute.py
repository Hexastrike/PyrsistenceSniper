"""Tests for the checks of what Windows runs before user logon (T1547)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.boot_execute import (
    BootExecute,
    BootVerificationProgram,
    PlatformExecute,
    S0InitialCommand,
    ServiceControlManagerExtension,
    SessionManagerExecute,
    SessionManagerSubSystems,
    SetupExecute,
)

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

_ACTIVE_CONTROL_SET = "ControlSet001"
_SESSION_MANAGER_KEY = r"Control\Session Manager"
_ACTIVE_SESSION_MANAGER_KEY = rf"{_ACTIVE_CONTROL_SET}\{_SESSION_MANAGER_KEY}"
_PENDING_UPDATE_QUEUE = (
    r"C:\Windows\System32\poqexec.exe /display_progress \SystemRoot\WinSxS\pending.xml"
)

_VALUE_CASES: list[tuple[type, str, str, str]] = [
    (BootExecute, _SESSION_MANAGER_KEY, "BootExecute", "evil.exe"),
    (SetupExecute, _SESSION_MANAGER_KEY, "SetupExecute", "setup_evil.exe"),
    (PlatformExecute, _SESSION_MANAGER_KEY, "PlatformExecute", "plat_evil.exe"),
    (SessionManagerExecute, _SESSION_MANAGER_KEY, "Execute", "smexec.exe"),
    (S0InitialCommand, _SESSION_MANAGER_KEY, "S0InitialCommand", "s0cmd.exe"),
    (
        ServiceControlManagerExtension,
        r"Control\ServiceControlManagerExtension",
        "evil_dll",
        r"C:\evil.dll",
    ),
    (
        SessionManagerSubSystems,
        rf"{_SESSION_MANAGER_KEY}\SubSystems",
        "Windows",
        r"%SystemRoot%\system32\evil.exe",
    ),
    (
        BootVerificationProgram,
        r"Control\BootVerificationProgram",
        "ImagePath",
        r"C:\evil_bootverify.exe",
    ),
]


@pytest.mark.parametrize(
    ("plugin_cls", "key", "value_name", "value_data"),
    _VALUE_CASES,
    ids=[case[0].__name__ for case in _VALUE_CASES],
)
def test_value_is_read_from_the_active_control_set(
    tmp_path: Path, plugin_cls: type, key: str, value_name: str, value_data: str
) -> None:
    """Each check reports its value at the key it declares, as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {rf"{_ACTIVE_CONTROL_SET}\{key}": make_node(values={value_name: value_data})},
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\{_ACTIVE_CONTROL_SET}\{key}\{value_name}", value_data)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_boot_execute_reports_each_program_of_the_list(tmp_path: Path) -> None:
    """BootExecute is a multi-string, and a program appended to it is its own row."""
    plugin = make_plugin(BootExecute, tmp_path)
    setup_keys(
        plugin,
        {
            _ACTIVE_SESSION_MANAGER_KEY: make_node(
                values={"BootExecute": ["autocheck autochk *", r"C:\evil.exe"]}
            )
        },
    )

    assert [finding.value for finding in plugin.run()] == [
        "autocheck autochk *",
        r"C:\evil.exe",
    ]


def test_session_manager_value_of_another_check_is_left_out(tmp_path: Path) -> None:
    """The Session Manager checks share one key and each reads only its own value."""
    plugin = make_plugin(BootExecute, tmp_path)
    setup_keys(
        plugin,
        {
            _ACTIVE_SESSION_MANAGER_KEY: make_node(
                values={"SetupExecute": "setup_evil.exe"}
            )
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"),
    [
        (BootExecute, "BootExecuteNoPnpSync"),
        (SetupExecute, "SetupExecuteNoPnpSync"),
    ],
    ids=["boot_execute", "setup_execute"],
)
def test_no_pnp_sync_value_is_reported(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """smss.exe runs a NoPnpSync list the same way as the value it is named after."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {_ACTIVE_SESSION_MANAGER_KEY: make_node(values={value_name: ["native.exe"]})},
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"HKLM\SYSTEM\{_ACTIVE_SESSION_MANAGER_KEY}\{value_name}", "native.exe")
    ]


def test_boot_execute_description_ties_the_default_to_boot_execute(
    tmp_path: Path,
) -> None:
    """A BootExecuteNoPnpSync row names BootExecute as the value with the default."""
    plugin = make_plugin(BootExecute, tmp_path)
    setup_keys(
        plugin,
        {
            _ACTIVE_SESSION_MANAGER_KEY: make_node(
                values={"BootExecuteNoPnpSync": ["native.exe"]}
            )
        },
    )

    findings = plugin.run()

    assert "The default of BootExecute is 'autocheck autochk *'." in (
        findings[0].description
    )


def test_setup_execute_description_names_the_pending_update_queue(
    tmp_path: Path,
) -> None:
    """Every SetupExecute row carries a description that names the poqexec.exe queue."""
    plugin = make_plugin(SetupExecute, tmp_path)
    setup_keys(
        plugin,
        {
            _ACTIVE_SESSION_MANAGER_KEY: make_node(
                values={"SetupExecute": [_PENDING_UPDATE_QUEUE]}
            )
        },
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [_PENDING_UPDATE_QUEUE]
    assert "to a poqexec.exe command while updates are pending" in (
        findings[0].description
    )


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (
            r"%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows",
            "Microsoft Windows",
            Severity.INFO,
        ),
        (r"%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows", "", Severity.LOW),
        (r"%SystemRoot%\system32\evil.exe", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=["signed_csrss", "unsigned_csrss", "other_program"],
)
def test_shipped_profile_allows_only_a_signed_csrss_subsystem(
    value: str, signer: str, expected: Severity
) -> None:
    """Only a signed csrss line rates INFO, so a swapped binary rates higher."""
    finding = Finding(value=value, signer=signer, check_id="session_manager_subsystems")

    policy = shipped_profile().policy_for("session_manager_subsystems")

    assert policy.classify(finding) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("autocheck autochk *", Severity.INFO),
        ("autocheck autochk /q /v *", Severity.INFO),
        ("autocheck autochkx *", Severity.MEDIUM),
        ("autocheck autochk\N{IDEOGRAPHIC SPACE}implant *", Severity.MEDIUM),
        ("autocheck\N{NO-BREAK SPACE}autochk *", Severity.MEDIUM),
    ],
    ids=[
        "autochk",
        "autochk-quiet-verbose",
        "autochk-lookalike-image",
        "autochk-joined-by-ideographic-space",
        "autocheck-joined-by-no-break-space",
    ],
)
def test_shipped_profile_allows_only_the_stock_disk_check(
    value: str, expected: Severity
) -> None:
    """The stock autochk line rates INFO by value; a signed look-alike stays MEDIUM."""
    finding = Finding(value=value, signer="Microsoft Windows", check_id="boot_execute")

    assert shipped_profile().policy_for("boot_execute").classify(finding) is expected


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (_PENDING_UPDATE_QUEUE, "Microsoft Windows", Severity.INFO),
        (_PENDING_UPDATE_QUEUE, "", Severity.LOW),
        (r"C:\ProgramData\poqexec.exe", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=["signed-update-queue", "unsigned-update-queue", "poqexec-name-elsewhere"],
)
def test_shipped_profile_allows_the_signed_pending_update_queue(
    value: str, signer: str, expected: Severity
) -> None:
    """The poqexec.exe servicing queue rates INFO only when Microsoft-signed."""
    finding = Finding(value=value, signer=signer, check_id="setup_execute")

    assert shipped_profile().policy_for("setup_execute").classify(finding) is expected
