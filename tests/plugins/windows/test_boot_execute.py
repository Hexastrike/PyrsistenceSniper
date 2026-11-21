"""Tests for the checks of what Windows runs before user logon (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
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
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_SESSION_MANAGER = r"Control\Session Manager"
_SUBSYSTEMS_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "session_manager_subsystems"
)

_VALUE_CASES: list[tuple[type, str, str, str]] = [
    (BootExecute, _SESSION_MANAGER, "BootExecute", "evil.exe"),
    (SetupExecute, _SESSION_MANAGER, "SetupExecute", "setup_evil.exe"),
    (PlatformExecute, _SESSION_MANAGER, "PlatformExecute", "plat_evil.exe"),
    (SessionManagerExecute, _SESSION_MANAGER, "Execute", "smexec.exe"),
    (S0InitialCommand, _SESSION_MANAGER, "S0InitialCommand", "s0cmd.exe"),
    (
        ServiceControlManagerExtension,
        r"Control\ServiceControlManagerExtension",
        "evil_dll",
        r"C:\evil.dll",
    ),
    (
        SessionManagerSubSystems,
        r"Control\Session Manager\SubSystems",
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
        plugin, {rf"ControlSet001\{key}": make_node(values={value_name: value_data})}
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\ControlSet001\{key}\{value_name}", value_data)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_boot_execute_reports_each_program_of_the_list(tmp_path: Path) -> None:
    """BootExecute is a multi-string, and a program appended to it is its own row."""
    plugin = make_plugin(BootExecute, tmp_path)
    setup_keys(
        plugin,
        {
            rf"ControlSet001\{_SESSION_MANAGER}": make_node(
                values={"BootExecute": ["autocheck autochk *", r"C:\evil.exe"]}
            )
        },
    )

    assert [finding.value for finding in plugin.run()] == [
        "autocheck autochk *",
        r"C:\evil.exe",
    ]


def test_session_manager_value_of_another_check_is_not_reported(
    tmp_path: Path,
) -> None:
    """The Session Manager checks share one key and each reads only its own value."""
    plugin = make_plugin(BootExecute, tmp_path)
    setup_keys(
        plugin,
        {
            rf"ControlSet001\{_SESSION_MANAGER}": make_node(
                values={"SetupExecute": "setup_evil.exe"}
            )
        },
    )

    assert plugin.run() == []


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
    """An unsigned csrss line stays partial, so a swapped binary is not allowed."""
    finding = Finding(value=value, signer=signer, check_id="session_manager_subsystems")

    assert _SUBSYSTEMS_POLICY.classify(finding) is expected
