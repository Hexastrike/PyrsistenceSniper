"""Tests for the TelemetryController check."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.telemetry_controller import (
    TelemetryController,
)

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

_CHECK_ID = TelemetryController.definition.id
_APPCOMPAT_FLAGS_KEY = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
_KEY = rf"{_APPCOMPAT_FLAGS_KEY}\TelemetryController"
_PATH = rf"HKLM\SOFTWARE\{_KEY}"
_CONTROLLER = "EvilCtrl"
_CONTROLLER_PATH = rf"{_PATH}\{_CONTROLLER}"
_APPRAISER_COMMAND = r"%windir%\system32\CompatTelRunner.exe -m:appraiser.dll"


def _controller(
    values: dict[str, object], name: str = _CONTROLLER
) -> dict[str, object]:
    """Wire the TelemetryController key holding one controller with these values."""
    return {_KEY: make_node(children={name: make_node(name=name, values=values)})}


def _rows(
    tmp_path: Path, keys: dict[str, object]
) -> list[tuple[str, str, AccessLevel]]:
    """Run the check over these keys and return each row's path, value and access."""
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, keys)
    return [
        (finding.path, finding.value, finding.access_gained) for finding in plugin.run()
    ]


def _shipped_severity(finding: Finding) -> Severity:
    """Classify a finding of this check under the shipped profile."""
    return shipped_profile().policy_for(_CHECK_ID).classify(finding)


def test_controller_command_is_reported(tmp_path: Path) -> None:
    """CompatTelRunner executes a controller Command as SYSTEM."""
    assert _rows(tmp_path, _controller({"Command": r"C:\evil.exe"})) == [
        (rf"{_CONTROLLER_PATH}\Command", r"C:\evil.exe", AccessLevel.SYSTEM)
    ]


def test_controller_maintenance_command_is_reported(tmp_path: Path) -> None:
    """MaintenanceCommand executes the same way as Command and is reported too."""
    assert _rows(tmp_path, _controller({"MaintenanceCommand": r"C:\evil.exe"})) == [
        (
            rf"{_CONTROLLER_PATH}\MaintenanceCommand",
            r"C:\evil.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_controller_binary_is_reported(tmp_path: Path) -> None:
    """Binary names the DLL CompatTelRunner loads and is reported alongside Command."""
    assert _rows(tmp_path, _controller({"Binary": r"C:\ProgramData\evil.dll"})) == [
        (rf"{_CONTROLLER_PATH}\Binary", r"C:\ProgramData\evil.dll", AccessLevel.SYSTEM)
    ]


def test_binary_and_command_of_one_controller_are_both_reported(tmp_path: Path) -> None:
    """A controller carrying both a DLL and a command yields a finding for each."""
    keys = _controller({"Binary": "evil.dll", "Command": "DoScheduledTelemetryRun"})

    assert _rows(tmp_path, keys) == [
        (rf"{_CONTROLLER_PATH}\Binary", "evil.dll", AccessLevel.SYSTEM),
        (
            rf"{_CONTROLLER_PATH}\Command",
            "DoScheduledTelemetryRun",
            AccessLevel.SYSTEM,
        ),
    ]


def test_diagtrack_key_is_left_unread(tmp_path: Path) -> None:
    """A TelemetryController key under DiagTrack lies outside the key Windows reads."""
    diagtrack_key = (
        r"Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\TelemetryController"
    )
    controller = make_node(name="EvilCtrl", values={"Command": r"C:\evil.exe"})
    keys = {diagtrack_key: make_node(children={"EvilCtrl": controller})}

    assert _rows(tmp_path, keys) == []


def test_command_on_the_controller_root_is_reported(tmp_path: Path) -> None:
    """A Command on the TelemetryController key itself is reported."""
    keys = {_KEY: make_node(values={"Command": r"C:\evil.exe"})}

    assert _rows(tmp_path, keys) == [
        (rf"{_PATH}\Command", r"C:\evil.exe", AccessLevel.SYSTEM)
    ]


def test_controller_without_a_payload_value_reports_nothing(tmp_path: Path) -> None:
    """A controller key with no command or binary value executes nothing."""
    assert _rows(tmp_path, _controller({"Other": "val"}, name="SomeCtrl")) == []


def test_bookkeeping_values_yield_no_row(tmp_path: Path) -> None:
    """Run timestamps and result codes are bookkeeping and produce nothing."""
    bookkeeping = {"LastRunTime": 134_309_746_170_445_826, "Result": 0}

    assert _rows(tmp_path, _controller(bookkeeping, name="Appraiser")) == []


def test_absent_key_reports_nothing(tmp_path: Path) -> None:
    """A host without a TelemetryController key has no controller to report."""
    assert _rows(tmp_path, {_APPCOMPAT_FLAGS_KEY: make_node()}) == []


def test_unsigned_binary_stays_medium_under_the_shipped_profile() -> None:
    """The shipped profile keeps an unsigned DLL registered as Binary at MEDIUM."""
    finding = Finding(
        path=rf"{_CONTROLLER_PATH}\Binary",
        value=r"C:\ProgramData\evil.dll",
        check_id=_CHECK_ID,
        signer="",
        is_lolbin=False,
    )

    assert _shipped_severity(finding) is Severity.MEDIUM


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        pytest.param(
            _APPRAISER_COMMAND,
            "Microsoft Windows",
            Severity.INFO,
            id="signed_appraiser",
        ),
        pytest.param(_APPRAISER_COMMAND, "", Severity.LOW, id="unsigned_appraiser"),
        pytest.param(
            r"C:\ProgramData\upd.exe", "", Severity.MEDIUM, id="planted_command"
        ),
        pytest.param(
            r"C:\ProgramData\CompatTelRunner.exe",
            "Microsoft Windows",
            Severity.MEDIUM,
            id="appraiser_name_outside_system32",
        ),
    ],
)
def test_shipped_profile_allows_only_the_inbox_appraiser_command(
    value: str, signer: str, expected: Severity
) -> None:
    """Only the genuine CompatTelRunner command is suppressed under the controller."""
    finding = Finding(
        path=rf"{_CONTROLLER_PATH}\Command",
        value=value,
        check_id=_CHECK_ID,
        signer=signer,
    )

    assert _shipped_severity(finding) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("DoScheduledTelemetryRun", Severity.INFO),
        ("RunUpdate invsvc", Severity.INFO),
        ("RunImplant", Severity.MEDIUM),
    ],
    ids=["appraiser_entry_point", "inventory_entry_point", "other_name"],
)
def test_inbox_entry_point_name_is_info_without_a_signer(
    value: str, expected: Severity
) -> None:
    """An inbox appraiser entry point is a name with no file, so it rates by value."""
    finding = Finding(
        path=rf"{_CONTROLLER_PATH}\Command", value=value, check_id=_CHECK_ID
    )

    assert _shipped_severity(finding) is expected
