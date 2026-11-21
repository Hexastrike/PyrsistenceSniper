"""Tests for the TelemetryController check."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1546.telemetry_controller import (
    TelemetryController,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

_KEY = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController"
_PATH = rf"HKLM\SOFTWARE\{_KEY}"


def test_controller_command_is_reported(tmp_path: Path) -> None:
    """CompatTelRunner executes a controller Command as SYSTEM."""
    child = make_node(name="EvilCtrl", values={"Command": "C:\\evil.exe"})
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"EvilCtrl": child})})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == rf"{_PATH}\EvilCtrl\Command"
    assert findings[0].value == "C:\\evil.exe"
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_controller_maintenance_command_is_reported(tmp_path: Path) -> None:
    """MaintenanceCommand executes the same way as Command and is reported too."""
    child = make_node(name="EvilCtrl", values={"MaintenanceCommand": "C:\\evil.exe"})
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"EvilCtrl": child})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_PATH}\EvilCtrl\MaintenanceCommand", "C:\\evil.exe")
    ]


def test_controller_binary_is_reported(tmp_path: Path) -> None:
    """Binary names the DLL CompatTelRunner loads and is reported alongside Command."""
    child = make_node(name="EvilCtrl", values={"Binary": "C:\\ProgramData\\evil.dll"})
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"EvilCtrl": child})})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].value == "C:\\ProgramData\\evil.dll"
    assert findings[0].path == rf"{_PATH}\EvilCtrl\Binary"
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_binary_and_command_of_one_controller_are_both_reported(tmp_path: Path) -> None:
    """A controller carrying both a DLL and a command yields a finding for each."""
    child = make_node(
        name="EvilCtrl",
        values={"Binary": "evil.dll", "Command": "DoScheduledTelemetryRun"},
    )
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"EvilCtrl": child})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_PATH}\EvilCtrl\Binary", "evil.dll"),
        (rf"{_PATH}\EvilCtrl\Command", "DoScheduledTelemetryRun"),
    ]


def test_diagtrack_key_is_not_read(tmp_path: Path) -> None:
    """The old DiagTrack path does not exist on Windows and is left unread."""
    child = make_node(name="EvilCtrl", values={"Command": "C:\\evil.exe"})
    stale = (
        r"Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\TelemetryController"
    )
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {stale: make_node(children={"EvilCtrl": child})})

    assert plugin.run() == []


def test_command_on_the_controller_root_is_reported(tmp_path: Path) -> None:
    """A Command on the TelemetryController key itself is reported."""
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(values={"Command": "C:\\evil.exe"})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_PATH}\Command", "C:\\evil.exe")
    ]


def test_controller_without_a_payload_value_reports_nothing(tmp_path: Path) -> None:
    """A controller key with no command or binary value executes nothing."""
    child = make_node(name="SomeCtrl", values={"Other": "val"})
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"SomeCtrl": child})})

    assert plugin.run() == []


def test_bookkeeping_values_are_not_payloads(tmp_path: Path) -> None:
    """Run timestamps and result codes are bookkeeping and produce nothing."""
    child = make_node(
        name="Appraiser", values={"LastRunTime": 134309746170445826, "Result": 0}
    )
    plugin = make_plugin(TelemetryController, tmp_path)
    setup_keys(plugin, {_KEY: make_node(children={"Appraiser": child})})

    assert plugin.run() == []


def test_absent_key_reports_nothing(tmp_path: Path) -> None:
    """A host that never registered a controller has no key to read."""
    plugin = make_plugin(TelemetryController, tmp_path)
    appcompat = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
    setup_keys(plugin, {appcompat: make_node()})

    assert plugin.run() == []


def test_unsigned_binary_stays_medium_under_the_shipped_profile() -> None:
    """An unsigned DLL registered as Binary is not suppressed by the shipped profile."""
    policy = DetectionProfile.load(WINDOWS.default_profile).policy_for(
        "telemetry_controller"
    )
    finding = Finding(
        path=(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            r"\AppCompatFlags\TelemetryController\Updater\Binary"
        ),
        value=r"C:\ProgramData\evil.dll",
        check_id="telemetry_controller",
        signer="",
        is_lolbin=False,
    )

    assert policy.classify(finding) is Severity.MEDIUM


_APPRAISER_COMMAND = r"%windir%\system32\CompatTelRunner.exe -m:appraiser.dll"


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
        path=(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            r"\AppCompatFlags\TelemetryController\Updater\Command"
        ),
        value=value,
        check_id="telemetry_controller",
        signer=signer,
    )

    policy = shipped_profile().policy_for("telemetry_controller")

    assert policy.classify(finding) is expected
