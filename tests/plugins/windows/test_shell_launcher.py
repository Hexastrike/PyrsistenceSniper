"""Tests for the shell_launcher check of the Shell override values (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1547.shell_launcher import ShellOverride
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_SHELL_KEYS = [
    r"Policies\Microsoft\Windows\System",
    r"Microsoft\Windows NT\CurrentVersion\IniFileMapping\system.ini\boot",
]
_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "shell_launcher"
)


@pytest.mark.parametrize("key", _SHELL_KEYS, ids=["policy", "ini_file_mapping"])
def test_shell_value_is_reported(tmp_path: Path, key: str) -> None:
    """A Shell override replaces explorer.exe for every logon on the host."""
    plugin = make_plugin(ShellOverride, tmp_path)
    setup_keys(plugin, {key: make_node(values={"Shell": r"C:\evil.exe"})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{key}\Shell", r"C:\evil.exe")
    ]
    assert findings[0].check_id == "shell_launcher"
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_other_values_of_the_policy_key_are_not_reported(tmp_path: Path) -> None:
    """The System policy key holds many settings and only Shell names a program."""
    plugin = make_plugin(ShellOverride, tmp_path)
    setup_keys(plugin, {_SHELL_KEYS[0]: make_node(values={"EnableSmartScreen": 1})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (r"SYS:Microsoft\Windows NT\CurrentVersion\Winlogon", Severity.INFO),
        (r"C:\evil.exe", Severity.MEDIUM),
    ],
    ids=["default_mapping", "program"],
)
def test_shipped_profile_allows_only_the_default_mapping(
    value: str, expected: Severity
) -> None:
    """The stock IniFileMapping entry points back at Winlogon and runs nothing."""
    finding = Finding(value=value, check_id="shell_launcher")

    assert _SHIPPED_POLICY.classify(finding) is expected
