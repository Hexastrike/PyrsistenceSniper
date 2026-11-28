"""Tests for the shell_launcher check of the logon shell overrides (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.shell_launcher import ShellOverride

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_USER_POLICY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
_BOOT_MAPPING_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\IniFileMapping\system.ini\boot"
)


def _reported(findings: list[Finding]) -> list[tuple[object, ...]]:
    """Return the path, value, access and command of every finding, in order."""
    return [
        (finding.path, finding.value, finding.access_gained, finding.command)
        for finding in findings
    ]


def test_custom_user_interface_shell_is_reported_for_its_user(tmp_path: Path) -> None:
    """userinit starts the Shell of a user's System policy key as that user's shell."""
    kiosk = r"C:\Users\alice\AppData\Local\kiosk.exe"
    plugin = make_plugin(
        ShellOverride, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_USER_POLICY_KEY: make_node(values={"Shell": kiosk})})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"HKU\alice\{_USER_POLICY_KEY}\Shell", kiosk, AccessLevel.USER, None)
    ]
    assert findings[0].check_id == "shell_launcher"


def test_boot_shell_mapping_is_reported_with_no_command(tmp_path: Path) -> None:
    """The boot\\Shell mapping names a registry key, so it carries no command line."""
    mapping = r"USR:Microsoft\Windows NT\CurrentVersion\Winlogon"
    plugin = make_plugin(ShellOverride, tmp_path)
    setup_keys(plugin, {_BOOT_MAPPING_KEY: make_node(values={"Shell": mapping})})

    assert _reported(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\{_BOOT_MAPPING_KEY}\Shell",
            mapping,
            AccessLevel.SYSTEM,
            "",
        )
    ]


def test_shell_of_the_machine_system_policy_key_yields_no_row(tmp_path: Path) -> None:
    """userinit reads the shell from other keys, so a Shell value here yields no row."""
    plugin = make_plugin(
        ShellOverride, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            r"Policies\Microsoft\Windows\System": make_node(
                values={"Shell": r"C:\evil.exe"}
            )
        },
    )

    assert plugin.run() == []


def test_other_values_of_the_user_policy_key_yield_no_row(tmp_path: Path) -> None:
    """The System policy key holds many settings and only Shell names a program."""
    plugin = make_plugin(
        ShellOverride, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_USER_POLICY_KEY: make_node(values={"DisableTaskMgr": 1})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (r"SYS:Microsoft\Windows NT\CurrentVersion\Winlogon", Severity.INFO),
        (r"USR:Microsoft\Windows NT\CurrentVersion\Winlogon", Severity.MEDIUM),
        (r"SYS:Microsoft\Implant", Severity.MEDIUM),
        (r"C:\evil.exe", Severity.MEDIUM),
    ],
    ids=["stock_mapping", "user_mapping", "mapping_to_another_key", "program"],
)
def test_shipped_profile_allows_only_the_stock_mapping(
    value: str, expected: Severity
) -> None:
    """The stock mapping sends the shell= line to Winlogon and is the one allowed."""
    finding = Finding(
        value=value, signer="Microsoft Windows", check_id="shell_launcher"
    )

    assert shipped_profile().policy_for("shell_launcher").classify(finding) is expected
