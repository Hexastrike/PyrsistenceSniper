"""Tests for the appdomain_manager check (T1574.014)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1574.appdomain_manager import (
    AppDomainManagerInjection,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_KEY = r"ControlSet001\Control\Session Manager\Environment"
_MACHINE_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment"
_USER_KEY = "Environment"


def test_machine_variables_are_reported_as_system(tmp_path: Path) -> None:
    """Both variables of the machine Environment key are rows; PATH is not."""
    plugin = make_plugin(AppDomainManagerInjection, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={
                    "APPDOMAIN_MANAGER_TYPE": "Evil.Manager",
                    "APPDOMAIN_MANAGER_ASM": "EvilAssembly, Version=1.0.0.0",
                    "PATH": r"C:\Windows",
                }
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            _MACHINE_PATH + r"\APPDOMAIN_MANAGER_ASM",
            "EvilAssembly, Version=1.0.0.0",
            AccessLevel.SYSTEM,
        ),
        (
            _MACHINE_PATH + r"\APPDOMAIN_MANAGER_TYPE",
            "Evil.Manager",
            AccessLevel.SYSTEM,
        ),
    ]


def test_user_variables_are_reported_for_their_owner(tmp_path: Path) -> None:
    """A variable in a user's own Environment key reaches that user's processes."""
    plugin = make_plugin(
        AppDomainManagerInjection, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _USER_KEY: make_node(
                values={"APPDOMAIN_MANAGER_ASM": "EvilAssembly", "TEMP": r"C:\Temp"}
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\Environment\APPDOMAIN_MANAGER_ASM",
            "EvilAssembly",
            AccessLevel.USER,
        )
    ]
