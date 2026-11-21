"""Tests for the CmdAutoRun check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.cmd_autorun import CmdAutoRun

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_AUTORUN = make_node(values={"AutoRun": r"C:\evil_autorun.cmd"})


def test_machine_autorun_is_reported(tmp_path: Path) -> None:
    """An AutoRun value under Command Processor produces an HKLM finding."""
    plugin = make_plugin(CmdAutoRun, tmp_path)
    setup_keys(plugin, {r"Microsoft\Command Processor": _AUTORUN})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == r"HKLM\SOFTWARE\Microsoft\Command Processor\AutoRun"
    assert findings[0].value == r"C:\evil_autorun.cmd"
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].check_id == "cmd_autorun"


def test_autorun_of_the_32_bit_view_is_reported(tmp_path: Path) -> None:
    """A 32-bit cmd.exe reads AutoRun from Wow6432Node, so that view is read too."""
    plugin = make_plugin(CmdAutoRun, tmp_path)
    setup_keys(plugin, {r"Wow6432Node\Microsoft\Command Processor": _AUTORUN})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Command Processor\AutoRun",
            r"C:\evil_autorun.cmd",
        )
    ]


def test_user_autorun_is_reported_under_the_user(tmp_path: Path) -> None:
    """A user's own AutoRun needs no administrator and is reported as that user's."""
    plugin = make_plugin(
        CmdAutoRun, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.return_value = None
    setup_keys(plugin, {r"SOFTWARE\Microsoft\Command Processor": _AUTORUN})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\SOFTWARE\Microsoft\Command Processor\AutoRun",
            r"C:\evil_autorun.cmd",
            AccessLevel.USER,
        )
    ]
