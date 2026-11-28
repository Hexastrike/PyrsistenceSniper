"""Tests for the logon_scripts check: UserInitMprLogonScript (T1037.001)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1037.logon_scripts import LogonScripts

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys


def test_logon_script_value_is_reported_for_its_user(tmp_path: Path) -> None:
    """UserInitMprLogonScript runs at logon in the owning user's context."""
    plugin = make_plugin(
        LogonScripts, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {"Environment": make_node(values={"UserInitMprLogonScript": "evil.bat"})},
    )

    (finding,) = plugin.run()

    assert finding.path == r"HKU\alice\Environment\UserInitMprLogonScript"
    assert finding.value == "evil.bat"
    assert finding.access_gained is AccessLevel.USER
    assert finding.description == (
        "UserInitMprLogonScript in a user's Environment key runs a "
        "script at each logon of that user, in that user's own context."
    )


def test_other_environment_values_yield_no_row(tmp_path: Path) -> None:
    """An ordinary environment variable in the same key yields no finding."""
    plugin = make_plugin(
        LogonScripts, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {"Environment": make_node(values={"TEMP": r"C:\Temp"})})

    assert plugin.run() == []
