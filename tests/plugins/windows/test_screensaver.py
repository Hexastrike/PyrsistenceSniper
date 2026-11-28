"""Tests for the Screensaver check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.screensaver import Screensaver

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path


def _rows(
    tmp_path: Path, keys: dict[str, object], *usernames: str
) -> list[tuple[str, str, AccessLevel]]:
    """Run the check for these users over these keys; return path, value and access."""
    plugin = make_plugin(
        Screensaver, tmp_path, user_profiles=make_user_profiles(*usernames)
    )
    setup_keys(plugin, keys)
    return [
        (finding.path, finding.value, finding.access_gained) for finding in plugin.run()
    ]


def test_configured_screensaver_is_reported_as_the_user(tmp_path: Path) -> None:
    """The screensaver runs in the logged-on user's session, so access is USER."""
    desktop = make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})

    assert _rows(tmp_path, {r"Control Panel\Desktop": desktop}, "alice") == [
        (
            r"HKU\alice\Control Panel\Desktop\SCRNSAVE.EXE",
            r"C:\evil.scr",
            AccessLevel.USER,
        )
    ]


def test_screensaver_forced_by_policy_is_reported(tmp_path: Path) -> None:
    """A screensaver forced by the user's policy is reported under the policy key."""
    policy_key = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"
    policy = make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})

    assert _rows(tmp_path, {policy_key: policy}, "alice") == [
        (
            rf"HKU\alice\{policy_key}\SCRNSAVE.EXE",
            r"C:\evil.scr",
            AccessLevel.USER,
        )
    ]


def test_every_users_hive_is_read(tmp_path: Path) -> None:
    """Each user's NTUSER.DAT is read, and each row is reported under its user."""
    desktop = make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})

    rows = _rows(tmp_path, {r"Control Panel\Desktop": desktop}, "alice", "bob")

    assert [path for path, _value, _access in rows] == [
        r"HKU\alice\Control Panel\Desktop\SCRNSAVE.EXE",
        r"HKU\bob\Control Panel\Desktop\SCRNSAVE.EXE",
    ]


def test_blank_screensaver_value_reports_nothing(tmp_path: Path) -> None:
    """A blank SCRNSAVE.EXE names no executable, so there is nothing to report."""
    desktop = make_node(values={"SCRNSAVE.EXE": "  "})

    assert _rows(tmp_path, {r"Control Panel\Desktop": desktop}, "alice") == []


def test_other_desktop_values_yield_no_row(tmp_path: Path) -> None:
    """Only SCRNSAVE.EXE names the screensaver, so other values yield no finding."""
    desktop = make_node(values={"Wallpaper": r"C:\img.jpg", "ScreenSaveActive": "1"})

    assert _rows(tmp_path, {r"Control Panel\Desktop": desktop}, "alice") == []


def test_value_under_another_key_yields_no_row(tmp_path: Path) -> None:
    """A SCRNSAVE.EXE value under Control Panel\\Colors configures nothing."""
    elsewhere = make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})

    assert _rows(tmp_path, {r"Control Panel\Colors": elsewhere}, "alice") == []
