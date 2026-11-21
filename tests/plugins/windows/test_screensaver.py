"""Tests for the Screensaver check."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.screensaver import Screensaver

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_DESKTOP_KEY = r"Control Panel\Desktop"


def _run(tmp_path: Path, keys: dict[str, object]) -> list[tuple[str, str]]:
    """Run the check for one user over these keys; return each path and value."""
    plugin = make_plugin(
        Screensaver, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, keys)
    return [(finding.path, finding.value) for finding in plugin.run()]


def test_configured_screensaver_is_reported_as_the_user(tmp_path: Path) -> None:
    """The screensaver runs in the logged-on user's session, so access is USER."""
    plugin = make_plugin(
        Screensaver, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {_DESKTOP_KEY: make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})}
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == r"HKU\alice\Control Panel\Desktop\SCRNSAVE.EXE"
    assert findings[0].value == r"C:\evil.scr"
    assert findings[0].access_gained is AccessLevel.USER


def test_blank_screensaver_value_reports_nothing(tmp_path: Path) -> None:
    """A blank SCRNSAVE.EXE names no executable, so there is nothing to report."""
    desktop = make_node(values={"SCRNSAVE.EXE": "  "})

    assert _run(tmp_path, {_DESKTOP_KEY: desktop}) == []


def test_other_desktop_values_are_not_reported(tmp_path: Path) -> None:
    """Only SCRNSAVE.EXE names the screensaver, so other values yield no finding."""
    desktop = make_node(values={"Wallpaper": r"C:\img.jpg", "ScreenSaveActive": "1"})

    assert _run(tmp_path, {_DESKTOP_KEY: desktop}) == []


def test_value_under_another_key_is_not_read(tmp_path: Path) -> None:
    """A SCRNSAVE.EXE value outside Control Panel\\Desktop configures nothing."""
    elsewhere = make_node(values={"SCRNSAVE.EXE": r"C:\evil.scr"})

    assert _run(tmp_path, {r"Control Panel\Colors": elsewhere}) == []
