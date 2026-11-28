"""Tests for the Font Drivers check (T1547)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.font_drivers import FontDrivers

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_FONT_DRIVERS_KEY = r"Microsoft\Windows NT\CurrentVersion\Font Drivers"


def test_every_font_driver_value_is_reported(tmp_path: Path) -> None:
    """Each value under the Font Drivers key is reported with its DLL, as SYSTEM."""
    plugin = make_plugin(FontDrivers, tmp_path)
    setup_keys(
        plugin,
        {
            _FONT_DRIVERS_KEY: make_node(
                values={
                    "Adobe Type Manager": "atmfd.dll",
                    "Evil PS Driver": r"C:\Windows\evil_font.dll",
                }
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{_FONT_DRIVERS_KEY}\Adobe Type Manager",
            "atmfd.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"HKLM\SOFTWARE\{_FONT_DRIVERS_KEY}\Evil PS Driver",
            r"C:\Windows\evil_font.dll",
            AccessLevel.SYSTEM,
        ),
    ]
    assert {finding.check_id for finding in findings} == {"font_drivers"}


def test_description_states_that_current_windows_reads_no_font_driver(
    tmp_path: Path,
) -> None:
    """A row says win32k loaded the DLLs on older Windows and build 26100 reads none."""
    plugin = make_plugin(FontDrivers, tmp_path)
    setup_keys(
        plugin,
        {_FONT_DRIVERS_KEY: make_node(values={"Adobe Type Manager": "atmfd.dll"})},
    )

    assert [finding.description for finding in plugin.run()] == [
        "The Font Drivers key names kernel font driver DLLs that win32k loaded at "
        "boot on older Windows. Windows 10 1709 and later ship no ATMFD.DLL. On "
        "build 26100 no component reads the key, so an entry there is a leftover "
        "or a planted value."
    ]
