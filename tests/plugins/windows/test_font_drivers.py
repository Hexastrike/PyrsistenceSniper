"""Tests for the Font Drivers check (T1547)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.font_drivers import FontDrivers

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path


def test_every_font_driver_value_is_reported(tmp_path: Path) -> None:
    """Any value under the Font Drivers key names a DLL loaded at boot."""
    plugin = make_plugin(FontDrivers, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\Windows NT\CurrentVersion\Font Drivers": make_node(
                values={"Evil PS Driver": r"C:\Windows\evil_font.dll"}
            )
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
            r"\Evil PS Driver",
            r"C:\Windows\evil_font.dll",
        )
    ]
    assert findings[0].check_id == "font_drivers"
    assert findings[0].access_gained is AccessLevel.SYSTEM
