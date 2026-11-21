"""Tests for the AppPaths check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.app_paths import AppPaths

from .conftest import make_node, make_plugin, setup_hklm

if TYPE_CHECKING:
    from pathlib import Path

_APP_PATHS_KEY = r"Microsoft\Windows\CurrentVersion\App Paths"


class TestAppPaths:
    """AppPaths reports the default value of every program-name subkey."""

    def test_entry_is_reported_under_its_own_key(self, tmp_path: Path) -> None:
        """An App Paths (Default) names the binary a bare command name launches."""
        child = make_node(
            name="evil.exe",
            values={"(Default)": "C:\\malware\\evil.exe"},
        )
        plugin = make_plugin(AppPaths, tmp_path)
        setup_hklm(
            plugin, make_node(children={"evil.exe": child}), key_path=_APP_PATHS_KEY
        )

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\evil.exe"
        )
        assert findings[0].value == "C:\\malware\\evil.exe"
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_entry_without_default_value_is_not_reported(self, tmp_path: Path) -> None:
        """A child key naming no executable launches nothing and is not reported."""
        child = make_node(name="nodefault.exe", values={"Path": "C:\\somewhere"})
        plugin = make_plugin(AppPaths, tmp_path)
        setup_hklm(
            plugin,
            make_node(children={"nodefault.exe": child}),
            key_path=_APP_PATHS_KEY,
        )

        assert plugin.run() == []
