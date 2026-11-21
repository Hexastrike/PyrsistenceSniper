"""Tests for the DiskCleanupHandler check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.disk_cleanup import DiskCleanupHandler

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_VOLUME_CACHES_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
_CLSID = "{C0E13E61-0CC6-11D1-BBB6-0060978B2AE6}"
_HANDLER_PATH = rf"HKLM\SOFTWARE\{_VOLUME_CACHES_KEY}\OldFiles"


def _handlers(default_value: object) -> object:
    """Build the VolumeCaches key holding one handler with this default value."""
    handler = make_node(name="OldFiles", values={"(Default)": default_value})
    return make_node(children={"OldFiles": handler})


def _server(dll_path: str) -> object:
    """Build an InprocServer32 key naming one DLL."""
    return make_node(name="InprocServer32", values={"(Default)": dll_path})


class TestDiskCleanupHandler:
    """DiskCleanupHandler resolves each VolumeCaches handler CLSID to its DLL."""

    def test_handler_is_reported_by_the_dll_it_loads(self, tmp_path: Path) -> None:
        """A handler CLSID resolving to a DLL names the code cleanmgr.exe loads."""
        plugin = make_plugin(DiskCleanupHandler, tmp_path)
        setup_keys(
            plugin,
            {
                _VOLUME_CACHES_KEY: _handlers(_CLSID),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _server("C:\\evil.dll"),
            },
        )

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == _HANDLER_PATH
        assert findings[0].value == "C:\\evil.dll"
        assert findings[0].description == DiskCleanupHandler.definition.description
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_server_registered_only_in_the_32_bit_view_is_resolved(
        self, tmp_path: Path
    ) -> None:
        """A handler whose class sits under Wow6432Node still names its DLL."""
        plugin = make_plugin(DiskCleanupHandler, tmp_path)
        setup_keys(
            plugin,
            {
                _VOLUME_CACHES_KEY: _handlers(_CLSID),
                rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32": _server(
                    "C:\\wow.dll"
                ),
            },
        )

        assert [(finding.path, finding.value) for finding in plugin.run()] == [
            (_HANDLER_PATH, "C:\\wow.dll")
        ]

    def test_handler_without_com_server_is_still_reported(self, tmp_path: Path) -> None:
        """A handler whose CLSID resolves nowhere is reported by its CLSID."""
        plugin = make_plugin(DiskCleanupHandler, tmp_path)
        setup_keys(plugin, {_VOLUME_CACHES_KEY: _handlers(_CLSID)})

        findings = plugin.run()

        assert [(finding.path, finding.value) for finding in findings] == [
            (_HANDLER_PATH, _CLSID)
        ]
        assert findings[0].description.startswith(
            "A Disk Cleanup handler is registered whose CLSID has no InprocServer32"
        )

    def test_default_value_that_is_no_clsid_is_not_a_handler(
        self, tmp_path: Path
    ) -> None:
        """A (Default) that is not a CLSID registers no COM server to resolve."""
        plugin = make_plugin(DiskCleanupHandler, tmp_path)
        setup_keys(plugin, {_VOLUME_CACHES_KEY: _handlers("not-a-clsid")})

        assert plugin.run() == []
