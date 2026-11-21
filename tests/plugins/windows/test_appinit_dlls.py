"""Tests for the AppInitDlls check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.appinit_dlls import AppInitDlls

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_NATIVE_KEY = r"Microsoft\Windows NT\CurrentVersion\Windows"
_WOW64_KEY = r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
_NATIVE_PATH = rf"HKLM\SOFTWARE\{_NATIVE_KEY}\AppInit_DLLs"
_WOW64_PATH = rf"HKLM\SOFTWARE\{_WOW64_KEY}\AppInit_DLLs"


def _run(tmp_path: Path, keys: dict[str, object]) -> list[tuple[str, str]]:
    """Run the check over the wired keys and return each finding's path and value."""
    plugin = make_plugin(AppInitDlls, tmp_path)
    setup_keys(plugin, keys)
    return [(finding.path, finding.value) for finding in plugin.run()]


class TestAppInitDlls:
    """AppInitDlls splits the DLL list and annotates it with the loader switches."""

    def test_each_listed_dll_is_its_own_finding(self, tmp_path: Path) -> None:
        """Every DLL in the space-separated list is loaded, so each is its own row."""
        node = make_node(
            values={
                "AppInit_DLLs": "C:\\evil.dll C:\\bad.dll",
                "LoadAppInit_DLLs": 1,
                "RequireSignedAppInit_DLLs": 0,
            }
        )

        rows = _run(tmp_path, {_NATIVE_KEY: node})

        switches = "[LoadAppInit_DLLs=1, RequireSignedAppInit_DLLs=0]"
        assert rows == [
            (_NATIVE_PATH, f"C:\\evil.dll {switches}"),
            (_NATIVE_PATH, f"C:\\bad.dll {switches}"),
        ]

    def test_comma_separated_list_is_split(self, tmp_path: Path) -> None:
        """Windows accepts commas between the DLLs as well as spaces."""
        node = make_node(values={"AppInit_DLLs": "a.dll, b.dll,c.dll"})

        rows = _run(tmp_path, {_NATIVE_KEY: node})

        assert rows == [
            (_NATIVE_PATH, "a.dll"),
            (_NATIVE_PATH, "b.dll"),
            (_NATIVE_PATH, "c.dll"),
        ]

    def test_disabled_loader_is_marked_inactive(self, tmp_path: Path) -> None:
        """A disabled loader can be re-enabled, so the DLL is reported as INACTIVE."""
        node = make_node(
            values={"AppInit_DLLs": "C:\\sneaky.dll", "LoadAppInit_DLLs": 0}
        )

        rows = _run(tmp_path, {_NATIVE_KEY: node})

        assert rows == [
            (_NATIVE_PATH, "C:\\sneaky.dll [LoadAppInit_DLLs=0 (INACTIVE)]")
        ]

    def test_32_bit_view_is_reported_under_its_own_path(self, tmp_path: Path) -> None:
        """The list 32-bit processes load lives under Wow6432Node and is read too."""
        node = make_node(values={"AppInit_DLLs": "C:\\wow.dll"})

        rows = _run(tmp_path, {_WOW64_KEY: node})

        assert rows == [(_WOW64_PATH, "C:\\wow.dll")]

    def test_resolution_reads_the_dll_and_not_the_annotation(
        self, tmp_path: Path
    ) -> None:
        """The switches appended to the value never reach the file resolution."""
        node = make_node(values={"AppInit_DLLs": "C:\\evil.dll", "LoadAppInit_DLLs": 1})
        plugin = make_plugin(AppInitDlls, tmp_path)
        setup_keys(plugin, {_NATIVE_KEY: node})

        (finding,) = plugin.run()

        assert finding.command == "C:\\evil.dll"
        assert finding.access_gained is AccessLevel.SYSTEM

    def test_empty_list_reports_nothing(self, tmp_path: Path) -> None:
        """Windows ships this value present and empty, which loads nothing."""
        node = make_node(values={"AppInit_DLLs": ""})

        assert _run(tmp_path, {_NATIVE_KEY: node}) == []

    def test_multi_string_list_is_reported_per_dll(self, tmp_path: Path) -> None:
        """A list stored as a multi-string yields one finding per DLL."""
        node = make_node(values={"AppInit_DLLs": ["C:\\one.dll", "C:\\two.dll"]})

        rows = _run(tmp_path, {_NATIVE_KEY: node})

        assert rows == [(_NATIVE_PATH, "C:\\one.dll"), (_NATIVE_PATH, "C:\\two.dll")]
