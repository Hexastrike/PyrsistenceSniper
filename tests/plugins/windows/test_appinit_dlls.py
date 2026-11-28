"""Tests for the AppInit DLLs check (T1546.010)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.appinit_dlls import AppInitDlls

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_NATIVE_KEY = r"Microsoft\Windows NT\CurrentVersion\Windows"
_WOW64_KEY = rf"Wow6432Node\{_NATIVE_KEY}"
_NATIVE_PATH = rf"HKLM\SOFTWARE\{_NATIVE_KEY}\AppInit_DLLs"
_WOW64_PATH = rf"HKLM\SOFTWARE\{_WOW64_KEY}\AppInit_DLLs"
_EVIL_DLL = r"C:\evil.dll"
_BAD_DLL = r"C:\bad.dll"
_LOADING = {"LoadAppInit_DLLs": 1}
_LOADING_SWITCHES = "[LoadAppInit_DLLs=1]"


def _run(tmp_path: Path, keys: dict[str, object]) -> list[tuple[str, str]]:
    """Run the check over the wired keys and return each finding's path and value."""
    plugin = make_plugin(AppInitDlls, tmp_path)
    setup_keys(plugin, keys)
    return [(finding.path, finding.value) for finding in plugin.run()]


def test_each_listed_dll_is_its_own_row(tmp_path: Path) -> None:
    """Every DLL of the space-separated list is loaded, so each is its own row."""
    node = make_node(
        values={
            "AppInit_DLLs": f"{_EVIL_DLL} {_BAD_DLL}",
            "LoadAppInit_DLLs": 1,
            "RequireSignedAppInit_DLLs": 0,
        }
    )

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    switches = "[LoadAppInit_DLLs=1, RequireSignedAppInit_DLLs=0]"
    assert rows == [
        (_NATIVE_PATH, f"{_EVIL_DLL} {switches}"),
        (_NATIVE_PATH, f"{_BAD_DLL} {switches}"),
    ]


def test_comma_separated_list_is_split(tmp_path: Path) -> None:
    """kernel32 accepts commas between the DLLs as well as spaces."""
    node = make_node(values={"AppInit_DLLs": "a.dll, b.dll,c.dll", **_LOADING})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [
        (_NATIVE_PATH, f"a.dll {_LOADING_SWITCHES}"),
        (_NATIVE_PATH, f"b.dll {_LOADING_SWITCHES}"),
        (_NATIVE_PATH, f"c.dll {_LOADING_SWITCHES}"),
    ]


def test_list_splits_at_spaces_and_commas_alone(tmp_path: Path) -> None:
    """A no-break space or a tab stays inside the DLL path kernel32 passes on."""
    disguised = "C:\\ProgramData\\Intel\N{NO-BREAK SPACE}Graphics\\igfx.dll"
    node = make_node(values={"AppInit_DLLs": f"{disguised} a.dll\tb.dll", **_LOADING})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [
        (_NATIVE_PATH, f"{disguised} {_LOADING_SWITCHES}"),
        (_NATIVE_PATH, f"a.dll\tb.dll {_LOADING_SWITCHES}"),
    ]


def test_disabled_loader_is_marked_inactive(tmp_path: Path) -> None:
    """A disabled loader can be re-enabled, so the DLL is reported as INACTIVE."""
    node = make_node(values={"AppInit_DLLs": _EVIL_DLL, "LoadAppInit_DLLs": 0})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [(_NATIVE_PATH, f"{_EVIL_DLL} [LoadAppInit_DLLs=0 (INACTIVE)]")]


def test_list_without_load_switch_is_marked_inactive(tmp_path: Path) -> None:
    """kernel32 loads the list only for a nonzero LoadAppInit_DLLs DWORD."""
    node = make_node(values={"AppInit_DLLs": _EVIL_DLL})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [(_NATIVE_PATH, f"{_EVIL_DLL} [LoadAppInit_DLLs unset (INACTIVE)]")]


def test_any_nonzero_load_switch_arms_the_list(tmp_path: Path) -> None:
    """kernel32 loads the list for every nonzero LoadAppInit_DLLs DWORD, 2 included."""
    node = make_node(values={"AppInit_DLLs": _EVIL_DLL, "LoadAppInit_DLLs": 2})
    plugin = make_plugin(AppInitDlls, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: node})

    (finding,) = plugin.run()

    assert finding.value == f"{_EVIL_DLL} [LoadAppInit_DLLs=2]"
    assert "LoadAppInit_DLLs is a nonzero DWORD" in finding.description


@pytest.mark.parametrize(
    "load_switch",
    [pytest.param("1", id="string"), pytest.param(["1"], id="multi-string")],
)
def test_string_load_switch_is_marked_inactive(
    tmp_path: Path, load_switch: object
) -> None:
    """A string switch fails kernel32's DWORD read, so the list stays unloaded."""
    node = make_node(
        values={"AppInit_DLLs": _EVIL_DLL, "LoadAppInit_DLLs": load_switch}
    )

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [
        (_NATIVE_PATH, f"{_EVIL_DLL} [LoadAppInit_DLLs non-DWORD (INACTIVE)]")
    ]


def test_undecoded_load_switch_carries_no_inactive_mark(tmp_path: Path) -> None:
    """pyregf leaves a 3-byte REG_DWORD as bytes, which RegGetValueW still reads."""
    node = make_node(values={"AppInit_DLLs": _EVIL_DLL, "LoadAppInit_DLLs": b"\0\0\0"})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [(_NATIVE_PATH, f"{_EVIL_DLL} [LoadAppInit_DLLs unreadable]")]


def test_32_bit_view_is_reported_under_its_own_path(tmp_path: Path) -> None:
    """The list 32-bit processes load lives under Wow6432Node and is read too."""
    node = make_node(values={"AppInit_DLLs": r"C:\wow.dll", **_LOADING})

    rows = _run(tmp_path, {_WOW64_KEY: node})

    assert rows == [(_WOW64_PATH, rf"C:\wow.dll {_LOADING_SWITCHES}")]


def test_resolution_reads_the_dll_alone(tmp_path: Path) -> None:
    """The switches appended to the value stay out of the file resolution."""
    node = make_node(values={"AppInit_DLLs": _EVIL_DLL, **_LOADING})
    plugin = make_plugin(AppInitDlls, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: node})

    (finding,) = plugin.run()

    assert finding.command == _EVIL_DLL
    assert finding.access_gained is AccessLevel.SYSTEM


def test_empty_list_yields_no_row(tmp_path: Path) -> None:
    """Windows ships this value present and empty, which loads nothing."""
    node = make_node(values={"AppInit_DLLs": "", "LoadAppInit_DLLs": 0})

    assert _run(tmp_path, {_NATIVE_KEY: node}) == []


@pytest.mark.parametrize(
    "dll_list",
    [
        pytest.param([r"C:\one.dll", r"C:\two.dll"], id="multi-string"),
        pytest.param(1, id="dword"),
    ],
)
def test_non_string_list_yields_no_row(tmp_path: Path, dll_list: object) -> None:
    """kernel32's REG_SZ read refuses a multi-string or a DWORD, which loads nothing."""
    node = make_node(values={"AppInit_DLLs": dll_list, **_LOADING})

    assert _run(tmp_path, {_NATIVE_KEY: node}) == []


def test_odd_length_list_is_read_as_kernel32_reads_it(tmp_path: Path) -> None:
    """An odd-length REG_SZ arrives as bytes, and RegGetValueW drops its last byte."""
    dll_list = _EVIL_DLL.encode("utf-16-le") + b"A"
    node = make_node(values={"AppInit_DLLs": dll_list, **_LOADING})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [(_NATIVE_PATH, f"{_EVIL_DLL} {_LOADING_SWITCHES}")]


def test_list_bytes_end_at_the_first_nul(tmp_path: Path) -> None:
    """kernel32 parses the list as a C string, so a DLL past a NUL stays unloaded."""
    dll_list = f"{_EVIL_DLL},{_BAD_DLL}\0C:\\hidden.dll".encode("utf-16-le")
    node = make_node(values={"AppInit_DLLs": dll_list, **_LOADING})

    rows = _run(tmp_path, {_NATIVE_KEY: node})

    assert rows == [
        (_NATIVE_PATH, f"{_EVIL_DLL} {_LOADING_SWITCHES}"),
        (_NATIVE_PATH, f"{_BAD_DLL} {_LOADING_SWITCHES}"),
    ]
