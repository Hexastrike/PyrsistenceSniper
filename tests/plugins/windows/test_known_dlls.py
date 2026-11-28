"""Tests for the KnownDLLs checks and the DLL search-order flags (T1574.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1574.known_dlls import (
    DllSearchMode,
    ExcludeFromKnownDlls,
    KnownDlls,
)

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

_SESSION_MANAGER_KEY = r"ControlSet001\Control\Session Manager"
_SESSION_MANAGER_PATH = rf"HKLM\SYSTEM\{_SESSION_MANAGER_KEY}"
_KNOWN_DLLS_KEY = rf"{_SESSION_MANAGER_KEY}\KnownDLLs"
_KNOWN_DLLS_PATH = rf"{_SESSION_MANAGER_PATH}\KnownDLLs"


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _plugin_reading(cls: type, tmp_path: Path, key_path: str, node: object) -> object:
    """Build a check over a SYSTEM hive that answers one literal key path."""
    plugin = make_plugin(cls, tmp_path)
    setup_keys(plugin, {key_path: node})
    return plugin


def test_every_known_dlls_value_is_reported(tmp_path: Path) -> None:
    """Each DLL name and the directory value are rows of their own."""
    plugin = _plugin_reading(
        KnownDlls,
        tmp_path,
        _KNOWN_DLLS_KEY,
        make_node(
            values={
                "kernel32": "kernel32.dll",
                "evil": "evil.dll",
                "DllDirectory": r"%SystemRoot%\system32",
            }
        ),
    )

    assert _rows(plugin.run()) == [
        (rf"{_KNOWN_DLLS_PATH}\kernel32", "kernel32.dll", AccessLevel.SYSTEM),
        (rf"{_KNOWN_DLLS_PATH}\evil", "evil.dll", AccessLevel.SYSTEM),
        (
            rf"{_KNOWN_DLLS_PATH}\DllDirectory",
            r"%SystemRoot%\system32",
            AccessLevel.SYSTEM,
        ),
    ]


def test_unnamed_known_dlls_value_is_reported_under_the_key(tmp_path: Path) -> None:
    """The loader takes the DLL from the data, so a blank name hides nothing."""
    plugin = _plugin_reading(
        KnownDlls,
        tmp_path,
        _KNOWN_DLLS_KEY,
        make_node(values={"(Default)": "evil.dll"}),
    )

    assert _rows(plugin.run()) == [(_KNOWN_DLLS_PATH, "evil.dll", AccessLevel.SYSTEM)]


def test_known_dlls_entry_without_data_yields_no_row(tmp_path: Path) -> None:
    """An entry naming no DLL pins nothing and yields no row."""
    plugin = _plugin_reading(
        KnownDlls, tmp_path, _KNOWN_DLLS_KEY, make_node(values={"empty": ""})
    )

    assert plugin.run() == []


def test_session_manager_values_yield_no_known_dlls_row(tmp_path: Path) -> None:
    """Values on the parent Session Manager key yield no finding."""
    plugin = _plugin_reading(
        KnownDlls,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"evil": "evil.dll"}),
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        pytest.param(
            "SHELL32.dll", "Microsoft Windows", Severity.INFO, id="signed-default"
        ),
        pytest.param(
            "shell32.DLL",
            "Microsoft Windows",
            Severity.INFO,
            id="default-in-another-case",
        ),
        pytest.param("SHELL32.dll", "", Severity.LOW, id="unsigned-default"),
        pytest.param(
            "PSAPI.DLL",
            "Microsoft Windows",
            Severity.INFO,
            id="signed-server-2019-psapi",
        ),
        pytest.param(
            "wow64.dll",
            "Microsoft Windows",
            Severity.INFO,
            id="signed-server-2019-wow64",
        ),
        pytest.param(
            "wow64cpu.dll",
            "Microsoft Windows",
            Severity.INFO,
            id="signed-server-2019-wow64cpu",
        ),
        pytest.param(
            "wow64win.dll",
            "Microsoft Windows",
            Severity.INFO,
            id="signed-server-2019-wow64win",
        ),
        pytest.param("PSAPI.DLL", "", Severity.LOW, id="server-2019-psapi-file-absent"),
        pytest.param("wow64.dll", "", Severity.LOW, id="server-2019-wow64-file-absent"),
        pytest.param(
            "wow64cpu.dll", "", Severity.LOW, id="server-2019-wow64cpu-file-absent"
        ),
        pytest.param(
            "wow64win.dll", "", Severity.LOW, id="server-2019-wow64win-file-absent"
        ),
        pytest.param("xtajit.dll", "", Severity.INFO, id="arm64-emulation-default"),
        pytest.param(
            "evil.dll",
            "Microsoft Windows",
            Severity.INFO,
            id="unlisted-but-microsoft-signed",
        ),
        pytest.param("evil.dll", "", Severity.MEDIUM, id="unlisted-and-unsigned"),
    ],
)
def test_shipped_profile_ranks_known_dlls_entries(
    value: str, signer: str, expected: Severity
) -> None:
    """Signer or emulation name clears an entry; an unsigned stock name is LOW."""
    finding = Finding(value=value, signer=signer, check_id="known_dlls")

    assert shipped_profile().policy_for("known_dlls").classify(finding) is expected


def test_each_excluded_dll_is_reported(tmp_path: Path) -> None:
    """Each excluded name re-opens that DLL to search-order hijacking."""
    plugin = _plugin_reading(
        ExcludeFromKnownDlls,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"ExcludeFromKnownDlls": ["wldp.dll", "version.dll"]}),
    )

    assert _rows(plugin.run()) == [
        (
            rf"{_SESSION_MANAGER_PATH}\ExcludeFromKnownDlls",
            "wldp.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_SESSION_MANAGER_PATH}\ExcludeFromKnownDlls",
            "version.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_empty_exclusion_list_yields_no_row(tmp_path: Path) -> None:
    """Windows ships ExcludeFromKnownDlls present and empty, which yields no row."""
    plugin = _plugin_reading(
        ExcludeFromKnownDlls,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"ExcludeFromKnownDlls": ["", "  "]}),
    )

    assert plugin.run() == []


def test_session_manager_without_exclusions_yields_no_row(tmp_path: Path) -> None:
    """A Session Manager key without the value excludes nothing."""
    plugin = _plugin_reading(
        ExcludeFromKnownDlls,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"ProtectionMode": 1}),
    )

    assert plugin.run() == []


def test_exclusions_on_the_known_dlls_key_yield_no_row(tmp_path: Path) -> None:
    """An ExcludeFromKnownDlls value on the KnownDLLs subkey is ignored."""
    plugin = _plugin_reading(
        ExcludeFromKnownDlls,
        tmp_path,
        _KNOWN_DLLS_KEY,
        make_node(values={"ExcludeFromKnownDlls": ["wldp.dll"]}),
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("flag_name", "raw_value", "is_finding"),
    [
        pytest.param("SafeDllSearchMode", 0, True, id="safe-disabled"),
        pytest.param("SafeDllSearchMode", 1, False, id="safe-enabled"),
        pytest.param("SafeDllSearchMode", "0", False, id="safe-zero-as-text"),
        pytest.param(
            "SafeDllSearchMode", b"\x00\x00\x00\x00", False, id="safe-zero-as-binary"
        ),
        pytest.param("SafeDllSearchMode", "garbage", False, id="safe-garbage"),
        pytest.param("CWDIllegalInDllSearch", 0, True, id="cwd-restored"),
        pytest.param("CWDIllegalInDllSearch", 1, False, id="cwd-webdav-blocked"),
        pytest.param("CWDIllegalInDllSearch", 0xFFFFFFFF, False, id="cwd-removed"),
    ],
)
def test_search_order_flag_is_reported_when_it_holds_the_number_zero(
    tmp_path: Path, flag_name: str, raw_value: object, is_finding: bool
) -> None:
    """The number 0 weakens the search; other numbers, text and bytes yield no row."""
    plugin = _plugin_reading(
        DllSearchMode,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={flag_name: raw_value}),
    )
    expected = [(rf"{_SESSION_MANAGER_PATH}\{flag_name}", "0", AccessLevel.SYSTEM)]

    assert _rows(plugin.run()) == (expected if is_finding else [])


def test_zero_in_another_session_manager_value_yields_no_row(tmp_path: Path) -> None:
    """A stock host sets neither flag, and a zero in another value yields no row."""
    plugin = _plugin_reading(
        DllSearchMode,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"ProtectionMode": 1, "GlobalFlag": 0}),
    )

    assert plugin.run() == []


def test_both_cleared_flags_are_reported_apart(tmp_path: Path) -> None:
    """Two weakened flags are two changes, each a row of its own."""
    plugin = _plugin_reading(
        DllSearchMode,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"CWDIllegalInDllSearch": 0, "SafeDllSearchMode": 0}),
    )

    assert _rows(plugin.run()) == [
        (rf"{_SESSION_MANAGER_PATH}\SafeDllSearchMode", "0", AccessLevel.SYSTEM),
        (rf"{_SESSION_MANAGER_PATH}\CWDIllegalInDllSearch", "0", AccessLevel.SYSTEM),
    ]


def test_image_without_a_system_hive_yields_no_row(tmp_path: Path) -> None:
    """A missing SYSTEM hive yields no findings."""
    plugin = _plugin_reading(
        DllSearchMode,
        tmp_path,
        _SESSION_MANAGER_KEY,
        make_node(values={"SafeDllSearchMode": 0}),
    )
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


def test_search_order_checks_keep_medium_under_their_own_check_ids() -> None:
    """Their own check ids keep them out of reach of the unanchored known_dlls rule."""
    excluded_dll = Finding(
        value="wldp.dll",
        check_id="exclude_from_known_dlls",
        signer="Microsoft Windows",
        exists=True,
        is_lolbin=False,
    )
    cleared_flag = Finding(
        value="0", check_id="dll_search_mode", signer="", is_lolbin=False
    )
    profile = shipped_profile()

    assert profile.policy_for("exclude_from_known_dlls").classify(excluded_dll) is (
        Severity.MEDIUM
    )
    assert profile.policy_for("dll_search_mode").classify(cleared_flag) is (
        Severity.MEDIUM
    )
    assert profile.policy_for("known_dlls").classify(excluded_dll) is Severity.INFO
