"""Tests for the KnownDLLs checks and the DLL search-order flags (T1574.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1574.known_dlls import (
    DllSearchMode,
    ExcludeFromKnownDlls,
    KnownDlls,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_PROFILE = DetectionProfile.load(WINDOWS.default_profile)
_SESSION_MANAGER_KEY = r"ControlSet001\Control\Session Manager"
_SESSION_MANAGER_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Session Manager"
_KNOWN_DLLS_KEY = _SESSION_MANAGER_KEY + r"\KnownDLLs"
_KNOWN_DLLS_PATH = _SESSION_MANAGER_PATH + r"\KnownDLLs"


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


class TestKnownDlls:
    """Cases for the KnownDLLs key, whose every value names a DLL or its directory."""

    def test_every_value_of_the_key_is_reported(self, tmp_path: Path) -> None:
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
            (_KNOWN_DLLS_PATH + r"\kernel32", "kernel32.dll", AccessLevel.SYSTEM),
            (_KNOWN_DLLS_PATH + r"\evil", "evil.dll", AccessLevel.SYSTEM),
            (
                _KNOWN_DLLS_PATH + r"\DllDirectory",
                r"%SystemRoot%\system32",
                AccessLevel.SYSTEM,
            ),
        ]

    def test_unnamed_value_is_reported_under_the_key_itself(
        self, tmp_path: Path
    ) -> None:
        """The loader takes the DLL from the data, so a blank name hides nothing."""
        plugin = _plugin_reading(
            KnownDlls,
            tmp_path,
            _KNOWN_DLLS_KEY,
            make_node(values={"(Default)": "evil.dll"}),
        )

        assert _rows(plugin.run()) == [
            (_KNOWN_DLLS_PATH, "evil.dll", AccessLevel.SYSTEM)
        ]

    def test_entry_without_data_stays_quiet(self, tmp_path: Path) -> None:
        """An entry naming no DLL pins nothing and yields no row."""
        plugin = _plugin_reading(
            KnownDlls, tmp_path, _KNOWN_DLLS_KEY, make_node(values={"empty": ""})
        )

        assert plugin.run() == []

    def test_session_manager_key_is_not_the_key_read(self, tmp_path: Path) -> None:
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
            ("SHELL32.dll", "Microsoft Windows", Severity.INFO),
            ("shell32.DLL", "Microsoft Windows", Severity.INFO),
            ("SHELL32.dll", "", Severity.LOW),
            ("xtajit.dll", "", Severity.INFO),
            ("evil.dll", "Microsoft Windows", Severity.INFO),
            ("evil.dll", "", Severity.MEDIUM),
        ],
        ids=[
            "signed-default",
            "default-in-another-case",
            "unsigned-default",
            "arm64-emulation-default",
            "unlisted-but-microsoft-signed",
            "unlisted-and-unsigned",
        ],
    )
    def test_shipped_rules(self, value: str, signer: str, expected: Severity) -> None:
        """Signer or emulation name clears an entry; an unsigned stock name is LOW."""
        finding = Finding(value=value, signer=signer, check_id="known_dlls")

        assert _PROFILE.policy_for("known_dlls").classify(finding) is expected


class TestExcludeFromKnownDlls:
    """Cases for the value that drops a DLL out of the KnownDLLs namespace."""

    def test_each_excluded_dll_is_reported(self, tmp_path: Path) -> None:
        """Each excluded name re-opens that DLL to search-order hijacking."""
        plugin = _plugin_reading(
            ExcludeFromKnownDlls,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"ExcludeFromKnownDlls": ["wldp.dll", "version.dll"]}),
        )
        path = _SESSION_MANAGER_PATH + r"\ExcludeFromKnownDlls"

        assert _rows(plugin.run()) == [
            (path, "wldp.dll", AccessLevel.SYSTEM),
            (path, "version.dll", AccessLevel.SYSTEM),
        ]

    def test_empty_multi_string_stays_quiet(self, tmp_path: Path) -> None:
        """Windows 11 ships this value present and empty, which must report nothing."""
        plugin = _plugin_reading(
            ExcludeFromKnownDlls,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"ExcludeFromKnownDlls": ["", "  "]}),
        )

        assert plugin.run() == []

    def test_other_session_manager_values_stay_quiet(self, tmp_path: Path) -> None:
        """A Session Manager key without the value excludes nothing."""
        plugin = _plugin_reading(
            ExcludeFromKnownDlls,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"ProtectionMode": 1}),
        )

        assert plugin.run() == []

    def test_knowndlls_subkey_is_not_the_key_read(self, tmp_path: Path) -> None:
        """An ExcludeFromKnownDlls value on the KnownDLLs subkey is ignored."""
        plugin = _plugin_reading(
            ExcludeFromKnownDlls,
            tmp_path,
            _KNOWN_DLLS_KEY,
            make_node(values={"ExcludeFromKnownDlls": ["wldp.dll"]}),
        )

        assert plugin.run() == []


_SEARCH_MODE_CASES: list[tuple[str, object, bool]] = [
    ("SafeDllSearchMode", 0, True),
    ("SafeDllSearchMode", 1, False),
    ("SafeDllSearchMode", "0", False),
    ("SafeDllSearchMode", b"\x00\x00\x00\x00", False),
    ("SafeDllSearchMode", "not a number", False),
    ("CWDIllegalInDllSearch", 0, True),
    ("CWDIllegalInDllSearch", 1, False),
    ("CWDIllegalInDllSearch", 0xFFFFFFFF, False),
]


class TestDllSearchMode:
    """Cases for the Session Manager flags that widen the DLL search order."""

    @pytest.mark.parametrize(
        ("flag_name", "raw_value", "is_finding"),
        _SEARCH_MODE_CASES,
        ids=[
            "safe-disabled",
            "safe-enabled",
            "safe-zero-as-text",
            "safe-zero-as-binary",
            "safe-garbage",
            "cwd-restored",
            "cwd-webdav-blocked",
            "cwd-removed",
        ],
    )
    def test_flag_is_reported_only_as_a_zero_dword(
        self, tmp_path: Path, flag_name: str, raw_value: object, is_finding: bool
    ) -> None:
        """Only the DWORD zero widens the search; other numbers and types do not."""
        plugin = _plugin_reading(
            DllSearchMode,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={flag_name: raw_value}),
        )
        expected = [(_SESSION_MANAGER_PATH + "\\" + flag_name, "0", AccessLevel.SYSTEM)]

        assert _rows(plugin.run()) == (expected if is_finding else [])

    def test_unrelated_session_manager_zero_stays_quiet(self, tmp_path: Path) -> None:
        """A stock host sets neither flag, and another value at zero is not one."""
        plugin = _plugin_reading(
            DllSearchMode,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"ProtectionMode": 1, "GlobalFlag": 0}),
        )

        assert plugin.run() == []

    def test_both_flags_cleared_are_reported_separately(self, tmp_path: Path) -> None:
        """Two weakened flags are two distinct changes an analyst must see."""
        plugin = _plugin_reading(
            DllSearchMode,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"CWDIllegalInDllSearch": 0, "SafeDllSearchMode": 0}),
        )

        assert _rows(plugin.run()) == [
            (_SESSION_MANAGER_PATH + r"\SafeDllSearchMode", "0", AccessLevel.SYSTEM),
            (
                _SESSION_MANAGER_PATH + r"\CWDIllegalInDllSearch",
                "0",
                AccessLevel.SYSTEM,
            ),
        ]

    def test_image_without_a_system_hive_reports_nothing(self, tmp_path: Path) -> None:
        """A missing SYSTEM hive yields no findings."""
        plugin = _plugin_reading(
            DllSearchMode,
            tmp_path,
            _SESSION_MANAGER_KEY,
            make_node(values={"SafeDllSearchMode": 0}),
        )
        plugin.context.hive_path.return_value = None

        assert plugin.run() == []


def test_search_order_settings_are_not_suppressed_by_the_known_dlls_allowlist() -> None:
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

    assert _PROFILE.policy_for("exclude_from_known_dlls").classify(excluded_dll) is (
        Severity.MEDIUM
    )
    assert _PROFILE.policy_for("dll_search_mode").classify(cleared_flag) is (
        Severity.MEDIUM
    )
    assert _PROFILE.policy_for("known_dlls").classify(excluded_dll) is Severity.INFO
