"""Tests for the office_test_dll check: the Office Test Perf key (T1137.002)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1137.office_test_dll import OfficeTestDll

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_NATIVE_KEY = r"Microsoft\Office Test\Special\Perf"
_REDIRECTED_KEY = r"Wow6432Node\Microsoft\Office Test\Special\Perf"
_USER_KEY = r"SOFTWARE\Microsoft\Office Test\Special\Perf"


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check for one user over hives answering only the given keys."""
    plugin = make_plugin(
        OfficeTestDll, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, keys)
    return plugin.run()


def _dll(path: str) -> object:
    """Build a Perf key whose unnamed value names a DLL."""
    return make_node(values={"(Default)": path})


def test_machine_perf_key_dll_is_reported(tmp_path: Path) -> None:
    """A DLL planted in the Office Test Perf key produces an HKLM finding."""
    (finding,) = _scan(tmp_path, {_NATIVE_KEY: _dll(r"C:\evil_officetest.dll")})

    assert finding.path == r"HKLM\SOFTWARE\Microsoft\Office Test\Special\Perf"
    assert finding.value == r"C:\evil_officetest.dll"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.check_id == "office_test_dll"


def test_both_machine_views_are_reported_separately(tmp_path: Path) -> None:
    """32-bit Office reads the redirected Perf key, a distinct location on disk."""
    findings = _scan(
        tmp_path,
        {
            _NATIVE_KEY: _dll(r"C:\evil\native.dll"),
            _REDIRECTED_KEY: _dll(r"C:\evil\wow64.dll"),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (r"HKLM\SOFTWARE\Microsoft\Office Test\Special\Perf", r"C:\evil\native.dll"),
        (
            r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Office Test\Special\Perf",
            r"C:\evil\wow64.dll",
        ),
    ]


def test_per_user_perf_key_dll_is_reported_as_user_access(tmp_path: Path) -> None:
    """The per-user copy of the Perf key needs no administrative rights to write."""
    (finding,) = _scan(tmp_path, {_USER_KEY: _dll(r"C:\Users\alice\perf.dll")})

    assert finding.path == r"HKU\alice\SOFTWARE\Microsoft\Office Test\Special\Perf"
    assert finding.value == r"C:\Users\alice\perf.dll"
    assert finding.access_gained is AccessLevel.USER


def test_absent_perf_key_stays_quiet(tmp_path: Path) -> None:
    """A clean host has no Perf key in either view, so nothing is reported."""
    findings = _scan(
        tmp_path,
        {r"Microsoft\Office\16.0\Word": _dll(r"C:\Program Files\Office\winword.exe")},
    )

    assert findings == []
