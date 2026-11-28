"""Tests for the office_test_dll check: the Office Test Perf key (T1137.002)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1137.office_test_dll import OfficeTestDll

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_NATIVE_KEY = r"Microsoft\Office Test\Special\Perf"
_PERF_DLL = r"C:\evil_officetest.dll"
_USERNAME = "alice"


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check for one user over hives answering only the given keys."""
    plugin = make_plugin(
        OfficeTestDll, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(plugin, keys)
    return plugin.run()


def _dll(path: str) -> object:
    """Build a Perf key whose unnamed value names a DLL."""
    return make_node(values={"(Default)": path})


def test_machine_perf_key_dll_is_reported(tmp_path: Path) -> None:
    """A DLL in the machine Perf key is reported under HKLM with system access."""
    (finding,) = _scan(tmp_path, {_NATIVE_KEY: _dll(_PERF_DLL)})

    assert finding.path == rf"HKLM\SOFTWARE\{_NATIVE_KEY}"
    assert finding.value == _PERF_DLL
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.check_id == "office_test_dll"


def test_finding_describes_the_32_bit_copy_as_the_machine_keys(tmp_path: Path) -> None:
    """A Perf key finding states that 32-bit Office reads the machine key's copy."""
    (finding,) = _scan(tmp_path, {_NATIVE_KEY: _dll(_PERF_DLL)})

    assert finding.description == (
        "The undocumented Office Test\\Special\\Perf key names a DLL Office "
        "applications load at startup, and 32-bit Office reads the machine key's "
        "Wow6432Node copy. The key exists only where something other than Office "
        "created it."
    )


def test_both_machine_views_are_reported_separately(tmp_path: Path) -> None:
    """The native and the 32-bit machine Perf keys are each reported."""
    native_dll = r"C:\evil\native.dll"
    wow64_dll = r"C:\evil\wow64.dll"
    redirected_key = rf"Wow6432Node\{_NATIVE_KEY}"

    findings = _scan(
        tmp_path, {_NATIVE_KEY: _dll(native_dll), redirected_key: _dll(wow64_dll)}
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{_NATIVE_KEY}", native_dll),
        (rf"HKLM\SOFTWARE\{redirected_key}", wow64_dll),
    ]


def test_per_user_perf_key_dll_is_reported_as_user_access(tmp_path: Path) -> None:
    """A DLL in the user's own Perf key is reported with user access."""
    user_dll = rf"C:\Users\{_USERNAME}\perf.dll"
    user_key = rf"SOFTWARE\{_NATIVE_KEY}"

    (finding,) = _scan(tmp_path, {user_key: _dll(user_dll)})

    assert finding.path == rf"HKU\{_USERNAME}\{user_key}"
    assert finding.value == user_dll
    assert finding.access_gained is AccessLevel.USER


def test_image_without_a_perf_key_yields_no_finding(tmp_path: Path) -> None:
    """An image holding no Perf key in either view yields no finding."""
    findings = _scan(
        tmp_path,
        {r"Microsoft\Office\16.0\Word": _dll(r"C:\Program Files\Office\winword.exe")},
    )

    assert findings == []
