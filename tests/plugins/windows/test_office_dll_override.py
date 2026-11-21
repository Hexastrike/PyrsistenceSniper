"""Tests for the office_dll_override check: WwlibtDll and PPCoreTDLL (T1137)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1137.office_dll_override import (
    OfficeDllOverride,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_CLICK_TO_RUN_OFFICE = (
    r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office"
)


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check for one user over hives answering only the given keys."""
    plugin = make_plugin(
        OfficeDllOverride, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, keys)
    return plugin.run()


@pytest.mark.parametrize(
    ("key_path", "value_name"),
    [
        (r"Microsoft\Office\16.0\Word", "WwlibtDll"),
        (r"Microsoft\Office\Word", "WwlibtDll"),
        (r"Microsoft\Office\15.0\PowerPoint", "PPCoreTDLL"),
        (rf"{_CLICK_TO_RUN_OFFICE}\16.0\Word", "WwlibtDll"),
        (rf"{_CLICK_TO_RUN_OFFICE}\14.0\PowerPoint", "PPCoreTDLL"),
    ],
    ids=[
        "word versioned",
        "word unversioned",
        "powerpoint",
        "click-to-run word",
        "click-to-run powerpoint",
    ],
)
def test_machine_override_is_reported_under_its_value_name(
    tmp_path: Path, key_path: str, value_name: str
) -> None:
    """An override on a machine application key loads its DLL for every user."""
    findings = _scan(
        tmp_path, {key_path: make_node(values={value_name: r"C:\evil.dll"})}
    )

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (rf"HKLM\SOFTWARE\{key_path}\{value_name}", r"C:\evil.dll", AccessLevel.SYSTEM)
    ]


def test_per_user_override_is_reported_as_user_access(tmp_path: Path) -> None:
    """The per-user key needs no admin rights, which is the point of the technique."""
    key_path = r"Software\Microsoft\Office\16.0\Word"
    dll = r"C:\Users\alice\AppData\Local\wwlib.dll"

    findings = _scan(tmp_path, {key_path: make_node(values={"WwlibtDll": dll})})

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"HKU\alice\{key_path}\WwlibtDll", dll, AccessLevel.USER)]


def test_override_value_of_the_other_application_is_not_reported(
    tmp_path: Path,
) -> None:
    """Word does not read PPCoreTDLL and PowerPoint does not read WwlibtDll."""
    findings = _scan(
        tmp_path,
        {
            r"Microsoft\Office\16.0\Word": make_node(values={"PPCoreTDLL": "a.dll"}),
            r"Microsoft\Office\16.0\PowerPoint": make_node(
                values={"WwlibtDll": "b.dll"}
            ),
        },
    )

    assert findings == []


def test_application_key_without_override_stays_quiet(tmp_path: Path) -> None:
    """An Office application key holding no override value is a normal install."""
    settings_node = make_node(name="Word", values={"NoReReg": 1})

    findings = _scan(
        tmp_path,
        {
            r"Microsoft\Office\16.0\Word": settings_node,
            r"Software\Microsoft\Office\16.0\Word": settings_node,
        },
    )

    assert findings == []
