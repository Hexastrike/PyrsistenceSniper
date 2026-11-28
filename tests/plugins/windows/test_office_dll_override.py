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
_WORD_KEY = r"Microsoft\Office\16.0\Word"
_USER_WORD_KEY = rf"Software\{_WORD_KEY}"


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
        (_WORD_KEY, "WwlibtDll"),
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
    """An override on a machine application key is reported with system access."""
    findings = _scan(
        tmp_path, {key_path: make_node(values={value_name: r"C:\evil.dll"})}
    )

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{key_path}\{value_name}",
            r"C:\evil.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_32_bit_machine_override_is_reported_at_its_wow6432node_path(
    tmp_path: Path,
) -> None:
    """32-bit Office reads its machine override from the Wow6432Node view."""
    key_path = rf"Wow6432Node\{_WORD_KEY}"

    findings = _scan(
        tmp_path, {key_path: make_node(values={"WwlibtDll": r"C:\evil.dll"})}
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{key_path}\WwlibtDll", r"C:\evil.dll")
    ]


def test_32_bit_click_to_run_override_is_reported_at_its_wow6432node_path(
    tmp_path: Path,
) -> None:
    """32-bit Click-to-Run Office keeps its machine keys below the inner Wow6432Node."""
    key_path = (
        r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Wow6432Node"
        r"\Microsoft\Office\16.0\Word"
    )

    findings = _scan(
        tmp_path, {key_path: make_node(values={"WwlibtDll": r"C:\evil.dll"})}
    )

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"HKLM\SOFTWARE\{key_path}\WwlibtDll", r"C:\evil.dll", AccessLevel.SYSTEM)]


def test_click_to_run_root_has_no_wow6432node_view(tmp_path: Path) -> None:
    """The Click-to-Run Office root has no Wow6432Node view at the top of the hive."""
    key_path = rf"Wow6432Node\{_CLICK_TO_RUN_OFFICE}\16.0\Word"

    findings = _scan(
        tmp_path, {key_path: make_node(values={"WwlibtDll": r"C:\evil.dll"})}
    )

    assert findings == []


def test_per_user_override_is_reported_as_user_access(tmp_path: Path) -> None:
    """An override on the user's own Word key is reported with user access."""
    dll = r"C:\Users\alice\AppData\Local\wwlib.dll"

    findings = _scan(tmp_path, {_USER_WORD_KEY: make_node(values={"WwlibtDll": dll})})

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"HKU\alice\{_USER_WORD_KEY}\WwlibtDll", dll, AccessLevel.USER)]


def test_override_value_of_the_other_application_is_left_out(tmp_path: Path) -> None:
    """Word's key is read for WwlibtDll alone and PowerPoint's for PPCoreTDLL alone."""
    findings = _scan(
        tmp_path,
        {
            _WORD_KEY: make_node(values={"PPCoreTDLL": "a.dll"}),
            r"Microsoft\Office\16.0\PowerPoint": make_node(
                values={"WwlibtDll": "b.dll"}
            ),
        },
    )

    assert findings == []


def test_application_key_without_an_override_yields_no_finding(
    tmp_path: Path,
) -> None:
    """An application key holding no override value yields no finding."""
    settings_node = make_node(name="Word", values={"NoReReg": 1})

    findings = _scan(
        tmp_path, {_WORD_KEY: settings_node, _USER_WORD_KEY: settings_node}
    )

    assert findings == []
