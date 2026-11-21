"""Tests for the Active Setup StubPath check (T1547.014)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1547.active_setup import ActiveSetup
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_NATIVE_KEY = r"Microsoft\Active Setup\Installed Components"
_REDIRECTED_KEY = r"Wow6432Node\Microsoft\Active Setup\Installed Components"
_NATIVE_PATH = r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components"
_REDIRECTED_PATH = (
    r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components"
)
_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "active_setup"
)


def _component_tree(stub_path: str) -> object:
    """Build an Installed Components tree holding one component's StubPath."""
    child = make_node(name="{comp}", values={"StubPath": stub_path})
    return make_node(children={"{comp}": child})


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def test_stubpath_of_a_native_component_is_reported(tmp_path: Path) -> None:
    """An installed component's StubPath runs at first logon for every user."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(r"C:\evil\setup.exe")})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_NATIVE_PATH}\{{comp}}\StubPath", r"C:\evil\setup.exe")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.014"


def test_stubpath_of_a_32_bit_component_is_reported(tmp_path: Path) -> None:
    """32-bit Active Setup processes its own component list at first logon."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: _component_tree(r"C:\ProgramData\evil.exe")})

    assert _reported(plugin.run()) == [
        (rf"{_REDIRECTED_PATH}\{{comp}}\StubPath", r"C:\ProgramData\evil.exe")
    ]


def test_both_views_are_reported_separately(tmp_path: Path) -> None:
    """The two component lists are distinct keys, so each contributes a finding."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin,
        {
            _NATIVE_KEY: _component_tree(r"C:\evil\native.exe"),
            _REDIRECTED_KEY: _component_tree(r"C:\evil\wow64.exe"),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_NATIVE_PATH}\{{comp}}\StubPath", r"C:\evil\native.exe"),
        (rf"{_REDIRECTED_PATH}\{{comp}}\StubPath", r"C:\evil\wow64.exe"),
    ]


@pytest.mark.parametrize("stub_path", ["/UserInstall", "U", " U "])
def test_bare_flag_stubpath_is_not_reported(tmp_path: Path, stub_path: str) -> None:
    """Windows itself stores bare flags like /UserInstall here; they run nothing."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(stub_path)})

    assert plugin.run() == []


def test_component_without_a_stubpath_is_not_reported(tmp_path: Path) -> None:
    """A component carrying only a Version value executes nothing."""
    child = make_node(name="{empty}", values={"Version": "1,0,0,0"})
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: make_node(children={"{empty}": child})})

    assert plugin.run() == []


def test_undeclared_component_list_stays_quiet(tmp_path: Path) -> None:
    """A component list at a key the check never reads must produce nothing."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\Active Setup\Installed Components Backup": _component_tree(
                r"C:\evil\setup.exe"
            )
        },
    )

    assert plugin.run() == []


def test_built_in_component_is_reported_and_left_to_the_profile(tmp_path: Path) -> None:
    """run() reports a benign built-in; rating it is the profile's decision."""
    stub = r"C:\Windows\SysWOW64\Rundll32.exe C:\Windows\SysWOW64\mscories.dll,Install"
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: _component_tree(stub)})

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_REDIRECTED_PATH}\{{comp}}\StubPath", stub)]


def test_shipped_profile_silences_the_built_in_32_bit_component() -> None:
    """The one benign 32-bit StubPath measured live must stay below MEDIUM."""
    benign = Finding(
        path=rf"{_REDIRECTED_PATH}\{{89B4C1CD-B018-4511-B0A1-5476DBF70820}}\StubPath",
        value=(
            r"C:\Windows\SysWOW64\Rundll32.exe "
            r"C:\Windows\SysWOW64\mscories.dll,Install"
        ),
        check_id="active_setup",
        access_gained=AccessLevel.SYSTEM,
        signer="Microsoft Windows",
    )

    assert _SHIPPED_POLICY.classify(benign) is Severity.INFO


def test_shipped_profile_reports_a_planted_32_bit_component() -> None:
    """A StubPath outside SysWOW64 must survive the allow rules and reach MEDIUM."""
    planted = Finding(
        path=rf"{_REDIRECTED_PATH}\{{0e8e5b1a-0000-0000-0000-000000000000}}\StubPath",
        value=r"C:\ProgramData\evil.exe",
        check_id="active_setup",
        access_gained=AccessLevel.SYSTEM,
    )

    assert _SHIPPED_POLICY.classify(planted) is Severity.MEDIUM
