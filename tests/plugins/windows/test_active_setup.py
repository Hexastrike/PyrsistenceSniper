"""Tests for the Active Setup check (T1547.014)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pyregf
import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.active_setup import ActiveSetup

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
    stored_data,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_NATIVE_KEY = r"Microsoft\Active Setup\Installed Components"
_REDIRECTED_KEY = rf"Wow6432Node\{_NATIVE_KEY}"
_NATIVE_PATH = rf"HKLM\SOFTWARE\{_NATIVE_KEY}"
_REDIRECTED_PATH = rf"HKLM\SOFTWARE\{_REDIRECTED_KEY}"
_COMPONENT = "{comp}"
_NATIVE_STUB_PATH = rf"{_NATIVE_PATH}\{_COMPONENT}\StubPath"
_REDIRECTED_STUB_PATH = rf"{_REDIRECTED_PATH}\{_COMPONENT}\StubPath"
_NATIVE_SHELL_COMPONENT_PATH = rf"{_NATIVE_PATH}\{_COMPONENT}\ShellComponent"
_USER_NATIVE_KEY = rf"Software\{_NATIVE_KEY}"
_ESC_ADMIN_STUB = (
    r'"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",'
    "IEHardenAdmin"
)
_DOTNET_FRAMEWORK_STUB = (
    r"C:\Windows\SysWOW64\Rundll32.exe "
    r"C:\Windows\SysWOW64\mscories.dll,Install"
)
_PLANTED_STUB = r"C:\ProgramData\evil.exe"
_PLANTED_DLL = r"C:\ProgramData\evil.dll"
_POLICY = shipped_profile().policy_for("active_setup")


def _component_tree(stub_path: object, **other_values: object) -> RegistryNode:
    """Build an Installed Components tree holding one component and its StubPath."""
    values = {"StubPath": stub_path, **other_values}
    return make_node(children={_COMPONENT: make_node(values=values)})


def _user_copy() -> RegistryNode:
    """Build a user's Installed Components list holding a copy of the component."""
    return make_node(children={_COMPONENT: make_node(values={"Version": "1,0"})})


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def test_stubpath_of_a_native_component_is_reported(tmp_path: Path) -> None:
    """An installed component's StubPath runs at first logon for every user."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(_PLANTED_STUB)})

    findings = plugin.run()

    assert _reported(findings) == [(_NATIVE_STUB_PATH, _PLANTED_STUB)]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.014"


def test_stubpath_of_a_32_bit_component_is_reported(tmp_path: Path) -> None:
    """The Wow6432Node component list is processed at logon like the native one."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: _component_tree(_PLANTED_STUB)})

    assert _reported(plugin.run()) == [(_REDIRECTED_STUB_PATH, _PLANTED_STUB)]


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
        (_NATIVE_STUB_PATH, r"C:\evil\native.exe"),
        (_REDIRECTED_STUB_PATH, r"C:\evil\wow64.exe"),
    ]


@pytest.mark.parametrize(
    "components_key", [_NATIVE_KEY, _REDIRECTED_KEY], ids=["native", "wow64"]
)
def test_uninstalled_component_no_user_processed_is_left_out(
    tmp_path: Path, components_key: str
) -> None:
    """A component whose IsInstalled is 0 yields no row when no user processed it."""
    plugin = make_plugin(
        ActiveSetup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {components_key: _component_tree(_ESC_ADMIN_STUB, IsInstalled=0)}
    )

    assert plugin.run() == []


def test_four_zero_bytes_of_binary_mark_a_component_uninstalled(
    tmp_path: Path,
) -> None:
    """shell32 reads a 4-byte REG_BINARY IsInstalled of zeros as 0."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin, {_NATIVE_KEY: _component_tree(_PLANTED_STUB, IsInstalled=bytes(4))}
    )

    assert plugin.run() == []


def test_qword_zero_leaves_a_component_installed(tmp_path: Path) -> None:
    """shell32 reads IsInstalled as a DWORD or 4-byte binary, so a QWORD 0 runs."""
    plugin = make_plugin(
        ActiveSetup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    is_installed = stored_data(pyregf.value_types.INTEGER_64BIT_LITTLE_ENDIAN, bytes(8))
    setup_keys(
        plugin,
        {_NATIVE_KEY: _component_tree(_PLANTED_STUB, IsInstalled=is_installed)},
    )

    assert _reported(plugin.run()) == [(_NATIVE_STUB_PATH, _PLANTED_STUB)]


@pytest.mark.parametrize(
    ("components_key", "user_key", "stub_path"),
    [
        (_NATIVE_KEY, _USER_NATIVE_KEY, _NATIVE_STUB_PATH),
        (_REDIRECTED_KEY, rf"Software\{_REDIRECTED_KEY}", _REDIRECTED_STUB_PATH),
    ],
    ids=["native", "wow64"],
)
def test_uninstalled_component_a_user_processed_is_reported(
    tmp_path: Path, components_key: str, user_key: str, stub_path: str
) -> None:
    """shell32 runs the StubPath of an uninstalled component a user's hive copies."""
    plugin = make_plugin(
        ActiveSetup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            components_key: _component_tree(_PLANTED_STUB, IsInstalled=0, DontAsk=2),
            user_key: _user_copy(),
        },
    )

    assert _reported(plugin.run()) == [(stub_path, _PLANTED_STUB)]


def test_uninstalled_component_set_to_skip_its_uninstall_is_left_out(
    tmp_path: Path,
) -> None:
    """A DontAsk of 1 makes shell32 skip the uninstall StubPath of a user's copy."""
    plugin = make_plugin(
        ActiveSetup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _NATIVE_KEY: _component_tree(_PLANTED_STUB, IsInstalled=0, DontAsk=1),
            _USER_NATIVE_KEY: _user_copy(),
        },
    )

    assert plugin.run() == []


def test_binary_dont_ask_of_one_skips_the_uninstall_stubpath(tmp_path: Path) -> None:
    """shell32 reads a 4-byte REG_BINARY DontAsk of 1 as 1 and skips the uninstall."""
    plugin = make_plugin(
        ActiveSetup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _NATIVE_KEY: _component_tree(
                _PLANTED_STUB, IsInstalled=0, DontAsk=b"\x01\x00\x00\x00"
            ),
            _USER_NATIVE_KEY: _user_copy(),
        },
    )

    assert plugin.run() == []


def test_shell_component_dll_is_reported_in_place_of_the_stubpath(
    tmp_path: Path,
) -> None:
    """Explorer loads a ShellComponent DLL and passes the StubPath to its DllInstall."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin,
        {_NATIVE_KEY: _component_tree("/UserInstall", ShellComponent=_PLANTED_DLL)},
    )

    findings = plugin.run()

    assert _reported(findings) == [(_NATIVE_SHELL_COMPONENT_PATH, _PLANTED_DLL)]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_empty_shell_component_leaves_the_stubpath_reported(tmp_path: Path) -> None:
    """An empty-string ShellComponent loads no DLL, so the StubPath command runs."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(_PLANTED_STUB, ShellComponent="")})

    assert _reported(plugin.run()) == [(_NATIVE_STUB_PATH, _PLANTED_STUB)]


def test_whitespace_shell_component_is_reported_in_place_of_the_stubpath(
    tmp_path: Path,
) -> None:
    """shell32 hands any non-empty ShellComponent, a space included, to DllInstall."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin, {_NATIVE_KEY: _component_tree(_PLANTED_STUB, ShellComponent=" ")}
    )

    assert _reported(plugin.run()) == [(_NATIVE_SHELL_COMPONENT_PATH, " ")]


@pytest.mark.parametrize(
    "stub_path",
    [[_PLANTED_STUB], b"\x01\x02", 1],
    ids=["multi_string", "binary", "dword"],
)
def test_stubpath_of_another_registry_type_is_left_out(
    tmp_path: Path, stub_path: object
) -> None:
    """shell32 reads a StubPath of a string type alone and skips any other."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(
        plugin, {_NATIVE_KEY: _component_tree(stub_path, ShellComponent=_PLANTED_DLL)}
    )

    assert plugin.run() == []


def test_component_marked_installed_is_reported(tmp_path: Path) -> None:
    """An IsInstalled of 1 leaves the component's StubPath reported."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(_ESC_ADMIN_STUB, IsInstalled=1)})

    assert _reported(plugin.run()) == [(_NATIVE_STUB_PATH, _ESC_ADMIN_STUB)]


@pytest.mark.parametrize("stub_path", ["/UserInstall", "U", " U ", " "])
def test_bare_flag_stubpath_is_left_out(tmp_path: Path, stub_path: str) -> None:
    """A blank StubPath or a bare flag such as /UserInstall names no program."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: _component_tree(stub_path)})

    assert plugin.run() == []


def test_component_without_a_stubpath_is_left_out(tmp_path: Path) -> None:
    """A component carrying only a Version value runs nothing."""
    component = make_node(values={"Version": "1,0,0,0"})
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_NATIVE_KEY: make_node(children={_COMPONENT: component})})

    assert plugin.run() == []


def test_component_list_under_another_key_is_left_out(tmp_path: Path) -> None:
    """A component list under another key name yields no row."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {rf"{_NATIVE_KEY} Backup": _component_tree(_PLANTED_STUB)})

    assert plugin.run() == []


def test_built_in_component_is_reported_and_left_to_the_profile(tmp_path: Path) -> None:
    """run() reports a benign built-in; rating it is the profile's decision."""
    plugin = make_plugin(ActiveSetup, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: _component_tree(_DOTNET_FRAMEWORK_STUB)})

    findings = plugin.run()

    assert _reported(findings) == [(_REDIRECTED_STUB_PATH, _DOTNET_FRAMEWORK_STUB)]


def test_shipped_profile_silences_the_built_in_32_bit_component() -> None:
    """The shipped profile rates the signed built-in 32-bit StubPath INFO."""
    benign = Finding(
        path=rf"{_REDIRECTED_PATH}\{{89B4C1CD-B018-4511-B0A1-5476DBF70820}}\StubPath",
        value=_DOTNET_FRAMEWORK_STUB,
        check_id="active_setup",
        access_gained=AccessLevel.SYSTEM,
        signer="Microsoft Windows",
    )

    assert _POLICY.classify(benign) is Severity.INFO


def test_shipped_profile_reports_a_planted_32_bit_component() -> None:
    """A StubPath outside SysWOW64 passes the allow rules and rates MEDIUM."""
    planted = Finding(
        path=rf"{_REDIRECTED_PATH}\{{0e8e5b1a-0000-0000-0000-000000000000}}\StubPath",
        value=_PLANTED_STUB,
        check_id="active_setup",
        access_gained=AccessLevel.SYSTEM,
    )

    assert _POLICY.classify(planted) is Severity.MEDIUM


@pytest.mark.parametrize(
    ("value", "signer"),
    [
        (
            r'"C:\Program Files\Google\Chrome\Application\150.0.7871.129'
            r'\Installer\chrmstp.exe" --configure-user-settings --verbose-logging'
            " --system-level --channel=stable",
            "Google LLC",
        ),
        (
            r'"C:\Program Files (x86)\Microsoft\Edge\Application\151.0.4129.107'
            r'\Installer\setup.exe" --configure-user-settings --verbose-logging'
            " --system-level --msedge --channel=stable",
            "Microsoft Corporation",
        ),
    ],
    ids=["chrome-user-setup", "edge-user-setup"],
)
def test_browser_setup_below_its_version_folder_is_info_signed_by_its_vendor(
    value: str, signer: str
) -> None:
    """A browser's per-user setup below its version folder rates INFO when signed."""
    finding = Finding(value=value, signer=signer, check_id="active_setup")

    assert _POLICY.classify(finding) is Severity.INFO


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("themeui.dll", "Microsoft Windows", Severity.INFO),
        ("shell32.dll", "Microsoft Windows", Severity.INFO),
        ("themeui.dll", "", Severity.LOW),
        ("shell32.dll", "", Severity.LOW),
        (r"C:\ProgramData\themeui.dll", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "signed-themeui",
        "signed-shell32",
        "unsigned-themeui",
        "unsigned-shell32",
        "themeui-name-elsewhere",
    ],
)
def test_stock_shell_component_by_bare_name_is_info_when_microsoft_signed(
    value: str, signer: str, expected: Severity
) -> None:
    """shell32 loads a bare ShellComponent from System32; a signed stock one is INFO."""
    finding = Finding(
        path=_NATIVE_SHELL_COMPONENT_PATH,
        value=value,
        signer=signer,
        check_id="active_setup",
    )

    assert _POLICY.classify(finding) is expected
