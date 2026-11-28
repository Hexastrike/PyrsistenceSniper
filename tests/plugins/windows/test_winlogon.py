"""Tests for the Winlogon logon-helper checks (T1547.004)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.winlogon import (
    WinlogonAppSetup,
    WinlogonGinaDll,
    WinlogonMPNotify,
    WinlogonNotifyPackages,
    WinlogonShell,
    WinlogonSystem,
    WinlogonTaskman,
    WinlogonUserinit,
    WinlogonVMApplet,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.plugins.windows.base import WindowsPlugin
    from pyrsistencesniper.windows.registry import RegistryNode

_USERNAME = "alice"
_WINLOGON_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
_USER_WINLOGON_KEY = rf"SOFTWARE\{_WINLOGON_KEY}"
_MACHINE_WINLOGON_PATH = rf"HKLM\SOFTWARE\{_WINLOGON_KEY}"
_USER_WINLOGON_PATH = rf"HKU\{_USERNAME}\{_USER_WINLOGON_KEY}"
_NOTIFY_KEY = rf"{_WINLOGON_KEY}\Notify"
_NOTIFY_DLL = r"C:\ProgramData\evil.dll"
_DEFAULT_USERINIT = r"C:\Windows\system32\userinit.exe"
_PAYLOAD = r"C:\ProgramData\evil.exe"

_VALUE_CHECKS: list[tuple[type, str, str]] = [
    (WinlogonShell, "Shell", r"C:\evil\shell.exe"),
    (WinlogonUserinit, "Userinit", r"C:\evil\init.exe"),
    (WinlogonMPNotify, "mpnotify", r"C:\evil\notify.dll"),
    (WinlogonAppSetup, "AppSetup", r"C:\evil\appsetup.exe"),
    (WinlogonSystem, "System", r"C:\evil\system.exe"),
    (WinlogonTaskman, "Taskman", r"C:\evil\taskman.exe"),
    (WinlogonVMApplet, "VMApplet", r"C:\evil\vmapplet.exe"),
    (WinlogonGinaDll, "GinaDLL", r"C:\evil\gina.dll"),
]
_VALUE_CHECK_IDS = [value_name for _cls, value_name, _data in _VALUE_CHECKS]


def _severity(plugin_cls: type[WindowsPlugin], value: str, *, signer: str) -> Severity:
    """Return the severity the shipped profile gives a row of the check."""
    check_id = plugin_cls.definition.id
    finding = Finding(value=value, check_id=check_id, signer=signer)
    return shipped_profile().policy_for(check_id).classify(finding)


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _notify_packages() -> RegistryNode:
    """Build a Notify key whose evilnotify package subkey names a DLL in DllName."""
    package = make_node(values={"DllName": _NOTIFY_DLL})
    return make_node(children={"evilnotify": package})


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"), _VALUE_CHECKS, ids=_VALUE_CHECK_IDS
)
def test_value_is_read_from_the_winlogon_key(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """Each Winlogon value check reads the machine Winlogon key and reports it."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={value_name: value_data})})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_MACHINE_WINLOGON_PATH}\{value_name}", value_data)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.004"


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"), _VALUE_CHECKS, ids=_VALUE_CHECK_IDS
)
def test_value_under_an_undeclared_key_is_left_out(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """A value wired under an undeclared key yields no row from either hive."""
    plugin = make_plugin(plugin_cls, tmp_path, user_profiles=make_user_profiles())
    undeclared_key = r"Decoy\Path\No\Winlogon\Check\Declares"
    setup_keys(plugin, {undeclared_key: make_node(values={value_name: value_data})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"),
    [
        (WinlogonShell, "Shell"),
        (WinlogonUserinit, "Userinit"),
        (WinlogonAppSetup, "AppSetup"),
    ],
    ids=["Shell", "Userinit", "AppSetup"],
)
def test_per_user_value_is_reported_for_its_profile(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """The values a user's own hive may hold are reported under that profile."""
    plugin = make_plugin(
        plugin_cls, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(plugin, {_USER_WINLOGON_KEY: make_node(values={value_name: _PAYLOAD})})

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_USER_WINLOGON_PATH}\{value_name}", _PAYLOAD)]
    assert findings[0].access_gained is AccessLevel.USER


def test_per_user_taskman_value_is_left_out(tmp_path: Path) -> None:
    """explorer.exe reads Taskman from HKLM alone, so a user's value yields no row."""
    plugin = make_plugin(
        WinlogonTaskman, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(plugin, {_USER_WINLOGON_KEY: make_node(values={"Taskman": _PAYLOAD})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"),
    [
        (WinlogonShell, "Shell", "explorer.exe"),
        (WinlogonVMApplet, "VMApplet", "SystemPropertiesPerformance.exe /pagefile"),
    ],
    ids=["Shell", "VMApplet"],
)
def test_default_value_is_reported_for_the_profile_to_rate(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """run() reports a default value and leaves its rating to the shipped profile."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={value_name: value_data})})

    assert [finding.value for finding in plugin.run()] == [value_data]


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"),
    [
        (WinlogonShell, "Shell"),
        (WinlogonUserinit, "Userinit"),
        (WinlogonAppSetup, "AppSetup"),
        (WinlogonSystem, "System"),
    ],
    ids=["Shell", "Userinit", "AppSetup", "System"],
)
def test_comma_delimited_list_is_split_into_its_programs(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """Each program of a comma-delimited list is a row of its own."""
    program_list = rf"C:\Windows\system32\good.exe, {_PAYLOAD}"
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={value_name: program_list})})

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_WINLOGON_PATH}\{value_name}", r"C:\Windows\system32\good.exe"),
        (rf"{_MACHINE_WINLOGON_PATH}\{value_name}", _PAYLOAD),
    ]


def test_shell_payload_after_the_comma_is_its_own_finding(tmp_path: Path) -> None:
    """The program appended to explorer.exe is a row of its own and rates MEDIUM."""
    plugin = make_plugin(WinlogonShell, tmp_path)
    shell = f"explorer.exe, {_PAYLOAD}"
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={"Shell": shell})})

    findings = plugin.run()

    assert [finding.value for finding in findings] == ["explorer.exe", _PAYLOAD]
    assert _severity(WinlogonShell, findings[1].value, signer="") is Severity.MEDIUM


def test_userinit_default_loses_its_trailing_comma(tmp_path: Path) -> None:
    """The default ends in a comma, and its row holds userinit.exe alone."""
    plugin = make_plugin(WinlogonUserinit, tmp_path)
    setup_keys(
        plugin,
        {_WINLOGON_KEY: make_node(values={"Userinit": f"{_DEFAULT_USERINIT},"})},
    )

    assert [finding.value for finding in plugin.run()] == [_DEFAULT_USERINIT]


def test_userinit_payload_before_a_trailing_comma_is_split_off(tmp_path: Path) -> None:
    """A program between userinit.exe and the trailing comma is a row of its own."""
    program_list = f"{_DEFAULT_USERINIT},{_PAYLOAD},"
    plugin = make_plugin(WinlogonUserinit, tmp_path)
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={"Userinit": program_list})})

    assert [finding.value for finding in plugin.run()] == [_DEFAULT_USERINIT, _PAYLOAD]


def test_userinit_splits_the_per_user_value_too(tmp_path: Path) -> None:
    """A user's Userinit list splits the same way, each program under the user."""
    program_list = f"{_DEFAULT_USERINIT},{_PAYLOAD}"
    plugin = make_plugin(
        WinlogonUserinit, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(
        plugin, {_USER_WINLOGON_KEY: make_node(values={"Userinit": program_list})}
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_USER_WINLOGON_PATH}\Userinit", _DEFAULT_USERINIT),
        (rf"{_USER_WINLOGON_PATH}\Userinit", _PAYLOAD),
    ]
    assert all(finding.access_gained is AccessLevel.USER for finding in findings)


@pytest.mark.parametrize(
    ("plugin_cls", "value", "signer", "expected"),
    [
        (WinlogonShell, "explorer.exe", "Microsoft Windows", Severity.INFO),
        (WinlogonShell, "explorer.exe", "", Severity.LOW),
        (WinlogonShell, _PAYLOAD, "", Severity.MEDIUM),
        (WinlogonUserinit, _DEFAULT_USERINIT, "Microsoft Windows", Severity.INFO),
        (WinlogonUserinit, _DEFAULT_USERINIT, "", Severity.LOW),
        (WinlogonUserinit, _PAYLOAD, "", Severity.MEDIUM),
        (
            WinlogonUserinit,
            r"C:\ProgramData\userinit.exe",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            WinlogonUserinit,
            f"{_DEFAULT_USERINIT}.evil.exe",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            WinlogonUserinit,
            f"{_DEFAULT_USERINIT},{_PAYLOAD}",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            WinlogonVMApplet,
            "SystemPropertiesPerformance.exe /pagefile",
            "Microsoft Windows",
            Severity.INFO,
        ),
        (WinlogonNotifyPackages, "scecli", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "shell_default_signed",
        "shell_default_unsigned",
        "shell_payload",
        "userinit_default_signed",
        "userinit_default_unsigned",
        "userinit_payload",
        "userinit_outside_system32",
        "userinit_longer_name",
        "userinit_unsplit_list",
        "vmapplet_default_signed",
        "notify_named_as_an_lsa_package",
    ],
)
def test_shipped_profile_allows_only_the_signed_defaults(
    plugin_cls: type[WindowsPlugin], value: str, signer: str, expected: Severity
) -> None:
    """A signed default rates INFO, an unsigned one LOW, and a look-alike MEDIUM."""
    assert _severity(plugin_cls, value, signer=signer) is expected


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "description"),
    [
        (
            WinlogonAppSetup,
            "AppSetup",
            "AppSetup holds a comma-delimited list of programs userinit.exe runs in "
            "the user's session at logon when Terminal Server application "
            "compatibility (TSAppCompat) is on.",
        ),
        (
            WinlogonVMApplet,
            "VMApplet",
            "VMApplet names the program userinit.exe runs in the user's session at "
            "logon when Windows started with a temporary paging file.",
        ),
    ],
    ids=["AppSetup", "VMApplet"],
)
def test_description_names_userinit_as_the_program_that_runs_the_value(
    tmp_path: Path, plugin_cls: type, value_name: str, description: str
) -> None:
    """userinit.exe reads AppSetup and VMApplet, so their programs run as the user."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_WINLOGON_KEY: make_node(values={value_name: _PAYLOAD})})

    assert [finding.description for finding in plugin.run()] == [description]


def test_notify_reads_the_dll_name_of_every_notify_subkey(tmp_path: Path) -> None:
    """The DllName of each Notify subkey is reported as a SYSTEM row."""
    plugin = make_plugin(WinlogonNotifyPackages, tmp_path)
    setup_keys(plugin, {_NOTIFY_KEY: _notify_packages()})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_MACHINE_WINLOGON_PATH}\Notify\evilnotify\DllName", _NOTIFY_DLL)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_notify_description_names_the_windows_versions_that_load_packages(
    tmp_path: Path,
) -> None:
    """Notify packages load up to Windows Server 2003, and the row says so."""
    plugin = make_plugin(WinlogonNotifyPackages, tmp_path)
    setup_keys(plugin, {_NOTIFY_KEY: _notify_packages()})

    assert [finding.description for finding in plugin.run()] == [
        "Up to Windows Server 2003, Winlogon loads each Winlogon\\Notify subkey's "
        "DllName into its SYSTEM process and calls it on logon, logoff, lock and "
        "unlock. Windows Vista and later load none of these notification packages."
    ]


def test_lsa_notification_packages_are_left_out(tmp_path: Path) -> None:
    """The LSA notification packages are left to lsa_password_filter."""
    plugin = make_plugin(WinlogonNotifyPackages, tmp_path)
    packages = {"Notification Packages": ["scecli", "evilfilter"]}
    setup_keys(plugin, {r"ControlSet001\Control\Lsa": make_node(values=packages)})

    assert plugin.run() == []
