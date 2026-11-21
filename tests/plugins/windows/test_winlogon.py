"""Tests for the Winlogon logon-helper checks (T1547.004)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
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
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_MACHINE_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
_USER_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_MACHINE_PATH = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_USER_PATH = r"HKU\alice\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_NOTIFY_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon\Notify"
_NOTIFY_PATH = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify"
_LSA_KEY = r"ControlSet001\Control\Lsa"
_DECOY_KEY = r"Decoy\Path\No\Winlogon\Check\Declares"

_DEFAULT_USERINIT = r"C:\Windows\system32\userinit.exe"
_PAYLOAD = r"C:\ProgramData\evil.exe"
_SHIPPED_PROFILE = DetectionProfile.load(WINDOWS.default_profile)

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

_BENIGN_DEFAULTS: list[tuple[type, str, str]] = [
    (WinlogonShell, "Shell", "explorer.exe"),
    (WinlogonVMApplet, "VMApplet", "SystemPropertiesPerformance.exe /pagefile"),
]

_COMMA_LISTS: list[tuple[type, str]] = [
    (WinlogonShell, "Shell"),
    (WinlogonUserinit, "Userinit"),
    (WinlogonAppSetup, "AppSetup"),
    (WinlogonSystem, "System"),
]
_COMMA_LIST_IDS = [value_name for _cls, value_name in _COMMA_LISTS]


def _severity(check_id: str, value: str, *, signer: str) -> Severity:
    """Classify one value through the shipped profile exactly as a scan would."""
    finding = Finding(
        path=f"{_MACHINE_PATH}\\Userinit",
        value=value,
        check_id=check_id,
        access_gained=AccessLevel.SYSTEM,
        signer=signer,
        exists=bool(signer),
    )
    return _SHIPPED_PROFILE.policy_for(check_id).classify(finding)


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"), _VALUE_CHECKS, ids=_VALUE_CHECK_IDS
)
def test_value_is_read_from_the_winlogon_key(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """Each Winlogon value check reads the machine Winlogon key and reports it."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values={value_name: value_data})})

    findings = plugin.run()

    assert _reported(findings) == [(f"{_MACHINE_PATH}\\{value_name}", value_data)]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.004"


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"), _VALUE_CHECKS, ids=_VALUE_CHECK_IDS
)
def test_undeclared_key_produces_nothing(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """A hive answering only an undeclared key yields nothing, pinning the read."""
    plugin = make_plugin(plugin_cls, tmp_path, user_profiles=make_user_profiles())
    setup_keys(plugin, {_DECOY_KEY: make_node(values={value_name: value_data})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"),
    [
        (WinlogonShell, "Shell"),
        (WinlogonUserinit, "Userinit"),
        (WinlogonTaskman, "Taskman"),
    ],
    ids=["Shell", "Userinit", "Taskman"],
)
def test_per_user_value_is_reported_for_its_profile(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """The values a user's own hive may hold are reported under that profile."""
    plugin = make_plugin(
        plugin_cls, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_USER_KEY: make_node(values={value_name: _PAYLOAD})})

    findings = plugin.run()

    assert _reported(findings) == [(f"{_USER_PATH}\\{value_name}", _PAYLOAD)]
    assert findings[0].access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "value_data"),
    _BENIGN_DEFAULTS,
    ids=["Shell", "VMApplet"],
)
def test_benign_default_is_still_emitted_by_run(
    tmp_path: Path, plugin_cls: type, value_name: str, value_data: str
) -> None:
    """Known-good defaults are emitted by run() and suppressed by the profile."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values={value_name: value_data})})

    assert [finding.value for finding in plugin.run()] == [value_data]


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"), _COMMA_LISTS, ids=_COMMA_LIST_IDS
)
def test_comma_delimited_list_is_split_into_its_programs(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """A program appended after a comma must resolve on its own merits."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={value_name: f"C:\\Windows\\system32\\good.exe, {_PAYLOAD}"}
            )
        },
    )

    assert _reported(plugin.run()) == [
        (f"{_MACHINE_PATH}\\{value_name}", r"C:\Windows\system32\good.exe"),
        (f"{_MACHINE_PATH}\\{value_name}", _PAYLOAD),
    ]


def test_shell_payload_after_the_comma_is_its_own_finding(tmp_path: Path) -> None:
    """For 'explorer.exe, C:\\evil.exe' the appended program is what must be hashed."""
    plugin = make_plugin(WinlogonShell, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_KEY: make_node(values={"Shell": f"explorer.exe, {_PAYLOAD}"})},
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == ["explorer.exe", _PAYLOAD]
    assert _severity("winlogon_shell", findings[1].value, signer="") is Severity.MEDIUM


def test_userinit_default_loses_its_trailing_comma(tmp_path: Path) -> None:
    """The shipped default ends in a comma, which stops the file resolving at all."""
    plugin = make_plugin(WinlogonUserinit, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_KEY: make_node(values={"Userinit": f"{_DEFAULT_USERINIT},"})},
    )

    assert [finding.value for finding in plugin.run()] == [_DEFAULT_USERINIT]


def test_userinit_payload_before_a_trailing_comma_is_split_off(tmp_path: Path) -> None:
    """A payload hidden inside one blob resolves as neither command and is missed."""
    plugin = make_plugin(WinlogonUserinit, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={"Userinit": f"{_DEFAULT_USERINIT},{_PAYLOAD},"}
            )
        },
    )

    assert [finding.value for finding in plugin.run()] == [_DEFAULT_USERINIT, _PAYLOAD]


def test_userinit_splits_the_per_user_value_too(tmp_path: Path) -> None:
    """The HKU half of the Userinit target splits its components the same way."""
    plugin = make_plugin(
        WinlogonUserinit, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {_USER_KEY: make_node(values={"Userinit": f"{_DEFAULT_USERINIT},{_PAYLOAD}"})},
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (f"{_USER_PATH}\\Userinit", _DEFAULT_USERINIT),
        (f"{_USER_PATH}\\Userinit", _PAYLOAD),
    ]
    assert all(finding.access_gained is AccessLevel.USER for finding in findings)


@pytest.mark.parametrize(
    ("check_id", "value", "signer", "expected"),
    [
        ("winlogon_shell", "explorer.exe", "Microsoft Windows", Severity.INFO),
        ("winlogon_shell", "explorer.exe", "", Severity.LOW),
        ("winlogon_shell", _PAYLOAD, "", Severity.MEDIUM),
        ("winlogon_userinit", _DEFAULT_USERINIT, "Microsoft Windows", Severity.INFO),
        ("winlogon_userinit", _DEFAULT_USERINIT, "", Severity.LOW),
        ("winlogon_userinit", _PAYLOAD, "", Severity.MEDIUM),
        (
            "winlogon_userinit",
            r"C:\ProgramData\userinit.exe",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            "winlogon_userinit",
            r"C:\Windows\system32\userinit.exe.evil.exe",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            "winlogon_userinit",
            f"{_DEFAULT_USERINIT},{_PAYLOAD}",
            "Microsoft Windows",
            Severity.MEDIUM,
        ),
        (
            "winlogon_vmapplet",
            "SystemPropertiesPerformance.exe /pagefile",
            "Microsoft Windows",
            Severity.INFO,
        ),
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
    ],
)
def test_shipped_profile_allows_only_the_signed_defaults(
    check_id: str, value: str, signer: str, expected: Severity
) -> None:
    """A default is quiet only when signed, and nothing shaped like it slips by."""
    assert _severity(check_id, value, signer=signer) is expected


def test_notify_reads_the_dll_name_of_every_notify_subkey(tmp_path: Path) -> None:
    """Winlogon loads the DllName of each Notify subkey into its own SYSTEM process."""
    plugin = make_plugin(WinlogonNotifyPackages, tmp_path)
    setup_keys(
        plugin,
        {
            _NOTIFY_KEY: make_node(
                children={
                    "evilnotify": make_node(
                        name="evilnotify",
                        values={"DllName": r"C:\ProgramData\evil.dll"},
                    )
                }
            )
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (f"{_NOTIFY_PATH}\\evilnotify\\DllName", r"C:\ProgramData\evil.dll")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_notify_does_not_read_the_lsa_key(tmp_path: Path) -> None:
    """The LSA notification packages are left to lsa_password_filter."""
    plugin = make_plugin(WinlogonNotifyPackages, tmp_path)
    setup_keys(
        plugin,
        {
            _LSA_KEY: make_node(
                values={"Notification Packages": ["scecli", "evilfilter"]}
            )
        },
    )

    assert plugin.run() == []
