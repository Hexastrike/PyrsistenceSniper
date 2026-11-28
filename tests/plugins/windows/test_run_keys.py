"""Tests for the Run keys check (T1547.001)."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.run_keys import RunKeys
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_RUN_KEY = r"Microsoft\Windows\CurrentVersion\Run"
_MACHINE_RUN_ONCE_EX_KEY = r"Microsoft\Windows\CurrentVersion\RunOnceEx"
_USER_RUN_KEY = rf"SOFTWARE\{_MACHINE_RUN_KEY}"
_SECTION = "0001"
_EVIL_COMMAND = r"C:\Users\alice\AppData\Roaming\evil.exe"
_SECTION_COMMAND = r"C:\ProgramData\evil.dll|Install"

_FLAT_MACHINE_KEYS = (
    _MACHINE_RUN_KEY,
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
)
_SECTION_MACHINE_KEYS = (
    _MACHINE_RUN_ONCE_EX_KEY,
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx",
)
_SHIPPED_POLICY = shipped_profile().policy_for("run_keys")


def _section_node(values: dict[str, object]) -> RegistryNode:
    """Build a key holding one ordered section subkey with those values."""
    return make_node(children={_SECTION: make_node(name=_SECTION, values=values)})


def _signed_by_microsoft(finding: Finding) -> Finding:
    """Return the finding as resolution leaves a present, Microsoft-signed target."""
    return replace(finding, exists=True, is_lolbin=False, signer="Microsoft")


@pytest.mark.parametrize("key_path", _FLAT_MACHINE_KEYS)
def test_value_of_a_flat_machine_key_is_reported(key_path: str, tmp_path: Path) -> None:
    """Every flat machine key the check declares is read, at that literal path."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {key_path: make_node(values={"EvilApp": _EVIL_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{key_path}\EvilApp", _EVIL_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_description_names_every_key_the_check_reads(tmp_path: Path) -> None:
    """Each row names the four keys whose listed programs start at user logon."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {_MACHINE_RUN_KEY: make_node(values={"EvilApp": _EVIL_COMMAND})})

    assert [finding.description for finding in plugin.run()] == [
        "The Run, RunOnce and RunOnceEx keys and the Policies\\Explorer\\Run key "
        "start the programs they list at user logon."
    ]


def test_section_command_of_a_run_ex_key_yields_no_row(tmp_path: Path) -> None:
    """Windows starts nothing from a RunEx key, so its sections are left out."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            r"Microsoft\Windows\CurrentVersion\RunEx": _section_node(
                {"1": _SECTION_COMMAND}
            ),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx": _section_node(
                {"1": _SECTION_COMMAND}
            ),
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize("key_path", _SECTION_MACHINE_KEYS)
def test_section_command_of_a_machine_key_is_reported(
    key_path: str, tmp_path: Path
) -> None:
    """RunOnceEx commands live one level down, in ordered section subkeys."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {key_path: _section_node({"1": _SECTION_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{key_path}\{_SECTION}\1", _SECTION_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert _SHIPPED_POLICY.classify(findings[0]) is Severity.MEDIUM


@pytest.mark.parametrize("key_path", _SECTION_MACHINE_KEYS)
def test_title_and_flags_of_a_section_key_yield_no_row(
    key_path: str, tmp_path: Path
) -> None:
    """The values of the key itself configure a progress dialog and run nothing."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin, {key_path: make_node(values={"Title": "Installing", "Flags": 128})}
    )

    assert plugin.run() == []


def test_user_run_value_is_reported(tmp_path: Path) -> None:
    """A malicious per-user Run value fires as a USER finding naming its profile."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(plugin, {_USER_RUN_KEY: make_node(values={"EvilApp": _EVIL_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKU\alice\{_USER_RUN_KEY}\EvilApp", _EVIL_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.USER
    assert _SHIPPED_POLICY.classify(findings[0]) is Severity.MEDIUM


def test_user_onedrive_autostart_stays_quiet(tmp_path: Path) -> None:
    """The OneDrive auto-start every real profile carries stays below MEDIUM."""
    onedrive_command = (
        r'"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'
    )
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin, {_USER_RUN_KEY: make_node(values={"OneDrive": onedrive_command})}
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [onedrive_command]
    assert findings[0].access_gained is AccessLevel.USER
    assert _SHIPPED_POLICY.classify(_signed_by_microsoft(findings[0])) is Severity.INFO


def test_runonceex_depend_dll_is_reported(tmp_path: Path) -> None:
    """The Depend subkey a section loads DLLs from is descended into as well."""
    plugin = make_plugin(RunKeys, tmp_path)
    depend = make_node(name="Depend", values={"1": r"C:\ProgramData\loader.dll"})
    section = make_node(
        name=_SECTION, values={"1": _SECTION_COMMAND}, children={"Depend": depend}
    )
    setup_keys(
        plugin, {_MACHINE_RUN_ONCE_EX_KEY: make_node(children={_SECTION: section})}
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{_MACHINE_RUN_ONCE_EX_KEY}\{_SECTION}\1", _SECTION_COMMAND),
        (
            rf"HKLM\SOFTWARE\{_MACHINE_RUN_ONCE_EX_KEY}\{_SECTION}\Depend\1",
            r"C:\ProgramData\loader.dll",
        ),
    ]


def test_user_runonceex_section_command_is_reported(tmp_path: Path) -> None:
    """A per-user RunOnceEx section fires as a USER finding naming its profile."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            rf"SOFTWARE\{_MACHINE_RUN_ONCE_EX_KEY}": _section_node(
                {"1": _SECTION_COMMAND}
            )
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            rf"HKU\alice\SOFTWARE\{_MACHINE_RUN_ONCE_EX_KEY}\{_SECTION}\1",
            _SECTION_COMMAND,
        )
    ]
    assert findings[0].access_gained is AccessLevel.USER


def test_section_caption_yields_no_row(tmp_path: Path) -> None:
    """A section's unnamed default is its progress caption, which runs nothing."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_RUN_ONCE_EX_KEY: _section_node(
                {"(Default)": "Installing Windows updates..."}
            )
        },
    )

    assert plugin.run() == []


def test_shipped_allow_rule_covers_a_section_command(tmp_path: Path) -> None:
    """A benign signed installer command in a section is suppressed as elsewhere."""
    edge_webview_command = (
        r'"C:\Program Files (x86)\Microsoft\EdgeWebView\Application'
        r'\151.0.4129.107\Installer\setup.exe" --uninstall'
    )
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_RUN_ONCE_EX_KEY: _section_node({"1": edge_webview_command})},
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [edge_webview_command]
    assert _SHIPPED_POLICY.classify(_signed_by_microsoft(findings[0])) is Severity.INFO


def test_subkeys_of_a_flat_run_key_are_left_out(tmp_path: Path) -> None:
    """A flat Run key runs its own values, so its subkeys yield no row."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {_MACHINE_RUN_KEY: _section_node({"1": _SECTION_COMMAND})})

    assert plugin.run() == []


def test_undeclared_key_yields_no_row(tmp_path: Path) -> None:
    """A hive answering only an undeclared key yields nothing, pinning the reads."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {r"Decoy\Path\No\Check\Declares": make_node(values={"EvilApp": _EVIL_COMMAND})},
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        pytest.param(
            r"C:\Program Files\Windows Mail\wab.exe",
            "Microsoft Windows",
            Severity.INFO,
            id="signed_default",
        ),
        pytest.param(
            r"C:\Program Files\Windows Mail\wab.exe",
            "",
            Severity.LOW,
            id="unsigned_file_at_the_default_path",
        ),
        pytest.param(
            r"C:\Users\Public\wab.exe", "", Severity.MEDIUM, id="same_name_elsewhere"
        ),
    ],
)
def test_shipped_profile_allows_the_windows_mail_default_though_it_is_a_lolbin(
    value: str, signer: str, expected: Severity
) -> None:
    """The Windows Mail rule allows the LOLBin wab.exe in its product folder alone."""
    finding = Finding(
        path=rf"HKLM\SOFTWARE\{_MACHINE_RUN_KEY}\WindowsMail",
        value=value,
        check_id="run_keys",
        signer=signer,
        is_lolbin=True,
    )

    assert _SHIPPED_POLICY.classify(finding) is expected
