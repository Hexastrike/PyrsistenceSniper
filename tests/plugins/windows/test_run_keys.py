"""Tests for the Run keys check (T1547.001)."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1547.run_keys import RunKeys
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.core.models import Finding

_CURRENT_VERSION = r"Microsoft\Windows\CurrentVersion"
_HKLM_RUN_KEY = rf"{_CURRENT_VERSION}\Run"
_HKLM_RUNONCEEX_KEY = rf"{_CURRENT_VERSION}\RunOnceEx"
_HKCU_RUN_KEY = rf"SOFTWARE\{_CURRENT_VERSION}\Run"
_HKCU_RUNONCEEX_KEY = rf"SOFTWARE\{_CURRENT_VERSION}\RunOnceEx"
_DECOY_KEY = r"Decoy\Path\No\Check\Declares"
_EVIL_COMMAND = r"C:\Users\alice\AppData\Roaming\evil.exe"
_ONEDRIVE_COMMAND = (
    r'"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'
)
_SECTION_COMMAND = r"C:\ProgramData\evil.dll|Install"
_SECTION_DEPEND_DLL = r"C:\ProgramData\loader.dll"
_SECTION_CAPTION = "Installing Windows updates..."
_EDGE_WEBVIEW_COMMAND = (
    r'"C:\Program Files (x86)\Microsoft\EdgeWebView\Application'
    r'\151.0.4129.107\Installer\setup.exe" --uninstall'
)

_FLAT_MACHINE_KEYS = (
    rf"{_CURRENT_VERSION}\Run",
    rf"{_CURRENT_VERSION}\RunOnce",
    rf"{_CURRENT_VERSION}\Policies\Explorer\Run",
    rf"Wow6432Node\{_CURRENT_VERSION}\Run",
    rf"Wow6432Node\{_CURRENT_VERSION}\RunOnce",
)
_SECTION_MACHINE_KEYS = (
    rf"{_CURRENT_VERSION}\RunEx",
    rf"{_CURRENT_VERSION}\RunOnceEx",
    rf"Wow6432Node\{_CURRENT_VERSION}\RunOnceEx",
)
_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for("run_keys")


def _section_node(values: dict[str, object], section: str = "0001") -> object:
    """Build a RunOnceEx key holding one ordered section subkey with those values."""
    return make_node(children={section: make_node(name=section, values=values)})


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


@pytest.mark.parametrize("key_path", _SECTION_MACHINE_KEYS)
def test_section_command_of_a_machine_key_is_reported(
    key_path: str, tmp_path: Path
) -> None:
    """RunEx and RunOnceEx commands live one level down, in ordered section subkeys."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {key_path: _section_node({"1": _SECTION_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{key_path}\0001\1", _SECTION_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert _SHIPPED_POLICY.classify(findings[0]) is Severity.MEDIUM


@pytest.mark.parametrize("key_path", _SECTION_MACHINE_KEYS)
def test_title_and_flags_of_a_section_key_are_not_reported(
    key_path: str, tmp_path: Path
) -> None:
    """The values of the key itself configure a progress dialog and run nothing."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin, {key_path: make_node(values={"Title": "Installing", "Flags": 128})}
    )

    assert plugin.run() == []


def test_hkcu_run_value_is_reported(tmp_path: Path) -> None:
    """A malicious per-user Run value fires as a USER finding naming its profile."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(plugin, {_HKCU_RUN_KEY: make_node(values={"EvilApp": _EVIL_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKU\alice\{_HKCU_RUN_KEY}\EvilApp", _EVIL_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.USER
    assert _SHIPPED_POLICY.classify(findings[0]) is Severity.MEDIUM


def test_hkcu_onedrive_stays_quiet(tmp_path: Path) -> None:
    """The OneDrive auto-start every real profile carries stays below MEDIUM."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin, {_HKCU_RUN_KEY: make_node(values={"OneDrive": _ONEDRIVE_COMMAND})}
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [_ONEDRIVE_COMMAND]
    assert findings[0].access_gained is AccessLevel.USER
    assert _SHIPPED_POLICY.classify(_signed_by_microsoft(findings[0])) is Severity.INFO


def test_runonceex_depend_dll_is_reported(tmp_path: Path) -> None:
    """The Depend subkey a section loads DLLs from is descended into as well."""
    plugin = make_plugin(RunKeys, tmp_path)
    depend = make_node(name="Depend", values={"1": _SECTION_DEPEND_DLL})
    section = make_node(
        name="0001", values={"1": _SECTION_COMMAND}, children={"Depend": depend}
    )
    setup_keys(plugin, {_HKLM_RUNONCEEX_KEY: make_node(children={"0001": section})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{_HKLM_RUNONCEEX_KEY}\0001\1", _SECTION_COMMAND),
        (rf"HKLM\SOFTWARE\{_HKLM_RUNONCEEX_KEY}\0001\Depend\1", _SECTION_DEPEND_DLL),
    ]


def test_hkcu_runonceex_section_command_is_reported(tmp_path: Path) -> None:
    """A per-user RunOnceEx section fires as a USER finding naming its profile."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(plugin, {_HKCU_RUNONCEEX_KEY: _section_node({"1": _SECTION_COMMAND})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKU\alice\{_HKCU_RUNONCEEX_KEY}\0001\1", _SECTION_COMMAND)
    ]
    assert findings[0].access_gained is AccessLevel.USER


def test_section_caption_stays_quiet(tmp_path: Path) -> None:
    """A section's unnamed default is its progress caption, which is never run."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin, {_HKLM_RUNONCEEX_KEY: _section_node({"(Default)": _SECTION_CAPTION})}
    )

    assert plugin.run() == []


def test_shipped_allow_rule_covers_a_section_command(tmp_path: Path) -> None:
    """A benign signed installer command in a section is suppressed as elsewhere."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(
        plugin, {_HKLM_RUNONCEEX_KEY: _section_node({"1": _EDGE_WEBVIEW_COMMAND})}
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [_EDGE_WEBVIEW_COMMAND]
    assert _SHIPPED_POLICY.classify(_signed_by_microsoft(findings[0])) is Severity.INFO


def test_subkeys_of_a_flat_run_key_are_not_descended(tmp_path: Path) -> None:
    """Windows never executes a subkey of Run, so nothing below it is a finding."""
    plugin = make_plugin(RunKeys, tmp_path)
    setup_keys(plugin, {_HKLM_RUN_KEY: _section_node({"1": _SECTION_COMMAND})})

    assert plugin.run() == []


def test_undeclared_key_is_not_read(tmp_path: Path) -> None:
    """A hive answering only an undeclared key yields nothing, pinning the reads."""
    plugin = make_plugin(RunKeys, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(plugin, {_DECOY_KEY: make_node(values={"EvilApp": _EVIL_COMMAND})})

    assert plugin.run() == []


# wab.exe is itself on the LOLBin list. The rule names the product directory,
# so the default is quiet although it is a LOLBin, and a payload of the same
# name anywhere else is not.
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
    """A shipped rule still fires for a default that is on the LOLBin list."""
    finding = Finding(
        path=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsMail",
        value=value,
        check_id="run_keys",
        signer=signer,
        is_lolbin=True,
    )

    assert shipped_profile().policy_for("run_keys").classify(finding) is expected
