"""Tests for the Terminal Services and RDP autostart checks (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.terminal_services import (
    RdpClxDll,
    RdpVirtualChannel,
    RdpWdsStartupPrograms,
    TsInitialProgram,
)

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_RDPWD_KEY = r"ControlSet001\Control\Terminal Server\Wds\rdpwd"
_STARTUP_PROGRAMS_PATH = rf"HKLM\SYSTEM\{_RDPWD_KEY}\StartupPrograms"
_INSTALL_SHADOW_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install"
    r"\Software\Microsoft\Windows\CurrentVersion"
)
_SHADOW_RUNONCEEX_KEY = rf"{_INSTALL_SHADOW_KEY}\RunOnceEx"
_SECTION_PATH = rf"HKLM\SOFTWARE\{_SHADOW_RUNONCEEX_KEY}\0001"
_ADDINS_KEY = r"Microsoft\Terminal Server Client\Default\AddIns"
_ADDIN_NAME_PATH = rf"HKLM\SOFTWARE\{_ADDINS_KEY}\MyAddin\Name"
_ADDIN_DLL = r"C:\evil.dll"

_VALUE_CASES: list[tuple[type, str, str, str, str]] = [
    (
        TsInitialProgram,
        r"HKLM\SOFTWARE",
        r"Policies\Microsoft\Windows NT\Terminal Services",
        "InitialProgram",
        r"C:\backdoor.exe",
    ),
    (RdpWdsStartupPrograms, r"HKLM\SYSTEM", _RDPWD_KEY, "StartupPrograms", "evil_clip"),
    (
        RdpClxDll,
        r"HKLM\SYSTEM",
        r"ControlSet001\Control\Terminal Server\DefaultUserConfiguration",
        "ClxDllPath",
        r"C:\evil\clx.dll",
    ),
]


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _addins(values: dict[str, object]) -> RegistryNode:
    """Build an AddIns key holding the MyAddin subkey with the given values."""
    return make_node(children={"MyAddin": make_node(values=values)})


def _runonceex(section: RegistryNode) -> RegistryNode:
    """Build a RunOnceEx key holding the given section as its subkey 0001."""
    return make_node(children={"0001": section})


def _startup_programs_findings(tmp_path: Path, program_list: str) -> list[Finding]:
    """Return the rows of the StartupPrograms check over the given program list."""
    plugin = make_plugin(RdpWdsStartupPrograms, tmp_path)
    values = {"StartupPrograms": program_list}
    setup_keys(plugin, {_RDPWD_KEY: make_node(values=values)})
    return plugin.run()


@pytest.mark.parametrize(
    ("plugin_cls", "hive_path", "key", "value_name", "value_data"),
    _VALUE_CASES,
    ids=[case[0].__name__ for case in _VALUE_CASES],
)
def test_value_is_read_from_its_declared_key(
    tmp_path: Path,
    plugin_cls: type,
    hive_path: str,
    key: str,
    value_name: str,
    value_data: str,
) -> None:
    """Each check reports its value at the key it declares, as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {key: make_node(values={value_name: value_data})})

    findings = plugin.run()

    assert _reported(findings) == [(rf"{hive_path}\{key}\{value_name}", value_data)]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.001"


def test_startup_programs_list_is_split_into_its_programs(tmp_path: Path) -> None:
    """termsrv.dll starts each comma-separated program, so each one is a row."""
    findings = _startup_programs_findings(tmp_path, r"rdpclip,C:\evil.exe")

    assert _reported(findings) == [
        (_STARTUP_PROGRAMS_PATH, "rdpclip"),
        (_STARTUP_PROGRAMS_PATH, r"C:\evil.exe"),
    ]


def test_default_startup_program_is_one_row(tmp_path: Path) -> None:
    """The default rdpclip alone yields one row holding rdpclip."""
    findings = _startup_programs_findings(tmp_path, "rdpclip")

    assert _reported(findings) == [(_STARTUP_PROGRAMS_PATH, "rdpclip")]


def test_startup_programs_description_names_a_comma_delimited_list(
    tmp_path: Path,
) -> None:
    """The StartupPrograms row describes its value as a comma-delimited list."""
    findings = _startup_programs_findings(tmp_path, "rdpclip")

    assert [finding.description for finding in findings] == [
        "The WDS StartupPrograms value is a comma-delimited list of programs "
        "started in every RDP session. The default is 'rdpclip' alone."
    ]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("rdpclip", Severity.INFO), ("rdpclip_evil", Severity.MEDIUM)],
    ids=["default", "other_program"],
)
def test_shipped_profile_allows_only_the_default_startup_program(
    value: str, expected: Severity
) -> None:
    """rdpclip is the clipboard helper every RDP session starts, so it rates INFO."""
    check_id = RdpWdsStartupPrograms.definition.id
    finding = Finding(value=value, check_id=check_id)

    assert shipped_profile().policy_for(check_id).classify(finding) is expected


def test_name_value_of_an_add_in_is_reported(tmp_path: Path) -> None:
    """The Remote Desktop client loads the DLL an add-in subkey names."""
    plugin = make_plugin(RdpVirtualChannel, tmp_path)
    setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": _ADDIN_DLL})})

    findings = plugin.run()

    assert _reported(findings) == [(_ADDIN_NAME_PATH, _ADDIN_DLL)]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_settings_of_an_add_in_are_left_out(tmp_path: Path) -> None:
    """View Enabled is a setting of the add-in, and its 1 yields no row."""
    values: dict[str, object] = {"Name": _ADDIN_DLL, "View Enabled": 1}
    plugin = make_plugin(RdpVirtualChannel, tmp_path)
    setup_keys(plugin, {_ADDINS_KEY: _addins(values)})

    assert _reported(plugin.run()) == [(_ADDIN_NAME_PATH, _ADDIN_DLL)]


def test_binary_name_keeps_its_last_character(tmp_path: Path) -> None:
    """A name stored as UTF-16 bytes is shown whole, as hex, with nothing cut."""
    stored = _ADDIN_DLL.encode("utf-16-le")
    plugin = make_plugin(RdpVirtualChannel, tmp_path)
    setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": stored})})

    findings = plugin.run()

    assert [finding.value for finding in findings] == [stored.hex(" ")]
    assert bytes.fromhex(findings[0].value).decode("utf-16-le") == _ADDIN_DLL


def test_add_in_with_a_blank_name_is_left_out(tmp_path: Path) -> None:
    """An add-in with a blank name loads nothing, so it yields no row."""
    plugin = make_plugin(RdpVirtualChannel, tmp_path)
    setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": ""})})

    assert plugin.run() == []


@pytest.mark.parametrize("key_name", ["Run", "Runonce"])
def test_value_of_a_flat_shadow_key_is_reported(tmp_path: Path, key_name: str) -> None:
    """The flat shadow Run and Runonce keys hold their commands as values."""
    shadow_key = rf"{_INSTALL_SHADOW_KEY}\{key_name}"
    plugin = make_plugin(TsInitialProgram, tmp_path)
    setup_keys(plugin, {shadow_key: make_node(values={"Updater": r"C:\evil\rdp.exe"})})

    assert _reported(plugin.run()) == [
        (rf"HKLM\SOFTWARE\{shadow_key}\Updater", r"C:\evil\rdp.exe")
    ]


def test_runonceex_section_command_is_reported(tmp_path: Path) -> None:
    """RunOnceEx keeps its commands one level down, in ordered section subkeys."""
    command = r"C:\ProgramData\evil.dll|Install"
    plugin = make_plugin(TsInitialProgram, tmp_path)
    setup_keys(
        plugin, {_SHADOW_RUNONCEEX_KEY: _runonceex(make_node(values={"1": command}))}
    )

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_SECTION_PATH}\1", command)]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_runonceex_depend_subkey_command_is_reported(tmp_path: Path) -> None:
    """A section's Depend subkey names DLLs loaded before the command runs."""
    depend = make_node(values={"1": r"C:\ProgramData\evil.dll"})
    section = make_node(children={"Depend": depend})
    plugin = make_plugin(TsInitialProgram, tmp_path)
    setup_keys(plugin, {_SHADOW_RUNONCEEX_KEY: _runonceex(section)})

    assert _reported(plugin.run()) == [
        (rf"{_SECTION_PATH}\Depend\1", r"C:\ProgramData\evil.dll")
    ]


def test_runonceex_title_and_flags_are_left_out(tmp_path: Path) -> None:
    """The values of the RunOnceEx key itself configure a dialog and run nothing."""
    dialog = make_node(values={"Title": "Installing", "Flags": 128})
    plugin = make_plugin(TsInitialProgram, tmp_path)
    setup_keys(plugin, {_SHADOW_RUNONCEEX_KEY: dialog})

    assert plugin.run() == []


def test_runonceex_section_caption_is_left_out(tmp_path: Path) -> None:
    """A section's unnamed default holds the progress caption and runs nothing."""
    section = make_node(values={"(Default)": "Installing updates"})
    plugin = make_plugin(TsInitialProgram, tmp_path)
    setup_keys(plugin, {_SHADOW_RUNONCEEX_KEY: _runonceex(section)})

    assert plugin.run() == []


def test_machine_runonceex_key_is_left_to_run_keys(tmp_path: Path) -> None:
    """The machine-wide RunOnceEx belongs to run_keys and is left unread here."""
    section = make_node(values={"1": r"C:\ProgramData\evil.dll|Install"})
    plugin = make_plugin(TsInitialProgram, tmp_path)
    machine_runonceex_key = r"Microsoft\Windows\CurrentVersion\RunOnceEx"
    setup_keys(plugin, {machine_runonceex_key: _runonceex(section)})

    assert plugin.run() == []
