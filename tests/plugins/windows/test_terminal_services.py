"""Tests for the Terminal Services and RDP autostart checks (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1547.terminal_services import (
    RdpClxDll,
    RdpVirtualChannel,
    RdpWdsStartupPrograms,
    TsInitialProgram,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_TS_INSTALL = (
    r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install"
    r"\Software\Microsoft\Windows\CurrentVersion"
)
_TS_RUNONCEEX_KEY = rf"{_TS_INSTALL}\RunOnceEx"
_TS_RUNONCEEX_PATH = rf"HKLM\SOFTWARE\{_TS_RUNONCEEX_KEY}"
_ADDINS_KEY = r"Microsoft\Terminal Server Client\Default\AddIns"
_ADDINS_PATH = rf"HKLM\SOFTWARE\{_ADDINS_KEY}"
_SECTION_COMMAND = r"C:\ProgramData\evil.dll|Install"
_WDS_STARTUP_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "rdp_wds_startup"
)

_VALUE_CASES: list[tuple[type, str, str, str, str]] = [
    (
        TsInitialProgram,
        r"Policies\Microsoft\Windows NT\Terminal Services",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        "InitialProgram",
        r"C:\backdoor.exe",
    ),
    (
        RdpWdsStartupPrograms,
        r"ControlSet001\Control\Terminal Server\Wds\rdpwd",
        r"HKLM\SYSTEM\ControlSet001\Control\Terminal Server\Wds\rdpwd",
        "StartupPrograms",
        "evil_clip",
    ),
    (
        RdpClxDll,
        r"ControlSet001\Control\Terminal Server\DefaultUserConfiguration",
        r"HKLM\SYSTEM\ControlSet001\Control\Terminal Server\DefaultUserConfiguration",
        "ClxDllPath",
        r"C:\evil\clx.dll",
    ),
]


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _addins(values: dict[str, object]) -> object:
    """Build an AddIns key holding one add-in subkey with the given values."""
    return make_node(children={"MyAddin": make_node("MyAddin", values)})


@pytest.mark.parametrize(
    ("plugin_cls", "key", "reported_key", "value_name", "value_data"),
    _VALUE_CASES,
    ids=[case[0].__name__ for case in _VALUE_CASES],
)
def test_value_is_read_from_its_declared_key(
    tmp_path: Path,
    plugin_cls: type,
    key: str,
    reported_key: str,
    value_name: str,
    value_data: str,
) -> None:
    """Each check reports its value at the key it declares, as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {key: make_node(values={value_name: value_data})})

    findings = plugin.run()

    assert _reported(findings) == [(rf"{reported_key}\{value_name}", value_data)]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.001"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("rdpclip", Severity.INFO), ("rdpclip_evil", Severity.MEDIUM)],
    ids=["default", "other_program"],
)
def test_shipped_profile_allows_only_the_default_startup_program(
    value: str, expected: Severity
) -> None:
    """rdpclip is the clipboard helper every RDP session starts, so it rates INFO."""
    finding = Finding(value=value, check_id="rdp_wds_startup")

    assert _WDS_STARTUP_POLICY.classify(finding) is expected


class TestRdpVirtualChannel:
    """Cases for RDP client add-ins, each naming its DLL in the Name value."""

    def test_name_value_of_an_add_in_is_reported(self, tmp_path: Path) -> None:
        """The Remote Desktop client loads the DLL an add-in subkey names."""
        plugin = make_plugin(RdpVirtualChannel, tmp_path)
        setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": r"C:\evil.dll"})})

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"{_ADDINS_PATH}\MyAddin\Name", r"C:\evil.dll")
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_settings_of_an_add_in_are_not_reported(self, tmp_path: Path) -> None:
        """View Enabled is a setting of the add-in, and its 1 yields no finding."""
        plugin = make_plugin(RdpVirtualChannel, tmp_path)
        setup_keys(
            plugin,
            {_ADDINS_KEY: _addins({"Name": r"C:\evil.dll", "View Enabled": 1})},
        )

        assert _reported(plugin.run()) == [
            (rf"{_ADDINS_PATH}\MyAddin\Name", r"C:\evil.dll")
        ]

    def test_binary_name_keeps_its_last_character(self, tmp_path: Path) -> None:
        """A name stored as UTF-16 bytes is shown whole, as hex, with nothing cut."""
        stored = r"C:\evil.dll".encode("utf-16-le")
        plugin = make_plugin(RdpVirtualChannel, tmp_path)
        setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": stored})})

        findings = plugin.run()

        assert [finding.value for finding in findings] == [stored.hex(" ")]
        assert bytes.fromhex(findings[0].value).decode("utf-16-le") == r"C:\evil.dll"

    def test_add_in_without_a_name_is_not_reported(self, tmp_path: Path) -> None:
        """An add-in with a blank name loads nothing, so it yields no finding."""
        plugin = make_plugin(RdpVirtualChannel, tmp_path)
        setup_keys(plugin, {_ADDINS_KEY: _addins({"Name": ""})})

        assert plugin.run() == []


class TestTerminalServerInstallShadow:
    """Cases for the Terminal Server Install shadow of the machine Run keys."""

    @pytest.mark.parametrize("key_name", ["Run", "Runonce"])
    def test_value_of_a_flat_shadow_key_is_reported(
        self, tmp_path: Path, key_name: str
    ) -> None:
        """The Run and RunOnce halves of the shadow hold their commands as values."""
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(
            plugin,
            {
                rf"{_TS_INSTALL}\{key_name}": make_node(
                    values={"Updater": r"C:\evil\rdp.exe"}
                )
            },
        )

        assert _reported(plugin.run()) == [
            (rf"HKLM\SOFTWARE\{_TS_INSTALL}\{key_name}\Updater", r"C:\evil\rdp.exe")
        ]

    def test_runonceex_section_command_is_reported(self, tmp_path: Path) -> None:
        """RunOnceEx keeps its commands one level down, in ordered section subkeys."""
        section = make_node(name="0001", values={"1": _SECTION_COMMAND})
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(plugin, {_TS_RUNONCEEX_KEY: make_node(children={"0001": section})})

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"{_TS_RUNONCEEX_PATH}\0001\1", _SECTION_COMMAND)
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_runonceex_depend_subkey_command_is_reported(self, tmp_path: Path) -> None:
        """A section's Depend subkey names DLLs loaded before the command runs."""
        depend = make_node(name="Depend", values={"1": r"C:\ProgramData\evil.dll"})
        section = make_node(name="0001", children={"Depend": depend})
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(plugin, {_TS_RUNONCEEX_KEY: make_node(children={"0001": section})})

        assert _reported(plugin.run()) == [
            (rf"{_TS_RUNONCEEX_PATH}\0001\Depend\1", r"C:\ProgramData\evil.dll")
        ]

    def test_runonceex_title_and_flags_are_not_reported(self, tmp_path: Path) -> None:
        """The values of the RunOnceEx key itself configure a dialog and run nothing."""
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(
            plugin,
            {
                _TS_RUNONCEEX_KEY: make_node(
                    values={"Title": "Installing", "Flags": 128}
                )
            },
        )

        assert plugin.run() == []

    def test_runonceex_section_caption_stays_quiet(self, tmp_path: Path) -> None:
        """A section's unnamed default holds the progress caption and runs nothing."""
        section = make_node(name="0001", values={"(Default)": "Installing updates"})
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(plugin, {_TS_RUNONCEEX_KEY: make_node(children={"0001": section})})

        assert plugin.run() == []

    def test_machine_runonceex_key_is_not_the_one_read(self, tmp_path: Path) -> None:
        """The machine-wide RunOnceEx belongs to run_keys and is left unread here."""
        section = make_node(name="0001", values={"1": _SECTION_COMMAND})
        plugin = make_plugin(TsInitialProgram, tmp_path)
        setup_keys(
            plugin,
            {
                r"Microsoft\Windows\CurrentVersion\RunOnceEx": make_node(
                    children={"0001": section}
                )
            },
        )

        assert plugin.run() == []
