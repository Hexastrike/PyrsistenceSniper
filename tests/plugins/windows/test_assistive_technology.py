"""Tests for AssistiveTechnology registrations and Configuration auto-start lists."""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.assistive_technology import (
    AssistiveTechnology,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

_ATS_KEY = r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs"
_ACCESSIBILITY_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Accessibility"
_ATS_PATH = rf"HKLM\SOFTWARE\{_ATS_KEY}"
_SIGN_IN_PATH = rf"HKU\.DEFAULT\{_ACCESSIBILITY_KEY}\Configuration"
_USER_PATH = rf"HKU\alice\{_ACCESSIBILITY_KEY}\Configuration"

_PYREGF_DWORD_ALL_BITS_SET = -1
_LATIN1_MAX_CHARACTER = 0xFF
_NUL_TERMINATOR_BYTES = 1
_NEW_STRING = ctypes.PYFUNCTYPE(ctypes.py_object, ctypes.c_ssize_t, ctypes.c_uint32)(
    ("PyUnicode_New", ctypes.pythonapi)
)


def _pyregf_string(text: str) -> str:
    """Copy ASCII text into the one-byte string pyregf returns, its ASCII flag off."""
    copy: str = _NEW_STRING(len(text), _LATIN1_MAX_CHARACTER)
    data_address = id(copy) + sys.getsizeof(copy) - len(text) - _NUL_TERMINATOR_BYTES
    ctypes.memmove(data_address, text.encode("ascii"), len(text))
    return copy


def _hives_present(*hive_names: str) -> Callable[..., Path | None]:
    """Return a hive_path side effect resolving only the machine hives named."""
    available = {hive_name.casefold() for hive_name in hive_names}

    def _hive_path(hive_name: str) -> Path | None:
        """Resolve a collected hive name to a fake path, and any other name to None."""
        if hive_name.casefold() not in available:
            return None
        return Path(f"/fake/{hive_name}")

    return _hive_path


def test_registered_at_is_reported(tmp_path: Path) -> None:
    """An AT whose StartExe names a binary produces a SYSTEM finding."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": r"C:\evil\at.exe"})
    setup_keys(plugin, {_ATS_KEY: make_node(children={"EvilAT": at_node})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"{_ATS_PATH}\EvilAT\StartExe", r"C:\evil\at.exe", AccessLevel.SYSTEM)]


def test_start_params_are_appended(tmp_path: Path) -> None:
    """StartParams are reported alongside the binary they are passed to."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": r"C:\tool.exe", "StartParams": "--evil"})
    setup_keys(plugin, {_ATS_KEY: make_node(children={"ParamAT": at_node})})

    findings = plugin.run()

    assert [finding.value for finding in findings] == [r"C:\tool.exe --evil"]


def test_wow6432node_registrations_are_reported(tmp_path: Path) -> None:
    """The 32-bit view of the ATs key is scanned as well as the native one."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": r"C:\evil\wow.exe"})
    setup_keys(
        plugin, {rf"Wow6432Node\{_ATS_KEY}": make_node(children={"WowAT": at_node})}
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_ATS_KEY}\WowAT\StartExe",
            r"C:\evil\wow.exe",
        )
    ]


def test_start_exe_without_a_program_is_skipped(tmp_path: Path) -> None:
    """A StartExe holding a setting number, an integer or nothing yields no row."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    children = {
        "stickykeys": make_node(values={"StartExe": 4}),
        "filterkeys": make_node(values={"StartExe": _PYREGF_DWORD_ALL_BITS_SET}),
        "highcontrast": make_node(values={"StartExe": "1"}),
        "colorfiltering": make_node(values={"StartExe": "22"}),
        "cursorscheme": make_node(values={"StartExe": ""}),
    }
    setup_keys(plugin, {_ATS_KEY: make_node(children=children)})

    assert plugin.run() == []


def test_setting_number_in_the_string_form_pyregf_returns_is_skipped(
    tmp_path: Path,
) -> None:
    """A number read by pyregf, whose strings fail str.isascii(), yields no row."""
    number = _pyregf_string("13")
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": number})
    setup_keys(plugin, {_ATS_KEY: make_node(children={"animations": at_node})})

    assert not number.isascii()
    assert plugin.run() == []


def test_start_exe_of_non_ascii_digits_is_reported(tmp_path: Path) -> None:
    """A StartExe of non-ASCII digits, such as a superscript two, is reported."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": "\N{SUPERSCRIPT TWO}"})
    setup_keys(plugin, {_ATS_KEY: make_node(children={"EvilAT": at_node})})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_ATS_PATH}\EvilAT\StartExe", "\N{SUPERSCRIPT TWO}")
    ]


def test_binary_start_exe_is_reported_as_hex(tmp_path: Path) -> None:
    """A StartExe stored as binary data is rendered as hex bytes."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("SOFTWARE")
    at_node = make_node(values={"StartExe": b"\x01\x02ab"})
    setup_keys(plugin, {_ATS_KEY: make_node(children={"BinaryAT": at_node})})

    assert [finding.value for finding in plugin.run()] == ["01 02 61 62"]


def test_user_configuration_list_is_reported(tmp_path: Path) -> None:
    """Each AT named in a user's Configuration list becomes its own finding."""
    plugin = make_plugin(
        AssistiveTechnology, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.side_effect = _hives_present()
    config = make_node(values={"Configuration": "EvilAT, CustomHelper"})
    setup_keys(plugin, {_ACCESSIBILITY_KEY: config})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (_USER_PATH, "EvilAT", AccessLevel.USER),
        (_USER_PATH, "CustomHelper", AccessLevel.USER),
    ]


def test_empty_configuration_yields_no_row(tmp_path: Path) -> None:
    """A user who auto-starts no AT leaves an empty list, which yields no row."""
    plugin = make_plugin(
        AssistiveTechnology, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.side_effect = _hives_present()
    setup_keys(plugin, {_ACCESSIBILITY_KEY: make_node(values={"Configuration": ""})})

    assert plugin.run() == []


def test_subkey_named_configuration_yields_no_row(tmp_path: Path) -> None:
    """The list is a value, so a subkey named Configuration is skipped."""
    plugin = make_plugin(
        AssistiveTechnology, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.side_effect = _hives_present()
    config = make_node(values={"Configuration": "EvilAT"})
    setup_keys(plugin, {rf"{_ACCESSIBILITY_KEY}\Configuration": config})

    assert plugin.run() == []


def test_default_hive_configuration_is_reported(tmp_path: Path) -> None:
    """An AT wired into the DEFAULT hive list runs before logon, so as SYSTEM."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present("DEFAULT")
    config = make_node(values={"Configuration": "evilat"})
    setup_keys(plugin, {_ACCESSIBILITY_KEY: config})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(_SIGN_IN_PATH, "evilat", AccessLevel.SYSTEM)]


def test_default_hive_is_read_beside_the_user_hives(tmp_path: Path) -> None:
    """The sign-in list is reported in addition to every per-user list."""
    plugin = make_plugin(
        AssistiveTechnology, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.side_effect = _hives_present("DEFAULT")
    config = make_node(values={"Configuration": "evilat"})
    setup_keys(plugin, {_ACCESSIBILITY_KEY: config})

    findings = plugin.run()

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (_USER_PATH, AccessLevel.USER),
        (_SIGN_IN_PATH, AccessLevel.SYSTEM),
    ]


def test_collection_without_the_default_hive_yields_no_sign_in_row(
    tmp_path: Path,
) -> None:
    """A collection without the DEFAULT hive reports no sign-in desktop entry."""
    plugin = make_plugin(AssistiveTechnology, tmp_path)
    plugin.context.hive_path.side_effect = _hives_present()
    config = make_node(values={"Configuration": "evilat"})
    setup_keys(plugin, {_ACCESSIBILITY_KEY: config})

    assert plugin.run() == []


@pytest.mark.parametrize("tool_name", ["narrator", "screentint"])
def test_stock_tool_named_in_a_configuration_list_is_info(tool_name: str) -> None:
    """A stock tool named in a Configuration list rates INFO with no file to sign."""
    finding = Finding(value=tool_name, check_id="assistive_technology")

    assert (
        shipped_profile().policy_for("assistive_technology").classify(finding)
        is Severity.INFO
    )
