"""Tests for the ShellExecuteHooks and SharedTaskScheduler checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.explorer_com_objects import (
    SharedTaskScheduler,
    ShellExecuteHooks,
)

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_EXPLORER_KEY = r"Microsoft\Windows\CurrentVersion\Explorer"
_WOW64_HOOKS_KEY = rf"Wow6432Node\{_EXPLORER_KEY}\ShellExecuteHooks"
_CLSID = "{AEB6717E-7E19-11D0-97EE-00C04FD91972}"
_WOW64_HOOK_PATH = rf"HKLM\SOFTWARE\{_WOW64_HOOKS_KEY}\{_CLSID}"
_NATIVE_SERVER_KEY = rf"Classes\CLSID\{_CLSID}\InprocServer32"
_WOW64_SERVER_KEY = rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32"
_WOW64_DLL = r"C:\Program Files (x86)\Hook\hook32.dll"

_LIST_CASES = [
    pytest.param(ShellExecuteHooks, "ShellExecuteHooks", id="ShellExecuteHooks"),
    pytest.param(SharedTaskScheduler, "SharedTaskScheduler", id="SharedTaskScheduler"),
]


def _inproc_server(dll_path: str) -> RegistryNode:
    """Build an InprocServer32 key naming one DLL."""
    return make_node(values={"(Default)": dll_path})


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_listed_class_is_reported_by_its_clsid(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """The value name is the CLSID the shell loads, so it is the value reported."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: "A caption"})},
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{_EXPLORER_KEY}\{list_key}\{_CLSID}",
            _CLSID,
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_class_registered_with_empty_data_is_reported(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """A registration needs no data at all, so an empty value is a row as well."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""})})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"HKLM\SOFTWARE\{_EXPLORER_KEY}\{list_key}\{_CLSID}", _CLSID)
    ]


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_file_to_inspect_is_the_dll_the_class_loads(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """The file columns describe the DLL the class's InprocServer32 names."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""}),
            _NATIVE_SERVER_KEY: _inproc_server(r"%SystemRoot%\system32\evil.dll"),
        },
    )

    (finding,) = plugin.run()

    assert finding.value == _CLSID
    assert finding.resolve_target == r"Windows\system32\evil.dll"


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_native_list_with_a_32_bit_class_alone_names_no_file(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """A 64-bit process loads native classes alone, so a 32-bit class names no file."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""}),
            _WOW64_SERVER_KEY: _inproc_server(_WOW64_DLL),
        },
    )

    (finding,) = plugin.run()

    assert finding.value == _CLSID
    assert finding.resolve_target == ""


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_class_without_a_com_server_names_no_file(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """A listed CLSID that resolves nowhere is reported with no file to inspect."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""})})

    (finding,) = plugin.run()

    assert finding.value == _CLSID
    assert finding.resolve_target == ""


def test_32_bit_shell_execute_hook_is_reported(tmp_path: Path) -> None:
    """A 32-bit process reads the Wow6432Node hook list, so its CLSIDs are rows."""
    plugin = make_plugin(ShellExecuteHooks, tmp_path)
    setup_keys(plugin, {_WOW64_HOOKS_KEY: make_node(values={_CLSID: ""})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(_WOW64_HOOK_PATH, _CLSID, AccessLevel.SYSTEM)]


def test_32_bit_hook_is_resolved_in_the_32_bit_classes(tmp_path: Path) -> None:
    """A 32-bit process loads the Wow6432Node registration of a class in both views."""
    plugin = make_plugin(ShellExecuteHooks, tmp_path)
    setup_keys(
        plugin,
        {
            _WOW64_HOOKS_KEY: make_node(values={_CLSID: ""}),
            _NATIVE_SERVER_KEY: _inproc_server(r"C:\Program Files\Hook\hook64.dll"),
            _WOW64_SERVER_KEY: _inproc_server(_WOW64_DLL),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.resolve_target) for finding in findings] == [
        (_WOW64_HOOK_PATH, _WOW64_DLL)
    ]


def test_32_bit_hook_with_a_native_class_alone_names_no_file(tmp_path: Path) -> None:
    """A 32-bit process finds no class in the Wow6432Node view, so no file is named."""
    plugin = make_plugin(ShellExecuteHooks, tmp_path)
    setup_keys(
        plugin,
        {
            _WOW64_HOOKS_KEY: make_node(values={_CLSID: ""}),
            _NATIVE_SERVER_KEY: _inproc_server(r"C:\Program Files\Hook\hook64.dll"),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.resolve_target) for finding in findings] == [
        (_WOW64_HOOK_PATH, "")
    ]


def test_32_bit_shared_task_scheduler_yields_no_row(tmp_path: Path) -> None:
    """A SharedTaskScheduler key in the Wow6432Node view yields no row."""
    plugin = make_plugin(SharedTaskScheduler, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Wow6432Node\{_EXPLORER_KEY}\SharedTaskScheduler": make_node(
                values={_CLSID: ""}
            )
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "list_key"), _LIST_CASES)
def test_image_without_a_software_hive_yields_no_row(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """An image that lacks the SOFTWARE hive yields no row."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""})})
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []
