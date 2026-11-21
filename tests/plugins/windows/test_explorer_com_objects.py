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

_EXPLORER_KEY = r"Microsoft\Windows\CurrentVersion\Explorer"
_CLSID = "{AEB6717E-7E19-11D0-97EE-00C04FD91972}"

_CASES: list[tuple[type, str]] = [
    (ShellExecuteHooks, "ShellExecuteHooks"),
    (SharedTaskScheduler, "SharedTaskScheduler"),
]
_IDS = [case[0].__name__ for case in _CASES]


@pytest.mark.parametrize(("plugin_cls", "list_key"), _CASES, ids=_IDS)
def test_listed_class_is_reported_by_its_clsid(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """The value name is the CLSID Explorer loads, so it is the value reported."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: "A caption"})},
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == rf"HKLM\SOFTWARE\{_EXPLORER_KEY}\{list_key}\{_CLSID}"
    assert findings[0].value == _CLSID
    assert findings[0].access_gained is AccessLevel.SYSTEM


@pytest.mark.parametrize(("plugin_cls", "list_key"), _CASES, ids=_IDS)
def test_class_registered_with_empty_data_is_reported(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """A registration needs no data at all, so an empty value is still a finding."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""})})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"HKLM\SOFTWARE\{_EXPLORER_KEY}\{list_key}\{_CLSID}", _CLSID)
    ]


@pytest.mark.parametrize(("plugin_cls", "list_key"), _CASES, ids=_IDS)
def test_file_to_inspect_is_the_dll_the_class_loads(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """The file columns describe the COM server, which the CLSID alone cannot name."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""}),
            rf"Classes\CLSID\{_CLSID}\InprocServer32": make_node(
                values={"(Default)": r"%SystemRoot%\system32\evil.dll"}
            ),
        },
    )

    (finding,) = plugin.run()

    assert finding.value == _CLSID
    assert finding.resolve_target == r"Windows\system32\evil.dll"


@pytest.mark.parametrize(("plugin_cls", "list_key"), _CASES, ids=_IDS)
def test_class_without_a_com_server_names_no_file(
    tmp_path: Path, plugin_cls: type, list_key: str
) -> None:
    """A listed CLSID that resolves nowhere is reported with no file to inspect."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"{_EXPLORER_KEY}\{list_key}": make_node(values={_CLSID: ""})})

    (finding,) = plugin.run()

    assert finding.value == _CLSID
    assert finding.resolve_target == ""
