"""Tests for the LSA package and LSA protection flag checks (T1547)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.lsa_packages import (
    AuthenticationPackages,
    LsaCfgFlags,
    LsaRunAsPPL,
    SecurityPackages,
)

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_LSA_KEY = r"ControlSet001\Control\Lsa"
_LSA_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Lsa"

_PACKAGE_CHECKS: list[tuple[type, str, str]] = [
    (AuthenticationPackages, "Authentication Packages", "evil_pkg"),
    (SecurityPackages, "Security Packages", "evil_ssp"),
]
_FLAG_CHECKS: list[tuple[type, str]] = [
    (LsaRunAsPPL, "RunAsPPL"),
    (LsaCfgFlags, "LsaCfgFlags"),
]
_FLAG_IDS = [flag_name for _cls, flag_name in _FLAG_CHECKS]


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "package"),
    _PACKAGE_CHECKS,
    ids=[case[0].__name__ for case in _PACKAGE_CHECKS],
)
def test_package_is_read_from_the_lsa_key(
    tmp_path: Path, plugin_cls: type, value_name: str, package: str
) -> None:
    """Each package check reports its own value of the active control set's Lsa key."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={value_name: package})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_LSA_PATH}\{value_name}", package)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_each_package_of_the_list_is_its_own_finding(tmp_path: Path) -> None:
    """A package appended to the multi-string is reported beside the default."""
    plugin = make_plugin(AuthenticationPackages, tmp_path)
    setup_keys(
        plugin,
        {
            _LSA_KEY: make_node(
                values={"Authentication Packages": ["msv1_0", "evil_pkg"]}
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_LSA_PATH}\Authentication Packages", "msv1_0"),
        (rf"{_LSA_PATH}\Authentication Packages", "evil_pkg"),
    ]


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize("stored", [0, 3])
def test_flag_that_leaves_the_protection_off_is_reported(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: int
) -> None:
    """A number other than 1 or 2 does not enable the protection, so it is reported."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_LSA_PATH}\{flag_name}", str(stored))
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.008"


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize("stored", [1, 2])
def test_flag_that_enables_the_protection_is_not_reported(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: int
) -> None:
    """An enabled protection weakens nothing, so run() itself drops the value."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize(
    "stored", ["0", b"\x00\x00\x00\x00", ["0"]], ids=["string", "binary", "multi"]
)
def test_flag_of_another_registry_type_is_not_reported(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: object
) -> None:
    """The flag is a DWORD, so data of another type yields no finding."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
def test_missing_flag_is_not_reported(
    tmp_path: Path, plugin_cls: type, flag_name: str
) -> None:
    """An Lsa key without the flag gives the check no value to report."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={"LimitBlankPasswordUse": 1})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
def test_flag_is_read_from_the_active_control_set_only(
    tmp_path: Path, plugin_cls: type, flag_name: str
) -> None:
    """A backup control set holds a stale copy of the flag, which is ignored."""
    plugin = make_plugin(plugin_cls, tmp_path)
    plugin.context.active_controlset = "ControlSet002"
    setup_keys(
        plugin,
        {
            r"ControlSet001\Control\Lsa": make_node(values={flag_name: 0}),
            r"ControlSet002\Control\Lsa": make_node(values={flag_name: 1}),
        },
    )

    assert plugin.run() == []
