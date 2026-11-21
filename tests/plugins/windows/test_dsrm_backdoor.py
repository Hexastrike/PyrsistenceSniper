"""Tests for the DsrmAdminLogonBehavior check (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.dsrm_backdoor import DsrmBackdoor

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_LSA_KEY = r"ControlSet001\Control\Lsa"
_FLAG_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Lsa\DsrmAdminLogonBehavior"


def _lsa_key(logon_behavior: object) -> object:
    """Build an Lsa key holding the given DsrmAdminLogonBehavior data."""
    return make_node(values={"DsrmAdminLogonBehavior": logon_behavior})


@pytest.mark.parametrize("stored", [1, 2])
def test_logon_outside_restore_mode_is_reported(tmp_path: Path, stored: int) -> None:
    """Values 1 and 2 let the DSRM administrator log on to a running controller."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    setup_keys(plugin, {_LSA_KEY: _lsa_key(stored)})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (_FLAG_PATH, str(stored))
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.001"


@pytest.mark.parametrize("stored", [0, 3])
def test_number_that_grants_no_extra_logon_is_not_reported(
    tmp_path: Path, stored: int
) -> None:
    """Zero is the default behaviour and no other number is a defined setting."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    setup_keys(plugin, {_LSA_KEY: _lsa_key(stored)})

    assert plugin.run() == []


@pytest.mark.parametrize(
    "stored", ["2", b"\x02\x00\x00\x00", ["2"]], ids=["string", "binary", "multi"]
)
def test_value_of_another_registry_type_is_not_reported(
    tmp_path: Path, stored: object
) -> None:
    """The flag is a DWORD, so data of another type yields no finding."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    setup_keys(plugin, {_LSA_KEY: _lsa_key(stored)})

    assert plugin.run() == []


def test_missing_value_is_not_reported(tmp_path: Path) -> None:
    """An absent value is the default, which keeps the account to restore mode."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={"LimitBlankPasswordUse": 1})})

    assert plugin.run() == []


def test_setting_is_reported_once_from_the_active_control_set(tmp_path: Path) -> None:
    """A backup control set repeats the setting; only the active one is in force."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    plugin.context.active_controlset = "ControlSet002"
    setup_keys(
        plugin,
        {
            r"ControlSet001\Control\Lsa": _lsa_key(2),
            r"ControlSet002\Control\Lsa": _lsa_key(2),
        },
    )

    assert [finding.path for finding in plugin.run()] == [
        r"HKLM\SYSTEM\ControlSet002\Control\Lsa\DsrmAdminLogonBehavior"
    ]


def test_current_control_set_is_not_a_key_of_an_offline_hive(tmp_path: Path) -> None:
    """CurrentControlSet is a link made at boot, so a key of that name is ignored."""
    plugin = make_plugin(DsrmBackdoor, tmp_path)
    setup_keys(plugin, {r"CurrentControlSet\Control\Lsa": _lsa_key(2)})

    assert plugin.run() == []
