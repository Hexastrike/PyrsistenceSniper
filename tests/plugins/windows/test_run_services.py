"""Tests for the RunServices and RunServicesOnce checks (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.run_services import (
    RunServices,
    RunServicesOnce,
)

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("plugin_cls", "key_name"),
    [(RunServices, "RunServices"), (RunServicesOnce, "RunServicesOnce")],
    ids=["run_services", "run_services_once"],
)
def test_every_value_of_the_legacy_key_is_reported(
    tmp_path: Path, plugin_cls: type, key_name: str
) -> None:
    """Each legacy key is empty on a clean system, so every value is reported."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Microsoft\Windows\CurrentVersion\{key_name}": make_node(
                values={"EvilSvc": r"C:\evil_svc.exe"}
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\{key_name}\EvilSvc",
            r"C:\evil_svc.exe",
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    ("plugin_cls", "other_key"),
    [(RunServices, "RunServicesOnce"), (RunServicesOnce, "RunServices")],
    ids=["run_services", "run_services_once"],
)
def test_a_value_of_the_other_key_yields_no_row(
    tmp_path: Path, plugin_cls: type, other_key: str
) -> None:
    """Each key has a check of its own, so the other key's value yields no row here."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Microsoft\Windows\CurrentVersion\{other_key}": make_node(
                values={"EvilSvc": r"C:\evil_svc.exe"}
            )
        },
    )

    assert plugin.run() == []
