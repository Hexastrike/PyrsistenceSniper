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

_KEY_CASES: list[tuple[type, str]] = [
    (RunServices, "RunServices"),
    (RunServicesOnce, "RunServicesOnce"),
]


@pytest.mark.parametrize(
    ("plugin_cls", "key_name"), _KEY_CASES, ids=[case[1] for case in _KEY_CASES]
)
def test_every_value_of_the_legacy_key_is_reported(
    tmp_path: Path, plugin_cls: type, key_name: str
) -> None:
    """The legacy keys are empty on a clean system, so any value is a finding."""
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

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            rf"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\{key_name}\EvilSvc",
            r"C:\evil_svc.exe",
        )
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_run_services_does_not_read_the_once_key(tmp_path: Path) -> None:
    """The two keys are separate checks, so one never reports the other's values."""
    plugin = make_plugin(RunServices, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\Windows\CurrentVersion\RunServicesOnce": make_node(
                values={"EvilOnce": r"C:\evil_once.exe"}
            )
        },
    )

    assert plugin.run() == []
