"""Tests for the ErrorHandlerCmd check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.error_handler_cmd import ErrorHandlerCmd

from .conftest import make_plugin, setup_filesystem

if TYPE_CHECKING:
    from pathlib import Path

_SETUP_SCRIPT = r"Windows\Setup\Scripts\ErrorHandler.cmd"


def test_setup_error_script_is_reported(tmp_path: Path) -> None:
    """ErrorHandler.cmd in the Setup scripts folder is one SYSTEM row."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)
    setup_filesystem(plugin, {_SETUP_SCRIPT: "evil-code"})

    findings = plugin.run()

    assert [
        (
            finding.path,
            finding.value,
            finding.resolve_target,
            finding.check_id,
            finding.access_gained,
        )
        for finding in findings
    ] == [
        (
            _SETUP_SCRIPT,
            _SETUP_SCRIPT,
            _SETUP_SCRIPT,
            "error_handler_cmd",
            AccessLevel.SYSTEM,
        )
    ]


def test_script_in_system32_yields_no_row(tmp_path: Path) -> None:
    """Windows Setup runs the copy in Setup\\Scripts alone, so System32 is skipped."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)
    setup_filesystem(plugin, {r"Windows\System32\ErrorHandler.cmd": "evil-code"})

    assert plugin.run() == []


def test_image_without_the_script_yields_no_row(tmp_path: Path) -> None:
    """An image without ErrorHandler.cmd yields no row."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)

    assert plugin.run() == []
