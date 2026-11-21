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
    """ErrorHandler.cmd in the Setup scripts folder produces a SYSTEM finding."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)
    setup_filesystem(plugin, {_SETUP_SCRIPT: "evil-code"})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == _SETUP_SCRIPT
    assert findings[0].value == _SETUP_SCRIPT
    assert findings[0].resolve_target == _SETUP_SCRIPT
    assert findings[0].check_id == "error_handler_cmd"
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_script_in_system32_is_not_the_one_setup_runs(tmp_path: Path) -> None:
    """Windows Setup never looks in System32, so a file there is not this finding."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)
    setup_filesystem(plugin, {r"Windows\System32\ErrorHandler.cmd": "evil-code"})

    assert plugin.run() == []


def test_absent_script_reports_nothing(tmp_path: Path) -> None:
    """No ErrorHandler.cmd on disk produces no findings."""
    plugin = make_plugin(ErrorHandlerCmd, tmp_path)

    assert plugin.run() == []
