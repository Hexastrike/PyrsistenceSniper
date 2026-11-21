"""Tests for the AppCertDlls check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.appcert_dlls import AppCertDlls

from .conftest import make_node, make_plugin, setup_hklm

if TYPE_CHECKING:
    from pathlib import Path


def test_registered_dll_is_reported_under_the_active_control_set(
    tmp_path: Path,
) -> None:
    """Any AppCertDlls value names a DLL loaded into every CreateProcess call."""
    plugin = make_plugin(AppCertDlls, tmp_path)
    setup_hklm(
        plugin,
        make_node(values={"evil.dll": r"C:\evil.dll"}),
        hive_path="/fake/SYSTEM",
        key_path=r"ControlSet001\Control\Session Manager\AppCertDlls",
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == (
        r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCertDlls\evil.dll"
    )
    assert findings[0].value == r"C:\evil.dll"
    assert findings[0].access_gained is AccessLevel.SYSTEM
