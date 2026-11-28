"""Tests for the AppCert DLLs check (T1546.009)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.appcert_dlls import AppCertDlls

from .conftest import make_node, make_plugin, setup_hklm

if TYPE_CHECKING:
    from pathlib import Path

_APPCERT_DLLS_KEY = r"Control\Session Manager\AppCertDlls"


def test_registered_dll_is_reported_under_the_active_control_set(
    tmp_path: Path,
) -> None:
    """Any AppCertDlls value names a DLL loaded into every CreateProcess call."""
    plugin = make_plugin(AppCertDlls, tmp_path)
    setup_hklm(
        plugin,
        make_node(values={"evil.dll": r"C:\evil.dll"}),
        hive_path="/fake/SYSTEM",
        key_path=rf"ControlSet001\{_APPCERT_DLLS_KEY}",
    )

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            rf"HKLM\SYSTEM\ControlSet001\{_APPCERT_DLLS_KEY}\evil.dll",
            r"C:\evil.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_dll_of_an_inactive_control_set_yields_no_row(tmp_path: Path) -> None:
    """kernel32 reads the current control set, so another set's DLLs stay unloaded."""
    plugin = make_plugin(AppCertDlls, tmp_path)
    plugin.context.active_controlset = "ControlSet002"
    setup_hklm(
        plugin,
        make_node(values={"evil.dll": r"C:\evil.dll"}),
        hive_path="/fake/SYSTEM",
        key_path=rf"ControlSet001\{_APPCERT_DLLS_KEY}",
    )

    assert plugin.run() == []
