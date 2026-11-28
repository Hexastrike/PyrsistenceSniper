"""Tests for the DiskCleanupHandler check."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.disk_cleanup import DiskCleanupHandler

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_VOLUME_CACHES_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
_CLSID = "{C0E13E61-0CC6-11D1-BBB6-0060978B2AE6}"
_NATIVE_DLL = r"C:\evil.dll"
_HANDLER_NAME = "OldFiles"
_HANDLER_PATH = rf"HKLM\SOFTWARE\{_VOLUME_CACHES_KEY}\{_HANDLER_NAME}"


def _volume_caches(handler_default: object) -> RegistryNode:
    """Build a VolumeCaches key holding one handler with this default value."""
    handler = make_node(values={"(Default)": handler_default})
    return make_node(children={_HANDLER_NAME: handler})


def _inproc_server(dll_path: str) -> RegistryNode:
    """Build an InprocServer32 key naming one DLL."""
    return make_node(values={"(Default)": dll_path})


def test_handler_is_reported_by_the_dll_it_loads(tmp_path: Path) -> None:
    """A handler CLSID resolving to a DLL names the code cleanmgr.exe loads."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(
        plugin,
        {
            _VOLUME_CACHES_KEY: _volume_caches(_CLSID),
            rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_NATIVE_DLL),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(_HANDLER_PATH, _NATIVE_DLL, AccessLevel.SYSTEM)]
    assert findings[0].description == DiskCleanupHandler.definition.description


def test_32_bit_handler_is_resolved_in_the_32_bit_classes(tmp_path: Path) -> None:
    """The 32-bit cleanmgr.exe reads its own handler list and loads 32-bit classes."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Wow6432Node\{_VOLUME_CACHES_KEY}": _volume_caches(_CLSID),
            rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32": _inproc_server(
                r"C:\wow.dll"
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_VOLUME_CACHES_KEY}\{_HANDLER_NAME}",
            r"C:\wow.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_native_handler_with_a_32_bit_class_alone_is_unresolved(
    tmp_path: Path,
) -> None:
    """A 64-bit cleanmgr.exe loads native classes alone, so the CLSID is the value."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(
        plugin,
        {
            _VOLUME_CACHES_KEY: _volume_caches(_CLSID),
            rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32": _inproc_server(
                r"C:\wow.dll"
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (_HANDLER_PATH, _CLSID)
    ]
    assert findings[0].description.startswith(
        "This Disk Cleanup handler's CLSID has no InprocServer32 DLL"
    )


def test_handler_without_com_server_is_reported_by_its_clsid(tmp_path: Path) -> None:
    """A handler whose CLSID resolves nowhere is reported by its CLSID and says so."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(plugin, {_VOLUME_CACHES_KEY: _volume_caches(_CLSID)})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (_HANDLER_PATH, _CLSID)
    ]
    assert findings[0].description.startswith(
        "This Disk Cleanup handler's CLSID has no InprocServer32 DLL"
    )


def test_default_value_other_than_a_clsid_yields_no_row(tmp_path: Path) -> None:
    """A (Default) without a CLSID registers no COM server, so it yields no row."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(plugin, {_VOLUME_CACHES_KEY: _volume_caches("cleanup-handler")})

    assert plugin.run() == []


def test_hive_without_a_volume_caches_key_yields_no_row(tmp_path: Path) -> None:
    """A SOFTWARE hive that lacks both VolumeCaches keys yields no row."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    setup_keys(plugin, {})

    assert plugin.run() == []


def test_image_without_a_software_hive_yields_no_row(tmp_path: Path) -> None:
    """An image that lacks the SOFTWARE hive yields no row."""
    plugin = make_plugin(DiskCleanupHandler, tmp_path)
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (r"C:\Windows\System32\D3DSCache.dll", "Microsoft Windows", Severity.INFO),
        (r"C:\Windows\SysWOW64\D3DSCache.dll", "Microsoft Windows", Severity.INFO),
        (r"C:\Windows\SysWOW64\occache.dll", "Microsoft Windows", Severity.INFO),
        (r"C:\Windows\SysWOW64\thumbcache.dll", "Microsoft Windows", Severity.INFO),
        (r"C:\Windows\SysWOW64\thumbcache.dll", "", Severity.LOW),
        (_NATIVE_DLL, "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "signed-system32-handler",
        "signed-syswow64-d3dscache",
        "signed-syswow64-occache",
        "signed-syswow64-thumbcache",
        "unsigned-syswow64-handler",
        "handler-outside-the-system-folders",
    ],
)
def test_shipped_profile_allows_signed_handlers_of_both_system_folders(
    value: str, signer: str, expected: Severity
) -> None:
    """A signed handler DLL in System32 or SysWOW64 rates INFO under the profile."""
    finding = Finding(value=value, signer=signer, check_id="disk_cleanup_handler")

    assert (
        shipped_profile().policy_for("disk_cleanup_handler").classify(finding)
        is expected
    )
