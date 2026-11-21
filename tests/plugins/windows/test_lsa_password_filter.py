"""Tests for the lsa_password_filter check (T1556.002)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1556.lsa_password_filter import (
    LsaPasswordFilter,
)
from pyrsistencesniper.windows.context import WINDOWS
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import make_node, make_plugin, setup_filesystem, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "lsa_password_filter"
)
_LSA_KEY = r"ControlSet001\Control\Lsa"
_LSA_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Lsa\Notification Packages"


def _lsa_plugin(tmp_path: Path, packages: object) -> LsaPasswordFilter:
    """Build the check with the Lsa key holding the given Notification Packages."""
    plugin = make_plugin(LsaPasswordFilter, tmp_path)
    setup_keys(
        plugin,
        {
            _LSA_KEY: make_node(
                values={
                    "Notification Packages": packages,
                    "Security Packages": ["evilssp"],
                }
            )
        },
    )
    return plugin


def test_every_notification_package_is_reported(tmp_path: Path) -> None:
    """Each package is a row of its own, the default included, at the Lsa value."""
    plugin = _lsa_plugin(tmp_path, ["scecli", "evilfltr"])

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (_LSA_PATH, "scecli", AccessLevel.SYSTEM),
        (_LSA_PATH, "evilfltr", AccessLevel.SYSTEM),
    ]


def test_bare_package_name_resolves_to_its_system32_dll(tmp_path: Path) -> None:
    """The DLL behind a suffix-less package name is existence- and hash-checked."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")
    setup_filesystem(plugin, {r"Windows\System32\evilfltr.dll": b"MZ payload"})

    finding = plugin.run()[0]
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert finding.resolve_target == r"Windows\System32\evilfltr.dll"
    assert resolved.exists is True, "The password filter DLL must be looked for on disk"
    assert resolved.sha256, "A password filter DLL that exists must be hashed"


def test_missing_package_dll_is_reported_as_absent(tmp_path: Path) -> None:
    """A package naming no DLL on disk resolves with exists set to False."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")

    resolved = WindowsResolver(plugin.filesystem).resolve(plugin.run()[0])

    assert resolved.exists is False, "An absent filter DLL must report absence"


def test_default_package_stays_below_the_default_severity(tmp_path: Path) -> None:
    """Resolving scecli leaves the shipped allow rule matching its bare name."""
    plugin = _lsa_plugin(tmp_path, "scecli")
    setup_filesystem(plugin, {r"Windows\System32\scecli.dll": b"MZ default"})

    resolved = WindowsResolver(plugin.filesystem).resolve(plugin.run()[0])

    assert resolved.value == "scecli", "Resolution must not rewrite the reported value"
    assert _POLICY.classify(resolved) is Severity.INFO


def test_unknown_package_keeps_the_default_severity(tmp_path: Path) -> None:
    """A package other than the Windows default keeps the default severity."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")

    assert _POLICY.classify(plugin.run()[0]) is Severity.MEDIUM


def test_package_carrying_a_path_keeps_the_default_resolution(tmp_path: Path) -> None:
    """A value that already looks like a path is left for the resolver to handle."""
    plugin = _lsa_plugin(tmp_path, r"C:\ProgramData\evilfltr.dll")

    assert plugin.run()[0].resolve_target == ""
