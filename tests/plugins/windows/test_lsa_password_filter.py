"""Tests for the lsa_password_filter check (T1556.002)."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Severity
from pyrsistencesniper.plugins.windows.T1556.lsa_password_filter import (
    LsaPasswordFilter,
)
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import (
    make_node,
    make_plugin,
    setup_filesystem,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.core.models import Finding

_POLICY = shipped_profile().policy_for(LsaPasswordFilter.definition.id)


def _lsa_plugin(tmp_path: Path, packages: object) -> LsaPasswordFilter:
    """Build the check with the Lsa key holding these Notification Packages."""
    plugin = make_plugin(LsaPasswordFilter, tmp_path)
    lsa_values = {"Notification Packages": packages, "Security Packages": ["evilssp"]}
    setup_keys(plugin, {r"ControlSet001\Control\Lsa": make_node(values=lsa_values)})
    return plugin


def _resolved(plugin: LsaPasswordFilter) -> Finding:
    """Run the check and resolve its one finding against the image."""
    (finding,) = plugin.run()
    return WindowsResolver(plugin.filesystem).resolve(finding)


def test_every_notification_package_is_reported(tmp_path: Path) -> None:
    """Each package is a row of its own, the default included, other lists left out."""
    plugin = _lsa_plugin(tmp_path, ["scecli", "evilfltr"])
    lsa_path = r"HKLM\SYSTEM\ControlSet001\Control\Lsa\Notification Packages"

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (lsa_path, "scecli", AccessLevel.SYSTEM),
        (lsa_path, "evilfltr", AccessLevel.SYSTEM),
    ]


@pytest.mark.parametrize(
    ("package", "tried_path"),
    [
        ("evilfltr", r"Windows\System32\evilfltr.dll"),
        ("EvilFltr.DLL", r"Windows\System32\EvilFltr.DLL"),
        ("evilfltr.flt", r"Windows\System32\evilfltr.flt"),
        ("evilfltr.", r"Windows\System32\evilfltr."),
        ("evilfltr  ", r"Windows\System32\evilfltr.dll"),
        (" evilfltr", r"Windows\System32\ evilfltr.dll"),
        ("evilfltr\t", "Windows\\System32\\evilfltr\t.dll"),
        ('"evilfltr"', r'Windows\System32\"evilfltr".dll'),
        ('""', r'Windows\System32\"".dll'),
        ("C:evilfltr", r"Windows\System32\C:evilfltr.dll"),
        ("evilfltr:stream", r"Windows\System32\evilfltr:stream.dll"),
        (r"%SystemRoot%\evilfltr", r"Windows\System32\%SystemRoot%\evilfltr.dll"),
        (r"filters\evilfltr", r"Windows\System32\filters\evilfltr.dll"),
        ("filters/evilfltr", r"Windows\System32\filters\evilfltr.dll"),
        (r"C:\ProgramData\evilfltr", r"C:\ProgramData\evilfltr.dll"),
        ("C:/ProgramData/evilfltr", r"C:\ProgramData\evilfltr.dll"),
        (r"\ProgramData\evilfltr", r"C:\ProgramData\evilfltr.dll"),
        (r"\??\C:\ProgramData\evilfltr", r"C:\??\C:\ProgramData\evilfltr.dll"),
        (r"\\server\share\evilfltr", r"\\server\share\evilfltr.dll"),
        (r"C:\filters.d\evilfltr", r"C:\filters.d\evilfltr.dll"),
    ],
    ids=[
        "bare-name",
        "own-dll-extension",
        "other-extension",
        "trailing-period",
        "trailing-spaces",
        "leading-space",
        "trailing-tab",
        "quoted-name",
        "quotes-only",
        "colon-after-drive-letter",
        "colon-in-name",
        "unexpanded-variable",
        "relative-folder",
        "relative-forward-slashes",
        "full-path",
        "forward-slashes",
        "rooted-path",
        "nt-namespace-path",
        "unc-path",
        "dotted-folder",
    ],
)
def test_package_maps_to_the_path_the_loader_tries(
    tmp_path: Path, package: str, tried_path: str
) -> None:
    """Each name maps to the path LoadLibraryExW tries when the image holds no file."""
    plugin = _lsa_plugin(tmp_path, package)

    (finding,) = plugin.run()

    assert finding.resolve_target == tried_path


def test_bare_package_name_resolves_to_its_system32_dll(tmp_path: Path) -> None:
    """The DLL behind a suffix-less package name is existence- and hash-checked."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")
    setup_filesystem(plugin, {r"Windows\System32\evilfltr.dll": b"MZ payload"})

    resolved = _resolved(plugin)

    assert resolved.exists is True
    assert resolved.sha256


def test_missing_package_dll_is_reported_as_absent(tmp_path: Path) -> None:
    """A package naming no DLL on disk resolves with exists set to False."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")

    assert _resolved(plugin).exists is False


@pytest.mark.parametrize(
    "package",
    [r"C:\ProgramData\evilfltr.dll", r"C:\ProgramData\evilfltr"],
    ids=["with-extension", "without-extension"],
)
def test_package_naming_a_full_path_resolves_to_that_file(
    tmp_path: Path, package: str
) -> None:
    """LSA loads a full path as given, adding .dll when its last name has no period."""
    plugin = _lsa_plugin(tmp_path, package)
    setup_filesystem(plugin, {r"ProgramData\evilfltr.dll": b"MZ payload"})

    assert _resolved(plugin).exists is True


def test_rooted_package_stays_in_the_folders_it_names(tmp_path: Path) -> None:
    r"""A \SystemRoot\ name opens that folder of the drive, outside the Windows one."""
    plugin = _lsa_plugin(tmp_path, r"\SystemRoot\System32\scecli")
    planted_dll = b"MZ planted filter"
    setup_filesystem(
        plugin,
        {
            r"Windows\System32\scecli.dll": b"MZ payload",
            r"SystemRoot\System32\scecli.dll": planted_dll,
        },
    )

    assert _resolved(plugin).sha256 == hashlib.sha256(planted_dll).hexdigest()


def test_nt_namespace_package_resolves_to_no_file(tmp_path: Path) -> None:
    r"""A \??\ prefix names a folder of the drive, so the DLL it points at is unread."""
    plugin = _lsa_plugin(tmp_path, r"\??\C:\ProgramData\evilfltr")
    setup_filesystem(plugin, {r"ProgramData\evilfltr.dll": b"MZ payload"})

    assert _resolved(plugin).exists is False


@pytest.mark.parametrize(
    ("package", "doubled_dll"),
    [
        (r"filters\evilfltr", r"Windows\System32\filters\filters\evilfltr.dll"),
        ("a/b\\evilfltr", r"Windows\System32\a\b\a\b\evilfltr.dll"),
    ],
    ids=["backslash", "mixed-slashes"],
)
def test_relative_package_resolves_at_the_doubled_folder_first(
    tmp_path: Path, package: str, doubled_dll: str
) -> None:
    """LOAD_WITH_ALTERED_SEARCH_PATH seeks the name below its own folder part first."""
    plugin = _lsa_plugin(tmp_path, package)
    setup_filesystem(plugin, {doubled_dll: b"MZ payload"})

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert (finding.resolve_target, resolved.exists) == (doubled_dll, True)


def test_forward_slash_package_skips_the_doubled_folder(tmp_path: Path) -> None:
    """A name with forward slashes only resolves below System32 as written."""
    plugin = _lsa_plugin(tmp_path, "filters/evilfltr")
    setup_filesystem(
        plugin, {r"Windows\System32\filters\filters\evilfltr.dll": b"MZ payload"}
    )

    assert _resolved(plugin).exists is False


def test_variable_in_package_name_stays_unexpanded(tmp_path: Path) -> None:
    """A REG_MULTI_SZ name keeps %SystemRoot% as written, so no DLL is hashed."""
    plugin = _lsa_plugin(tmp_path, [r"%SystemRoot%\System32\evilfltr.dll"])
    setup_filesystem(plugin, {r"Windows\System32\evilfltr.dll": b"MZ payload"})

    assert _resolved(plugin).sha256 == ""


def test_trailing_period_leaves_the_file_name_without_extension(tmp_path: Path) -> None:
    """A trailing period stops LoadLibraryExW adding .dll, so the bare file loads."""
    plugin = _lsa_plugin(tmp_path, "evilfltr.")
    setup_filesystem(plugin, {r"Windows\System32\evilfltr": b"MZ payload"})

    assert _resolved(plugin).exists is True


def test_quoted_package_name_resolves_to_no_file(tmp_path: Path) -> None:
    """LoadLibraryExW keeps quotes in a name, which then opens no file of the image."""
    plugin = _lsa_plugin(tmp_path, '"evilfltr"')
    setup_filesystem(plugin, {r"Windows\System32\evilfltr.dll": b"MZ payload"})

    assert _resolved(plugin).exists is False


def test_quote_only_package_resolves_as_missing(tmp_path: Path) -> None:
    """REG_SZ data made of quotes alone names a file LoadLibraryExW fails to open."""
    plugin = _lsa_plugin(tmp_path, '""')

    assert _resolved(plugin).exists is False


def test_package_name_is_given_no_launcher(tmp_path: Path) -> None:
    """LSA loads a package as a DLL, so a name shaped like a command has no launcher."""
    plugin = _lsa_plugin(tmp_path, "rundll32 evilfltr,Run")

    resolved = _resolved(plugin)

    assert (resolved.launcher, resolved.is_lolbin) == ("", False)


@pytest.mark.parametrize("package", ["scecli", "rassfm"])
@pytest.mark.parametrize(
    ("signer", "severity"),
    [("Microsoft Windows", Severity.INFO), ("", Severity.LOW)],
    ids=["microsoft-signed", "unsigned"],
)
def test_stock_package_is_rated_info_only_with_a_microsoft_signer(
    tmp_path: Path, package: str, signer: str, severity: Severity
) -> None:
    """A stock package name rates INFO when Microsoft signed its DLL, LOW without."""
    plugin = _lsa_plugin(tmp_path, package)
    setup_filesystem(plugin, {rf"Windows\System32\{package}.dll": b"MZ payload"})

    resolved = replace(_resolved(plugin), signer=signer)

    assert resolved.value == package
    assert _POLICY.classify(resolved) is severity


def test_unknown_package_keeps_the_default_severity(tmp_path: Path) -> None:
    """A package other than the stock ones keeps the default severity."""
    plugin = _lsa_plugin(tmp_path, "evilfltr")

    assert _POLICY.classify(plugin.run()[0]) is Severity.MEDIUM
